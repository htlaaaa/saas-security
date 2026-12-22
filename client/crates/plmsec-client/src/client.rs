//! 客户端业务闭环：设备注册/登录、加密上传、授权下载与本地解密。
//!
//! 安全边界：
//! - 明文不写临时目录；密文临时文件只落在客户端缓存目录，任务结束即删。
//! - DEK 只在内存中以 [`SecretDek`] 存在，离开作用域即清零；不落盘、不进日志、不进前端。
//! - 上传/下载按「模式」分流：租户模式决定上传执行端（托管=服务端加密，自管=本地加密），
//!   文件实际加密模式决定下载执行端（托管=服务端自动解密，自管=本地 KEK 解密）。

use crate::api::Api;
use crate::channel::{ChannelStatus, ClientChannel, Policy};
use crate::client_kek::{ClientKek, KekInfo};
use crate::config::{
    ensure_home, now_ms, DeviceIdentity, Profile, SessionState,
};
use crate::error::{ClientError, Result};
use crate::keyprovider::{
    ClientManagedKeyProvider, GrantOutcome, GrantState, KeyContext, KeyMode, KeyProvider,
    PlatformKeyProvider, SecretDek,
};
use crate::keys::{KeyAgent, VaultEntry, Vault};
use crate::store::{Operation, OperationStats, Store, OP_DOWNLOAD, OP_EXCHANGE};
use plmsec_crypto::{encrypt_file_with_progress, generate_dek, hash_file, to_hex};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// 租户级密钥托管模式缓存键：由服务端登录响应下发，只读，用户不可修改。
pub const SETTING_TENANT_MODE: &str = "tenant_key_mode";

/// 任务进度（只含阶段与字节数，UI 直接展示）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Progress {
    /// hashing / encrypt / upload / download / decrypt
    pub stage: String,
    pub done: u64,
    pub total: u64,
}

impl Progress {
    pub fn new(stage: &str, done: u64, total: u64) -> Self {
        Self {
            stage: stage.to_string(),
            done,
            total,
        }
    }
}

/// 进度回调：由 UI 层注入（Tauri 命令里转成事件）。
/// `Arc` 便于网络流式读取器持有 'static 回调。
pub type ProgressSink = std::sync::Arc<dyn Fn(Progress) + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectResult {
    pub server_url: String,
    pub tenant_code: String,
    pub username: String,
    pub user_id: String,
    pub device_id: String,
    pub device_fingerprint: String,
    pub device_protected_by_os: bool,
    pub agent_key_id: String,
    pub agent_protected_by_os: bool,
    pub mode: String,
    pub key_mode: String,
}

/// 文件行（列表展示）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRow {
    pub file_id: String,
    pub file_name: String,
    pub plain_size: i64,
    pub cipher_size: i64,
    pub plain_sha256: String,
    pub chunk_count: i64,
    pub key_version: i64,
    pub key_mode: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadOutcome {
    pub file_id: String,
    pub object_key: String,
    pub plain_size: i64,
    pub cipher_size: i64,
    pub plain_sha256: String,
    pub chunk_count: i64,
    pub key_version: i64,
    pub key_mode: String,
    pub elapsed_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadOutcome {
    pub file_id: String,
    pub out_path: String,
    pub plain_size: i64,
    pub plain_sha256: String,
    pub sha256_verified: bool,
    pub grant_id: String,
    pub key_mode: String,
    pub elapsed_ms: i64,
}

/// 下载结果：立即完成，或进入审批等待。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status")]
pub enum DownloadResult {
    #[serde(rename = "OK")]
    Completed(DownloadOutcome),
    #[serde(rename = "PENDING")]
    PendingApproval {
        file_id: String,
        request_no: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRow {
    pub device_id: String,
    pub device_name: String,
    pub os_info: String,
    pub app_version: String,
    pub status: String,
    pub last_seen_time: String,
    pub create_time: String,
    pub current: bool,
}

/// 上传失败后留在内存中的待重试任务（密文 + 已包裹 DEK 的请求头）。
/// 不含明文 DEK；进程退出即失效，避免密钥材料落盘。
struct PendingUpload {
    file_id: String,
    file_name: String,
    size: i64,
    project: String,
    cipher_path: PathBuf,
    wrapped_header: String,
    mode: KeyMode,
    created_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingUploadInfo {
    pub file_id: String,
    pub file_name: String,
    pub size: i64,
    pub created_ms: i64,
}

pub struct Client {
    api: Api,
    profile: Profile,
    device: DeviceIdentity,
    agent: KeyAgent,
    store: Store,
    platform: PlatformKeyProvider,
    kek: Arc<Mutex<ClientKek>>,
    client_provider: ClientManagedKeyProvider,
    pending_uploads: Mutex<HashMap<String, PendingUpload>>,
    channel: Mutex<Option<ClientChannel>>,
}

impl Client {
    /// 用已有配置构造（不联网）。
    pub fn new(profile: Profile) -> Result<Self> {
        let api = Api::new(&profile.server_url)?;
        let device = DeviceIdentity::load_or_create()?;
        let agent = KeyAgent::load_or_create()?;
        let store = Store::open()?;
        let kek = Arc::new(Mutex::new(ClientKek::load_or_create()?));
        let client_provider = ClientManagedKeyProvider::new(kek.clone());
        let mut c = Self {
            api,
            profile,
            device,
            agent,
            store,
            platform: PlatformKeyProvider::new(),
            kek,
            client_provider,
            pending_uploads: Mutex::new(HashMap::new()),
            channel: Mutex::new(None),
        };
        if let Some(s) = SessionState::load() {
            if s.valid() {
                c.api.set_token(Some(s.token));
                c.start_channel();
            }
        }
        Ok(c)
    }

    /// 建立客户端长连接通道并上报本机 KEK 元数据（失败只影响反向授权，不影响本地加解密）。
    fn start_channel(&mut self) {
        let _ = self.register_kek_metadata();
        match ClientChannel::start(&self.api, self.kek.clone(), &self.profile.device_id) {
            Ok(ch) => {
                if let Ok(mut guard) = self.channel.lock() {
                    if let Some(old) = guard.take() {
                        old.stop();
                    }
                    *guard = Some(ch);
                }
            }
            Err(e) => crate::client::log_line(&format!("客户端通道未建立: {e}")),
        }
    }

    /// 加密模式由 KEK 归属决定：客户端只用本机 KEK，因此恒为客户自管。
    /// 平台托管文件（服务端 OpenBao KEK）由服务端加解密，客户端只按文件实际模式处理。
    pub fn tenant_mode(&self) -> KeyMode {
        KeyMode::ClientManaged
    }

    /// 把本机 KEK 元数据上报服务端（不含任何密钥材料）。
    pub fn register_kek_metadata(&self) -> Result<()> {
        let (kek_id, version) = {
            let k = self
                .kek
                .lock()
                .map_err(|_| ClientError::Key("本机 KEK 状态锁失败".into()))?;
            (k.kek_id().to_string(), k.active_version())
        };
        if kek_id.is_empty() || !self.api.has_token() {
            return Ok(());
        }
        self.api.register_client_kek(&kek_id, version)?;
        Ok(())
    }

    /// 首次连接：服务端地址 + 企业编码 + 账号 → 注册设备并建立会话。
    pub fn connect(
        server_url: &str,
        tenant_code: &str,
        username: &str,
        password: &str,
        device_name: &str,
    ) -> Result<(Client, ConnectResult)> {
        let mut profile = Profile::load().unwrap_or_default();
        let same_identity = profile.server_url == server_url
            && profile.tenant_code == tenant_code
            && profile.username == username
            && !profile.device_id.is_empty();

        profile.server_url = server_url.trim_end_matches('/').to_string();
        profile.tenant_code = tenant_code.to_string();
        profile.username = username.to_string();
        if device_name.trim().is_empty() {
            profile.device_name = default_device_name();
        } else {
            profile.device_name = device_name.to_string();
        }

        let mut client = Client::new(profile)?;
        let mode = if same_identity && client.try_login(tenant_code, username, password)? {
            "LOGIN"
        } else {
            client.register(tenant_code, username, password)?;
            "REGISTER"
        };
        client.profile.last_connected_at = Some(now_ms());
        client.profile.save()?;
        client.start_channel();

        let result = ConnectResult {
            server_url: client.profile.server_url.clone(),
            tenant_code: tenant_code.to_string(),
            username: username.to_string(),
            user_id: client.profile.user_id.clone(),
            device_id: client.profile.device_id.clone(),
            device_fingerprint: client.device.fingerprint.clone(),
            device_protected_by_os: client.device.protected_by_os,
            agent_key_id: client.agent.key_id().to_string(),
            agent_protected_by_os: client.agent.protected_by_os(),
            mode: mode.to_string(),
            key_mode: client.tenant_mode().as_str().to_string(),
        };
        Ok((client, result))
    }

    fn register(&mut self, tenant: &str, username: &str, password: &str) -> Result<()> {
        let data = self.api.register_device(
            tenant,
            username,
            password,
            &self.profile.device_name,
            &os_info(),
            &self.device.public_key_spki_b64,
        )?;
        self.apply_session(&data)?;
        let _ = self.store.record(
            crate::store::OP_LOGIN,
            "",
            "",
            0,
            KeyMode::ServerManaged.as_str(),
            "OK",
            "",
            "",
            0,
        );
        Ok(())
    }

    /// 已有设备身份时用签名登录；设备被吊销会返回 false（改走重新注册）。
    fn try_login(&mut self, tenant: &str, username: &str, password: &str) -> Result<bool> {
        let device_id = self.profile.device_id.clone();
        if device_id.is_empty() {
            return Ok(false);
        }
        let nonce = crate::config::random_nonce();
        let ts = now_ms();
        let payload = format!("{device_id}\n{nonce}\n{ts}");
        let signature = self.device.sign(&payload)?;
        match self
            .api
            .login(tenant, username, password, &device_id, &nonce, ts, &signature)
        {
            Ok(data) => {
                self.apply_session(&data)?;
                let _ = self.store.record(
                    crate::store::OP_LOGIN,
                    "",
                    "",
                    0,
                    KeyMode::ServerManaged.as_str(),
                    "OK",
                    "",
                    "",
                    0,
                );
                Ok(true)
            }
            Err(e) => {
                if e.is_device_disabled() || e.is_denied() {
                    log_line("登录被拒，将重新注册设备");
                    Ok(false)
                } else {
                    Err(e)
                }
            }
        }
    }

    fn apply_session(&mut self, data: &serde_json::Value) -> Result<()> {
        let token = data
            .get("sessionToken")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ClientError::Format("响应缺少 sessionToken".into()))?
            .to_string();
        let device_id = data
            .get("deviceId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let user_id = data
            .get("user")
            .and_then(|u| u.get("userId"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        // 加密模式由 KEK 归属决定：客户端持有本机 KEK，故始终按客户自管处理，
        // 不再使用服务端下发的租户级模式做通道分派。
        self.api.set_token(Some(token.clone()));
        if let Some(id) = device_id {
            self.profile.device_id = id;
        }
        if let Some(id) = user_id {
            self.profile.user_id = id;
        }
        let device_id = self.profile.device_id.clone();
        let user_id = self.profile.user_id.clone();

        let state = SessionState {
            token,
            user_id,
            device_id,
            // 保守按 110 分钟有效；过期后由服务端 401 驱动重新登录
            expires_at_ms: now_ms() + 110 * 60 * 1000,
        };
        state.save()?;
        Ok(())
    }

    pub fn logout(&mut self) -> Result<()> {
        let _ = self.api.logout();
        self.api.set_token(None);
        SessionState::clear();
        self.platform.clear_pending();
        if let Ok(mut ch) = self.channel.lock() {
            if let Some(c) = ch.take() {
                c.stop();
            }
        }
        if let Ok(mut m) = self.pending_uploads.lock() {
            for (_, p) in m.drain() {
                let _ = fs::remove_file(&p.cipher_path);
            }
        }
        Ok(())
    }

    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    pub fn device(&self) -> &DeviceIdentity {
        &self.device
    }

    pub fn agent(&self) -> &KeyAgent {
        &self.agent
    }

    pub fn health(&self) -> Result<serde_json::Value> {
        self.api.health()
    }

    /// 是否存在可用会话令牌：决定 UI 显示登录页还是主界面。
    pub fn has_session(&self) -> bool {
        self.api.has_token()
    }

    // ==================== 文件列表 ====================

    pub fn list_files(&self) -> Result<Vec<FileRow>> {
        self.list_files_page(1, 200, "")
    }

    /// 文件列表（服务端分页；关键字由客户端过滤，服务端暂不支持搜索参数）。
    pub fn list_files_page(&self, page: u32, size: u32, query: &str) -> Result<Vec<FileRow>> {
        let data = self.api.list_files(page, size)?;
        let rows = data
            .get("records")
            .and_then(|r| r.as_array())
            .cloned()
            .unwrap_or_default();
        let needle = query.trim().to_lowercase();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let file_id = str_of(&r, "fileId");
            if !needle.is_empty() {
                let name = str_of(&r, "fileName").to_lowercase();
                if !name.contains(&needle) && !file_id.to_lowercase().contains(&needle) {
                    continue;
                }
            }
            // 服务端 sec_file.key_mode 是权威值；缺失时才回退本地记录
            let server_mode = str_of(&r, "keyMode");
            let key_mode = if KeyMode::parse(&server_mode).is_some() {
                server_mode
            } else {
                self.store
                    .file_mode(&file_id)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| KeyMode::ServerManaged.as_str().to_string())
            };
            out.push(FileRow {
                key_mode,
                file_id,
                file_name: str_of(&r, "fileName"),
                plain_size: i64_of(&r, "plainSize"),
                cipher_size: i64_of(&r, "cipherSize"),
                plain_sha256: str_of(&r, "plainSha256"),
                chunk_count: i64_of(&r, "chunkCount"),
                key_version: i64_of(&r, "keyVersion"),
                created_at: str_of(&r, "createdAt"),
            });
        }
        Ok(out)
    }

    pub fn file_detail(&self, file_id: &str) -> Result<serde_json::Value> {
        self.api.file_detail(file_id)
    }

    // ==================== 上传 ====================

    /// 兼容入口（CLI/旧调用）：按租户模式上传，不汇报进度。
    pub fn upload(&self, path: &Path, project_id: &str) -> Result<UploadOutcome> {
        self.upload_with_progress(path, project_id, &noop_progress())
    }

    /// 上传入口：租户模式决定执行端，调用方（用户）不能逐次切换。
    ///
    /// - [`KeyMode::ServerManaged`]：明文流直传，服务端用 OpenBao KEK 加密；
    /// - [`KeyMode::ClientManaged`]：本机 KEK 包装 DEK，本地加密后只上传密文。
    pub fn upload_with_progress(
        &self,
        path: &Path,
        project_id: &str,
        progress: &ProgressSink,
    ) -> Result<UploadOutcome> {
        // 客户端持有本机 KEK：上传一律本地加密后只送密文（客户自管）。
        // 平台托管文件由服务端/PLM Web 通道产生，客户端不参与其加密。
        self.upload_client_managed(path, project_id, progress)
    }

    /// 平台托管上传：明文经 TLS 直传，服务端加密入库。
    ///
    /// 客户端不生成 DEK、不接触密钥材料；本地只记录文件摘要与服务端返回的元数据。
    /// 客户端界面不暴露该通道（客户端上传恒为自管），保留给 PLM/服务端侧集成调用。
    #[allow(dead_code)]
    fn upload_server_managed(
        &self,
        path: &Path,
        project_id: &str,
        progress: &ProgressSink,
    ) -> Result<UploadOutcome> {
        let started = now_ms();
        let file_id = new_file_id();
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| ClientError::Config("文件名无效".into()))?
            .to_string();
        let project = if project_id.trim().is_empty() {
            "P-DEFAULT".to_string()
        } else {
            project_id.to_string()
        };

        progress(Progress::new("hash", 0, 0));
        let (plain_size, sha) = hash_file(path)?;
        let sha_hex = to_hex(&sha);

        let headers = vec![
            ("X-Tenant-Id".to_string(), self.profile.tenant_code.clone()),
            ("X-File-Id".to_string(), file_id.clone()),
            ("X-File-Name".to_string(), header_file_name(&file_name)),
            ("X-Project-Id".to_string(), project),
        ];
        let header_refs: Vec<(&str, String)> =
            headers.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();

        progress(Progress::new("upload", 0, plain_size));
        let upload_progress = progress.clone();
        let resp = match self.api.post_file_stream(
            "/api/v1/files/upload",
            &header_refs,
            path,
            plain_size,
            move |done| upload_progress(Progress::new("upload", done, plain_size)),
        ) {
            Ok(v) => v,
            Err(e) => {
                let _ = self.store.record(
                    crate::store::OP_UPLOAD,
                    &file_id,
                    &file_name,
                    plain_size as i64,
                    KeyMode::ServerManaged.as_str(),
                    "FAIL",
                    "UPLOAD",
                    &e.to_string(),
                    now_ms() - started,
                );
                return Err(e);
            }
        };

        let _ = self.store.set_file_mode(
            &file_id,
            &file_name,
            KeyMode::ServerManaged.as_str(),
            &sha_hex,
        );
        let outcome = UploadOutcome {
            file_id: file_id.clone(),
            object_key: str_of(&resp, "objectKey"),
            plain_size: i64_of(&resp, "plainSize"),
            cipher_size: i64_of(&resp, "cipherSize"),
            plain_sha256: {
                let from_server = str_of(&resp, "plainSha256");
                if from_server.is_empty() {
                    sha_hex
                } else {
                    from_server
                }
            },
            chunk_count: i64_of(&resp, "chunkCount"),
            key_version: i64_of(&resp, "keyVersion"),
            key_mode: KeyMode::ServerManaged.as_str().to_string(),
            elapsed_ms: now_ms() - started,
        };
        let _ = self.store.record(
            crate::store::OP_UPLOAD,
            &file_id,
            &file_name,
            plain_size as i64,
            KeyMode::ServerManaged.as_str(),
            "OK",
            "",
            "",
            outcome.elapsed_ms,
        );
        Ok(outcome)
    }

    /// 客户自管上传：本地加密 → 本机 KEK 包装 DEK → 上传密文。
    fn upload_client_managed(
        &self,
        path: &Path,
        project_id: &str,
        progress: &ProgressSink,
    ) -> Result<UploadOutcome> {
        let mode = KeyMode::ClientManaged;
        let started = now_ms();
        let file_id = new_file_id();
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| ClientError::Config("文件名无效".into()))?
            .to_string();
        let project = if project_id.trim().is_empty() {
            "P-DEFAULT".to_string()
        } else {
            project_id.to_string()
        };
        let cipher_tmp = ensure_home()?
            .join("cache")
            .join(format!("{file_id}.trd1"));

        progress(Progress::new("hash", 0, 0));
        let (plain_size, sha) = hash_file(path)?;
        let dek = SecretDek::new(generate_dek());
        let meta = format!(
            "{{\"src\":\"client\",\"v\":1,\"device\":\"{}\"}}",
            self.profile.device_id
        );

        let outcome = (|| -> Result<UploadOutcome> {
            progress(Progress::new("encrypt", 0, plain_size));
            let stats = encrypt_file_with_progress(
                path,
                &cipher_tmp,
                dek.expose(),
                Some(&meta),
                |done| progress(Progress::new("encrypt", done, plain_size)),
            )?;

            let ctx = self.key_context(&file_id, &file_name);
            let provider = self.provider_for(mode)?;
            let wrapped = provider.wrap_dek(&self.api, dek.expose(), &ctx)?;
            let cipher_len = fs::metadata(&cipher_tmp)?.len();

            let headers = vec![
                ("X-Tenant-Id".to_string(), self.profile.tenant_code.clone()),
                ("X-File-Id".to_string(), file_id.clone()),
                ("X-File-Name".to_string(), header_file_name(&file_name)),
                ("X-Project-Id".to_string(), project.clone()),
                (wrapped.header_name.clone(), wrapped.header_value.clone()),
                // 服务端据此不解包 DEK，只保存客户端 KEK 包装后的 Wrapped DEK
                ("X-Key-Mode".to_string(), "CLIENT_MANAGED".to_string()),
                ("X-Client-Kek-Id".to_string(), self.client_provider.kek_id()),
                (
                    "X-Client-Kek-Version".to_string(),
                    self.client_provider.kek_version().to_string(),
                ),
            ];
            let header_refs: Vec<(&str, String)> =
                headers.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
            progress(Progress::new("upload", 0, cipher_len));
            let upload_progress = progress.clone();
            let sent = self.api.post_file_stream(
                "/api/v1/files/upload-cipher",
                &header_refs,
                &cipher_tmp,
                cipher_len,
                move |done| upload_progress(Progress::new("upload", done, cipher_len)),
            );

            let resp = match sent {
                Ok(v) => v,
                Err(e) => {
                    // 上传失败：密文与已包裹 DEK 的请求头保留在内存，供同会话内安全重试
                    self.remember_pending_upload(PendingUpload {
                        file_id: file_id.clone(),
                        file_name: file_name.clone(),
                        size: plain_size as i64,
                        project: project.clone(),
                        cipher_path: cipher_tmp.clone(),
                        wrapped_header: wrapped.header_value.clone(),
                        mode,
                        created_ms: now_ms(),
                    });
                    let _ = self.store.record(
                        crate::store::OP_UPLOAD,
                        &file_id,
                        &file_name,
                        plain_size as i64,
                        mode.as_str(),
                        "FAIL",
                        "UPLOAD",
                        &e.to_string(),
                        now_ms() - started,
                    );
                    return Err(e);
                }
            };

            let _ = self.store.set_file_mode(
                &file_id,
                &file_name,
                mode.as_str(),
                &to_hex(&sha),
            );

            let outcome = UploadOutcome {
                file_id: file_id.clone(),
                object_key: str_of(&resp, "objectKey"),
                plain_size: plain_size as i64,
                cipher_size: stats.cipher_length as i64,
                plain_sha256: to_hex(&sha),
                chunk_count: stats.chunk_count as i64,
                key_version: i64_of(&resp, "keyVersion"),
                key_mode: mode.as_str().to_string(),
                elapsed_ms: now_ms() - started,
            };
            let _ = self.store.record(
                crate::store::OP_UPLOAD,
                &file_id,
                &file_name,
                plain_size as i64,
                mode.as_str(),
                "OK",
                "",
                "",
                outcome.elapsed_ms,
            );
            Ok(outcome)
        })();

        // DEK 随 SecretDek 离开作用域清零
        drop(dek);
        if outcome.is_ok() {
            let _ = fs::remove_file(&cipher_tmp);
        }
        outcome
    }

    fn remember_pending_upload(&self, p: PendingUpload) {
        if let Ok(mut m) = self.pending_uploads.lock() {
            m.insert(p.file_id.clone(), p);
        }
    }

    pub fn pending_uploads(&self) -> Vec<PendingUploadInfo> {
        self.pending_uploads
            .lock()
            .map(|m| {
                let mut v: Vec<PendingUploadInfo> = m
                    .values()
                    .map(|p| PendingUploadInfo {
                        file_id: p.file_id.clone(),
                        file_name: p.file_name.clone(),
                        size: p.size,
                        created_ms: p.created_ms,
                    })
                    .collect();
                v.sort_by_key(|p| std::cmp::Reverse(p.created_ms));
                v
            })
            .unwrap_or_default()
    }

    /// 重试失败的加密上传：复用同一份密文与同一个 Wrapped DEK，不会重新生成 DEK。
    pub fn retry_upload(&self, file_id: &str, progress: &ProgressSink) -> Result<UploadOutcome> {
        let started = now_ms();
        let Some(p) = self
            .pending_uploads
            .lock()
            .ok()
            .and_then(|mut m| m.remove(file_id))
        else {
            return Err(ClientError::Config("没有待重试的上传任务".into()));
        };
        if !p.cipher_path.is_file() {
            return Err(ClientError::Config("待重试密文已被清理，请重新加密上传".into()));
        }
        let cipher_len = fs::metadata(&p.cipher_path)?.len();
        let mut headers = vec![
            ("X-Tenant-Id".to_string(), self.profile.tenant_code.clone()),
            ("X-File-Id".to_string(), p.file_id.clone()),
            ("X-File-Name".to_string(), header_file_name(&p.file_name)),
            ("X-Project-Id".to_string(), p.project.clone()),
            ("X-Dek-Wrapped".to_string(), p.wrapped_header.clone()),
        ];
        if p.mode == KeyMode::ClientManaged {
            headers.push(("X-Key-Mode".to_string(), "CLIENT_MANAGED".to_string()));
            headers.push(("X-Client-Kek-Id".to_string(), self.client_provider.kek_id()));
            headers.push((
                "X-Client-Kek-Version".to_string(),
                self.client_provider.kek_version().to_string(),
            ));
        }
        let header_refs: Vec<(&str, String)> =
            headers.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
        progress(Progress::new("upload", 0, cipher_len));
        let upload_progress = progress.clone();
        let resp = match self.api.post_file_stream(
            "/api/v1/files/upload-cipher",
            &header_refs,
            &p.cipher_path,
            cipher_len,
            move |done| upload_progress(Progress::new("upload", done, cipher_len)),
        ) {
            Ok(v) => v,
            Err(e) => {
                // 放回待重试队列，保持可再次重试
                self.remember_pending_upload(PendingUpload { created_ms: now_ms(), ..p });
                let _ = self.store.record(
                    crate::store::OP_UPLOAD,
                    file_id,
                    "",
                    0,
                    KeyMode::ServerManaged.as_str(),
                    "FAIL",
                    "UPLOAD",
                    &e.to_string(),
                    now_ms() - started,
                );
                return Err(e);
            }
        };

        let _ = fs::remove_file(&p.cipher_path);
        let outcome = UploadOutcome {
            file_id: p.file_id.clone(),
            object_key: str_of(&resp, "objectKey"),
            plain_size: p.size,
            cipher_size: cipher_len as i64,
            plain_sha256: str_of(&resp, "plainSha256"),
            chunk_count: i64_of(&resp, "chunkCount"),
            key_version: i64_of(&resp, "keyVersion"),
            key_mode: p.mode.as_str().to_string(),
            elapsed_ms: now_ms() - started,
        };
        let _ = self.store.set_file_mode(
            &p.file_id,
            &p.file_name,
            p.mode.as_str(),
            &outcome.plain_sha256,
        );
        let _ = self.store.record(
            crate::store::OP_UPLOAD,
            &p.file_id,
            &p.file_name,
            p.size,
            p.mode.as_str(),
            "OK",
            "",
            "",
            outcome.elapsed_ms,
        );
        Ok(outcome)
    }

    // ==================== 下载与解密 ====================

    /// 兼容入口（CLI/旧调用）：审批模式会作为错误返回。
    pub fn download(&self, file_id: &str, out_path: &Path) -> Result<DownloadOutcome> {
        match self.download_with_progress(file_id, out_path, &noop_progress())? {
            DownloadResult::Completed(o) => Ok(o),
            DownloadResult::PendingApproval { request_no, .. } => Err(ClientError::Api {
                code: 40302,
                message: format!("已提交解密审批（申请单 {request_no}），审批通过后请再次点击下载"),
            }),
        }
    }

    /// 导出密文（.trd1）。自管模式的密文由客户端持有；托管模式的密文只允许运维导出。
    pub fn download_cipher(&self, file_id: &str, out_path: &Path) -> Result<u64> {
        let started = now_ms();
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let result = self.fetch_cipher(file_id, out_path, &noop_progress());
        let size = fs::metadata(out_path).map(|m| m.len()).unwrap_or(0);
        let file_name = file_name_of(out_path, file_id);
        match &result {
            Ok(()) => {
                let _ = self.store.record(
                    OP_DOWNLOAD,
                    file_id,
                    &file_name,
                    size as i64,
                    "CIPHER",
                    "OK",
                    "DOWNLOAD_CIPHER",
                    "",
                    now_ms() - started,
                );
            }
            Err(e) => {
                let _ = fs::remove_file(out_path);
                let _ = self.store.record(
                    OP_DOWNLOAD,
                    file_id,
                    &file_name,
                    0,
                    "CIPHER",
                    "FAIL",
                    "DOWNLOAD_CIPHER",
                    &e.to_string(),
                    now_ms() - started,
                );
            }
        }
        result.map(|_| size)
    }

    /// 下载入口：文件实际加密模式决定执行端。
    ///
    /// - SERVER_MANAGED：服务端解出明文后直接下载（无需客户端参与）；
    /// - CLIENT_MANAGED：下载密文 + 取回本机 KEK 包装的 DEK，本地解密。
    pub fn download_with_progress(
        &self,
        file_id: &str,
        out_path: &Path,
        progress: &ProgressSink,
    ) -> Result<DownloadResult> {
        let started = now_ms();
        let mode = self.file_key_mode(file_id)?;
        if mode == KeyMode::ServerManaged {
            return self
                .download_server_managed(file_id, out_path, started, progress)
                .map(DownloadResult::Completed);
        }
        let ctx = self.key_context(file_id, &file_name_of(out_path, file_id));
        let provider = self.provider_for(mode)?;

        let cipher_path = ensure_home()?.join("cache").join(format!("{file_id}.dl.trd1"));
        if let Err(e) = self.fetch_cipher(file_id, &cipher_path, progress) {
            let _ = fs::remove_file(&cipher_path);
            let _ = self.store.record(
                OP_DOWNLOAD,
                file_id,
                &ctx.file_name,
                0,
                mode.as_str(),
                "FAIL",
                "DOWNLOAD",
                &e.to_string(),
                now_ms() - started,
            );
            return Err(e);
        }

        let grant = match provider.unwrap_dek(&self.api, &ctx) {
            Ok(GrantState::Granted(g)) => g,
            Ok(GrantState::PendingApproval { request_no }) => {
                // 审批期间保留密文，避免获批后重复下载；任务在 exchange 后结束并清理
                let _ = self.store.record(
                    OP_DOWNLOAD,
                    file_id,
                    &ctx.file_name,
                    0,
                    mode.as_str(),
                    "PENDING",
                    "APPROVAL",
                    "等待审批",
                    now_ms() - started,
                );
                return Ok(DownloadResult::PendingApproval {
                    file_id: file_id.to_string(),
                    request_no: request_no.clone(),
                    message: format!(
                        "已提交解密申请 {request_no}，请联系审批人处理后再点击“继续解密”"
                    ),
                });
            }
            Err(e) => {
                let _ = fs::remove_file(&cipher_path);
                let _ = self.store.record(
                    OP_DOWNLOAD,
                    file_id,
                    &ctx.file_name,
                    0,
                    mode.as_str(),
                    "FAIL",
                    "GRANT",
                    &e.to_string(),
                    now_ms() - started,
                );
                return Err(e);
            }
        };

        let result = self.finish_download(
            file_id,
            &cipher_path,
            out_path,
            grant,
            mode,
            started,
            progress,
        );
        let _ = fs::remove_file(&cipher_path);
        result.map(DownloadResult::Completed)
    }

    /// 平台托管下载：服务端自动解密后流式返回明文，客户端只做摘要校验。
    ///
    /// 客户端不持有 DEK，也不落任何临时密文。
    fn download_server_managed(
        &self,
        file_id: &str,
        out_path: &Path,
        started: i64,
        progress: &ProgressSink,
    ) -> Result<DownloadOutcome> {
        let mode = KeyMode::ServerManaged;
        let file_name = file_name_of(out_path, file_id);
        progress(Progress::new("download", 0, 0));
        let downloaded = self.api.download_plain_to(file_id, out_path, |done| {
            progress(Progress::new("download", done, 0))
        });
        let (written, expected_sha) = match downloaded {
            Ok(v) => v,
            Err(e) => {
                let _ = fs::remove_file(out_path);
                let _ = self.store.record(
                    OP_DOWNLOAD,
                    file_id,
                    &file_name,
                    0,
                    mode.as_str(),
                    "FAIL",
                    "DOWNLOAD",
                    &e.to_string(),
                    now_ms() - started,
                );
                return Err(e);
            }
        };

        let (_, actual) = hash_file(out_path)?;
        let actual_hex = to_hex(&actual);
        let verified = expected_sha.is_empty() || expected_sha.eq_ignore_ascii_case(&actual_hex);
        if !verified {
            let _ = fs::remove_file(out_path);
            self.report_decrypt(file_id, "", false, "PLAIN_SHA_MISMATCH");
            let _ = self.store.record(
                OP_DOWNLOAD,
                file_id,
                &file_name,
                written as i64,
                mode.as_str(),
                "FAIL",
                "SHA256",
                "明文摘要与服务端不一致",
                now_ms() - started,
            );
            return Err(ClientError::Crypto(
                plmsec_crypto::CryptoError::PlainShaMismatch,
            ));
        }

        let _ = self
            .store
            .set_file_mode(file_id, &file_name, mode.as_str(), &actual_hex);
        self.report_decrypt(file_id, "", true, "");
        let outcome = DownloadOutcome {
            file_id: file_id.to_string(),
            out_path: out_path.display().to_string(),
            plain_size: written as i64,
            plain_sha256: actual_hex,
            sha256_verified: verified,
            grant_id: String::new(),
            key_mode: mode.as_str().to_string(),
            elapsed_ms: now_ms() - started,
        };
        let _ = self.store.record(
            OP_DOWNLOAD,
            file_id,
            &file_name,
            written as i64,
            mode.as_str(),
            "OK",
            "",
            "",
            outcome.elapsed_ms,
        );
        Ok(outcome)
    }

    /// 审批通过后继续：用内存中的临时私钥换取 DEK，再完成本地解密。
    pub fn exchange_and_download(
        &self,
        file_id: &str,
        request_no: &str,
        out_path: &Path,
        progress: &ProgressSink,
    ) -> Result<DownloadOutcome> {
        let started = now_ms();
        let mode = self.file_key_mode(file_id)?;
        let ctx = self.key_context(file_id, &file_name_of(out_path, file_id));
        let provider = self.provider_for(mode)?;

        let cipher_path = ensure_home()?.join("cache").join(format!("{file_id}.dl.trd1"));
        if !cipher_path.is_file() {
            // 缓存被清理过（或换了进程）：重新拉一次密文
            self.fetch_cipher(file_id, &cipher_path, progress)?;
        }

        let grant = match provider.exchange_dek(&self.api, &ctx, request_no) {
            Ok(g) => g,
            Err(e) => {
                let _ = self.store.record(
                    OP_EXCHANGE,
                    file_id,
                    &ctx.file_name,
                    0,
                    mode.as_str(),
                    "FAIL",
                    "EXCHANGE",
                    &e.to_string(),
                    now_ms() - started,
                );
                return Err(e);
            }
        };
        let result = self
            .finish_download(file_id, &cipher_path, out_path, grant, mode, started, progress)
            .map_err(|e| {
                let _ = self.store.record(
                    OP_EXCHANGE,
                    file_id,
                    &ctx.file_name,
                    0,
                    mode.as_str(),
                    "FAIL",
                    "DECRYPT",
                    &e.to_string(),
                    now_ms() - started,
                );
                e
            });
        let _ = fs::remove_file(&cipher_path);
        result
    }

    fn fetch_cipher(&self, file_id: &str, dest: &Path, progress: &ProgressSink) -> Result<()> {
        progress(Progress::new("download", 0, 0));
        self.api.download_cipher_to(file_id, dest, |done| {
            progress(Progress::new("download", done, 0))
        })?;
        Ok(())
    }

    /// 解密 + 摘要校验 + 保险箱入库 + 审计上报。任何校验失败都不会留下明文。
    fn finish_download(
        &self,
        file_id: &str,
        cipher_path: &Path,
        out_path: &Path,
        grant: GrantOutcome,
        mode: KeyMode,
        started: i64,
        progress: &ProgressSink,
    ) -> Result<DownloadOutcome> {
        let cipher_len = fs::metadata(cipher_path).map(|m| m.len()).unwrap_or(0);
        progress(Progress::new("decrypt", 0, cipher_len));
        let written = plmsec_crypto::decrypt_file_with_progress(
            cipher_path,
            out_path,
            grant.dek.expose(),
            |done| progress(Progress::new("decrypt", done, cipher_len)),
        )?;

        let (_, actual) = hash_file(out_path)?;
        let actual_hex = to_hex(&actual);
        let verified = grant.plain_sha256.is_empty()
            || grant.plain_sha256.eq_ignore_ascii_case(&actual_hex);
        if !verified {
            let _ = fs::remove_file(out_path);
            self.report_decrypt(file_id, &grant.grant_id, false, "PLAIN_SHA_MISMATCH");
            let _ = self.store.record(
                OP_DOWNLOAD,
                file_id,
                &file_name_of(out_path, file_id),
                written as i64,
                mode.as_str(),
                "FAIL",
                "SHA256",
                "明文摘要与服务端不一致",
                now_ms() - started,
            );
            return Err(ClientError::Crypto(
                plmsec_crypto::CryptoError::PlainShaMismatch,
            ));
        }

        // 走到这里的只可能是客户自管文件：KEK 由本机保管，无需再做本地密钥备份
        let file_name = file_name_of(out_path, file_id);
        let _ = self
            .store
            .set_file_mode(file_id, &file_name, mode.as_str(), &actual_hex);

        let outcome = DownloadOutcome {
            file_id: file_id.to_string(),
            out_path: out_path.display().to_string(),
            plain_size: written as i64,
            plain_sha256: actual_hex,
            sha256_verified: verified,
            grant_id: grant.grant_id.clone(),
            key_mode: mode.as_str().to_string(),
            elapsed_ms: now_ms() - started,
        };
        self.report_decrypt(file_id, &grant.grant_id, true, "");
        let _ = self.store.record(
            OP_DOWNLOAD,
            file_id,
            &file_name,
            written as i64,
            mode.as_str(),
            "OK",
            "",
            "",
            outcome.elapsed_ms,
        );
        Ok(outcome)
    }

    /// 上报解密结果（服务端审计）。失败不影响本地流程。
    fn report_decrypt(&self, file_id: &str, grant_id: &str, ok: bool, err: &str) {
        let body = serde_json::json!({
            "eventType": if ok { "DECRYPT_OK" } else { "DECRYPT_FAIL" },
            "fileId": file_id,
            "grantId": grant_id,
            "appVersion": env!("CARGO_PKG_VERSION"),
            "errorCode": if ok { "" } else { err },
            "errorMessage": "",
        });
        let _ = self.api.client_event(&body);
    }

    // ==================== 设备 ====================

    pub fn list_devices(&self) -> Result<Vec<DeviceRow>> {
        let data = self.api.devices()?;
        let rows = data.as_array().cloned().unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let device_id = str_of(&r, "deviceId");
            out.push(DeviceRow {
                current: device_id == self.profile.device_id,
                device_id,
                device_name: str_of(&r, "deviceName"),
                os_info: str_of(&r, "osInfo"),
                app_version: str_of(&r, "appVersion"),
                status: str_of(&r, "status"),
                last_seen_time: str_of(&r, "lastSeenTime"),
                create_time: str_of(&r, "createTime"),
            });
        }
        Ok(out)
    }

    pub fn disable_device(&self, device_id: &str, reason: &str) -> Result<()> {
        self.api.disable_device(device_id, reason)?;
        let _ = self.store.record(
            crate::store::OP_DEVICE,
            device_id,
            "",
            0,
            KeyMode::ServerManaged.as_str(),
            "OK",
            "",
            "",
            0,
        );
        Ok(())
    }

    /// 修改设备显示名称：服务端暂无改名字段，先更新本地配置。
    /// 下次设备重新注册时会把新名称同步到服务端。
    pub fn rename_device_local(&mut self, name: &str) -> Result<()> {
        let name = name.trim();
        if name.is_empty() {
            return Err(ClientError::Config("设备名称不能为空".into()));
        }
        self.profile.device_name = name.to_string();
        self.profile.save()?;
        Ok(())
    }

    pub fn reregister(&mut self, password: &str) -> Result<ConnectResult> {
        self.device = DeviceIdentity::regenerate()?;
        self.profile.device_id.clear();
        let tenant = self.profile.tenant_code.clone();
        let username = self.profile.username.clone();
        self.register(&tenant, &username, password)?;
        self.profile.save()?;
        Ok(ConnectResult {
            server_url: self.profile.server_url.clone(),
            tenant_code: tenant,
            username,
            user_id: self.profile.user_id.clone(),
            device_id: self.profile.device_id.clone(),
            device_fingerprint: self.device.fingerprint.clone(),
            device_protected_by_os: self.device.protected_by_os,
            agent_key_id: self.agent.key_id().to_string(),
            agent_protected_by_os: self.agent.protected_by_os(),
            mode: "REREGISTER".to_string(),
            key_mode: self.tenant_mode().as_str().to_string(),
        })
    }

    // ==================== 本地密钥与记录 ====================

    pub fn vault_entries(&self) -> Result<Vec<VaultEntry>> {
        Vault::list()
    }

    pub fn rotate_agent_key(&mut self) -> Result<usize> {
        let n = self.agent.rotate()?;
        let _ = self.store.record(
            crate::store::OP_KEY,
            "",
            "",
            0,
            KeyMode::ServerManaged.as_str(),
            "OK",
            "",
            "",
            0,
        );
        Ok(n)
    }

    pub fn operations(&self, limit: usize) -> Result<Vec<Operation>> {
        self.store.list_operations(limit.max(1).min(500))
    }

    pub fn stats(&self) -> Result<OperationStats> {
        self.store.stats()
    }

    pub fn local_db_size(&self) -> i64 {
        self.store.size_bytes()
    }

    pub fn pending_approvals(&self) -> usize {
        self.platform.pending_count()
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.store.set_setting(key, value)
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        self.store.get_setting(key)
    }

    // ==================== 密钥模式与客户端托管 KEK ====================

    /// 本机 KEK 状态（不含密钥材料）。
    pub fn client_kek_info(&self) -> Result<KekInfo> {
        let k = self
            .kek
            .lock()
            .map_err(|_| ClientError::Key("本机 KEK 状态锁失败".into()))?;
        Ok(k.info())
    }

    /// 轮换本机 KEK：新版本用于新加密，旧版本保留用于历史文件。
    pub fn client_kek_rotate(&self) -> Result<u32> {
        let version = {
            let mut k = self
                .kek
                .lock()
                .map_err(|_| ClientError::Key("本机 KEK 状态锁失败".into()))?;
            k.rotate()?
        };
        let _ = self.store.record(
            crate::store::OP_KEY,
            "",
            "",
            0,
            KeyMode::ClientManaged.as_str(),
            "OK",
            "KEK_ROTATE",
            "",
            0,
        );
        // 新版本元数据上报服务端（失败不影响本地密钥链，可在下次登录重试）
        let _ = self.register_kek_metadata();
        Ok(version)
    }

    /// 停用某个旧版本（先通知服务端，再本地停用；历史文件将无法解包）。
    pub fn client_kek_disable(&self, version: u32) -> Result<()> {
        let kek_id = {
            let k = self
                .kek
                .lock()
                .map_err(|_| ClientError::Key("本机 KEK 状态锁失败".into()))?;
            k.kek_id().to_string()
        };
        self.api.disable_client_kek(&kek_id, version)?;
        let mut k = self
            .kek
            .lock()
            .map_err(|_| ClientError::Key("本机 KEK 状态锁失败".into()))?;
        k.disable(version)?;
        let _ = self.store.record(
            crate::store::OP_KEY,
            "",
            "",
            0,
            KeyMode::ClientManaged.as_str(),
            "OK",
            "KEK_DISABLE",
            &format!("version={version}"),
            0,
        );
        Ok(())
    }

    /// 备份本机 KEK（DPAPI 密文副本，只能由同一 Windows 用户恢复）。
    pub fn client_kek_backup(&self, dest: &str) -> Result<String> {
        let k = self
            .kek
            .lock()
            .map_err(|_| ClientError::Key("本机 KEK 状态锁失败".into()))?;
        let path = if dest.trim().is_empty() {
            ClientKek::backup_path_default()?
        } else {
            PathBuf::from(dest)
        };
        k.backup(&path)?;
        Ok(path.display().to_string())
    }

    /// 从备份恢复本机 KEK。
    pub fn client_kek_restore(&self, src: &str) -> Result<()> {
        let mut k = self
            .kek
            .lock()
            .map_err(|_| ClientError::Key("本机 KEK 状态锁失败".into()))?;
        k.restore(Path::new(src))?;
        drop(k);
        let _ = self.register_kek_metadata();
        Ok(())
    }

    /// 服务端登记的本机 KEK 元数据。
    pub fn server_client_keks(&self) -> Result<serde_json::Value> {
        self.api.client_keks()
    }

    /// 通道状态 + 待审批申请（供授权中心页面）。
    pub fn channel_status(&self) -> ChannelStatus {
        if let Ok(guard) = self.channel.lock() {
            if let Some(ch) = guard.as_ref() {
                return ch.status();
            }
        }
        let (kek_id, kek_version) = self
            .kek
            .lock()
            .map(|k| (k.kek_id().to_string(), k.active_version()))
            .unwrap_or_default();
        ChannelStatus {
            connected: false,
            last_error: "通道未启动".to_string(),
            last_heartbeat_ms: 0,
            device_id: self.profile.device_id.clone(),
            kek_id,
            kek_version,
            policy: Policy::load(),
            pending: Vec::new(),
            recent: Vec::new(),
        }
    }

    /// 人工审批：批准只对本次申请有效，不授予长期解密权限。
    pub fn auth_decide(&self, request_id: &str, approve: bool, reason: &str) -> Result<()> {
        let guard = self
            .channel
            .lock()
            .map_err(|_| ClientError::Config("通道状态锁失败".into()))?;
        let Some(ch) = guard.as_ref() else {
            return Err(ClientError::Config("客户端通道未启动".into()));
        };
        ch.decide(request_id, approve, reason)
    }

    pub fn policy(&self) -> Policy {
        Policy::load()
    }

    pub fn set_policy(&self, policy: Policy) -> Result<()> {
        policy.save()
    }

    // ==================== 内部 ====================

    fn key_context(&self, file_id: &str, file_name: &str) -> KeyContext {
        KeyContext {
            file_id: file_id.to_string(),
            file_name: file_name.to_string(),
            tenant_code: self.profile.tenant_code.clone(),
            device_id: self.profile.device_id.clone(),
        }
    }

    /// 按文件密钥模式取 provider：两种模式互不回退。
    fn provider_for(&self, mode: KeyMode) -> Result<&dyn KeyProvider> {
        match mode {
            KeyMode::ServerManaged => Ok(&self.platform),
            KeyMode::ClientManaged => Ok(&self.client_provider),
        }
    }

    /// 文件密钥模式：服务端 `sec_file.key_mode` 为权威；旧服务端/离线时回退本地记录。
    fn file_key_mode(&self, file_id: &str) -> Result<KeyMode> {
        if let Ok(detail) = self.api.file_detail(file_id) {
            if let Some(m) = detail.get("keyMode").and_then(|v| v.as_str()) {
                if let Some(mode) = KeyMode::parse(m) {
                    return Ok(mode);
                }
            }
        }
        match self.store.file_mode(file_id)? {
            Some(s) => KeyMode::parse(&s).ok_or_else(|| {
                ClientError::Config(format!("文件密钥模式无法识别（{s}），已拒绝解密"))
            }),
            None => Ok(KeyMode::ServerManaged),
        }
    }
}

// ==================== 工具 ====================

fn str_of(v: &serde_json::Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string()
}

fn i64_of(v: &serde_json::Value, key: &str) -> i64 {
    v.get(key).and_then(|x| x.as_i64()).unwrap_or(0)
}

fn file_name_of(path: &Path, fallback: &str) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(fallback)
        .to_string()
}

fn new_file_id() -> String {
    use rand::RngCore;
    let mut b = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut b);
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("F{}{}", now_ms(), hex)
}

fn os_info() -> String {
    format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)
}

/// HTTP 头只允许 ASCII：含中文/特殊字符的文件名用 `utf8:<percent-encoded>` 发送，
/// 服务端按前缀解码（不带前缀的文件名行为不变）。
fn header_file_name(name: &str) -> String {
    if name.is_ascii() {
        return name.to_string();
    }
    let mut out = String::with_capacity(name.len() * 3 + 5);
    out.push_str("utf8:");
    for b in name.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn default_device_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "PLM-Workstation".to_string())
}

fn log_line(msg: &str) {
    eprintln!("[plmsec-client] {msg}");
}

fn noop_progress() -> ProgressSink {
    std::sync::Arc::new(|_: Progress| {})
}

/// 计算本地缓存目录（UI 展示清理用）。
pub fn cache_dir() -> Result<PathBuf> {
    Ok(ensure_home()?.join("cache"))
}

/// 清理缓存中的临时密文（不会动密钥与保险箱）。
pub fn clear_cache() -> Result<usize> {
    let dir = cache_dir()?;
    let mut n = 0;
    if dir.exists() {
        for e in fs::read_dir(&dir)? {
            let p = e?.path();
            if p.is_file() {
                let _ = fs::remove_file(p);
                n += 1;
            }
        }
    }
    Ok(n)
}

/// 缓存目录当前占用字节数。
pub fn cache_size() -> Result<u64> {
    let dir = cache_dir()?;
    let mut total = 0u64;
    if dir.exists() {
        for e in fs::read_dir(dir)? {
            if let Ok(m) = e?.metadata() {
                if m.is_file() {
                    total += m.len();
                }
            }
        }
    }
    Ok(total)
}

/// 摘要工具：用于 UI 展示文件指纹。
pub fn sha256_of(path: &Path) -> Result<String> {
    let (_, d) = hash_file(path)?;
    Ok(to_hex(&d))
}
