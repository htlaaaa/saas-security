//! 客户端自管 KEK（`CLIENT_MANAGED` 模式的核心）。
//!
//! 安全边界（必须严格遵守）：
//! - KEK 只在本机以 DPAPI 密文形式存放在 `clientkek.bin`，**永不上传**服务端；
//! - 服务端只收到 `kekId/kekVersion/algorithm` 这类元数据，以及被 KEK 包装后的 Wrapped DEK；
//! - 包装使用 AES-256-GCM，AAD 绑定 `kekId + version`，防止跨版本/跨实例替换；
//! - 版本链只增不删：轮换后旧版本仍然可以解历史文件，停用的版本拒绝解包。

use crate::config::{base64_decode, base64_encode, ensure_home, now_ms};
use crate::dpapi;
use crate::error::{ClientError, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const KEK_LEN: usize = 32;
const ENVELOPE_PREFIX: &str = "ck1";

/// 单个 KEK 版本（`material` 只在内存与 DPAPI 文件中出现）。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct KekRecord {
    version: u32,
    /// base64 的 32 字节 KEK
    material: String,
    /// ACTIVE / RETIRED / DISABLED
    status: String,
    created_ms: i64,
    rotated_from: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct KekFile {
    kek_id: String,
    active_version: u32,
    records: Vec<KekRecord>,
}

/// 对外展示的版本信息（绝不含密钥材料）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KekVersionInfo {
    pub version: u32,
    pub status: String,
    pub created_at_ms: i64,
    pub rotated_from: Option<u32>,
    /// 该版本已包装的文件数量（由调用方从本地记录统计）
    pub files: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KekInfo {
    pub kek_id: String,
    pub active_version: u32,
    pub algorithm: String,
    pub protected_by_os: bool,
    pub versions: Vec<KekVersionInfo>,
}

/// 本机 KEK 管理器。
pub struct ClientKek {
    path: PathBuf,
    data: KekFile,
    protected_by_os: bool,
}

impl ClientKek {
    pub fn backup_path_default(&self) -> PathBuf {
        self.path.with_extension("backup.bin")
    }

    /// 只在服务端确认当前设备拥有该密钥后，复制旧版单文件密钥。
    pub fn for_device(device: &str, registered: &[String]) -> Result<Self> {
        use sha2::{Digest, Sha256};
        let scope = format!("{:x}", Sha256::digest(device.as_bytes()));
        Self::select_for_device(&ensure_home()?, &scope, registered)
    }

    fn select_for_device(home: &Path, scope: &str, registered: &[String]) -> Result<Self> {
        let path = home.join(format!("clientkek-{scope}.bin"));
        if registered.is_empty() {
            return Self::load_at(path);
        }
        // 旧版可能已把另一设备的备份写到当前路径。保留两份原件，独立保存找回的密钥链。
        let recovered = path.with_extension("recovered.bin");
        for candidate in [
            path.clone(), recovered.clone(), path.with_extension("before-restore.bin"),
            path.with_extension("backup.bin"), home.join("clientkek.bin"),
            home.join("clientkek.before-restore.bin"),
        ] {
            if !candidate.is_file() { continue; }
            let Ok(mut key) = Self::load_at(candidate) else { continue };
            if !registered.iter().any(|id| id == key.kek_id()) { continue; }
            if key.path != path && key.path != recovered {
                key.path = if !path.exists() { path.clone() } else { recovered.clone() };
                if key.path.exists() { continue; }
                key.persist()?;
            }
            return Ok(key);
        }
        // 旧单机密钥不可用时，不创建替代密钥，也不阻断企业模式登录。
        Ok(Self::unavailable(recovered))
    }

    fn unavailable(path: PathBuf) -> Self {
        Self { path, data: KekFile::default(), protected_by_os: dpapi::OS_PROTECTED }
    }

    pub(crate) fn mark_unavailable(&mut self) {
        self.data = KekFile::default();
        self.path = self.path.with_extension("recovered.bin");
    }

    fn load_at(path: PathBuf) -> Result<Self> {
        if path.exists() {
            let raw = fs::read(&path)?;
            let plain = dpapi::unprotect(&raw)?;
            let data: KekFile = serde_json::from_slice(&plain)
                .map_err(|e| ClientError::Key(format!("本机 KEK 文件解析失败: {e}")))?;
            if data.kek_id.is_empty() || data.records.is_empty() {
                return Err(ClientError::Key("本机 KEK 文件不完整".into()));
            }
            return Ok(Self { path, data, protected_by_os: dpapi::OS_PROTECTED });
        }

        let kek = Self::fresh(path);
        kek.persist()?;
        Ok(kek)
    }

    pub(crate) fn disconnected() -> Self {
        Self::unavailable(PathBuf::new())
    }

    fn fresh(path: PathBuf) -> Self {
        let mut material = [0u8; KEK_LEN];
        {
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut material);
        }
        let data = KekFile {
            kek_id: new_kek_id(),
            active_version: 1,
            records: vec![KekRecord {
                version: 1,
                material: base64_encode(&material),
                status: "ACTIVE".to_string(),
                created_ms: now_ms(),
                rotated_from: None,
            }],
        };
        Self { path, data, protected_by_os: dpapi::OS_PROTECTED }
    }

    fn persist(&self) -> Result<()> {
        let path = &self.path;
        let plain = serde_json::to_vec(&self.data)
            .map_err(|e| ClientError::Key(format!("KEK 文件序列化失败: {e}")))?;
        let wrapped = dpapi::protect(&plain)?;
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, &wrapped)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn kek_id(&self) -> &str {
        &self.data.kek_id
    }

    pub fn active_version(&self) -> u32 {
        self.data.active_version
    }

    pub fn protected_by_os(&self) -> bool {
        self.protected_by_os
    }

    pub fn info(&self) -> KekInfo {
        KekInfo {
            kek_id: self.data.kek_id.clone(),
            active_version: self.data.active_version,
            algorithm: "AES-256-GCM".to_string(),
            protected_by_os: self.protected_by_os,
            versions: self
                .data
                .records
                .iter()
                .map(|r| KekVersionInfo {
                    version: r.version,
                    status: r.status.clone(),
                    created_at_ms: r.created_ms,
                    rotated_from: r.rotated_from,
                    files: 0,
                })
                .collect(),
        }
    }

    /// 轮换：新增一个版本并设为 ACTIVE，旧 ACTIVE 版本转为 RETIRED（仍可解历史文件）。
    pub fn rotate(&mut self) -> Result<u32> {
        if self.kek_id().is_empty() {
            return Err(ClientError::Key("本机旧密钥不可用，请先恢复本设备的备份".into()));
        }
        let from = self.data.active_version;
        let next = self
            .data
            .records
            .iter()
            .map(|r| r.version)
            .max()
            .unwrap_or(0)
            + 1;
        let mut material = [0u8; KEK_LEN];
        {
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut material);
        }
        for r in self.data.records.iter_mut() {
            if r.status == "ACTIVE" {
                r.status = "RETIRED".to_string();
            }
        }
        self.data.records.push(KekRecord {
            version: next,
            material: base64_encode(&material),
            status: "ACTIVE".to_string(),
            created_ms: now_ms(),
            rotated_from: Some(from),
        });
        self.data.active_version = next;
        self.persist()?;
        Ok(next)
    }

    /// 停用某个版本：历史文件将无法再解包（需谨慎）。
    pub fn disable(&mut self, version: u32) -> Result<()> {
        if version == self.data.active_version {
            return Err(ClientError::Config(
                "不能停用当前活动版本，请先轮换到新版本".into(),
            ));
        }
        let rec = self
            .data
            .records
            .iter_mut()
            .find(|r| r.version == version)
            .ok_or_else(|| ClientError::Config("KEK 版本不存在".into()))?;
        rec.status = "DISABLED".to_string();
        self.persist()
    }

    /// 用活动版本包装 DEK，返回可直接交给服务端的信封字符串。
    pub fn wrap_active(&self, dek: &[u8]) -> Result<String> {
        let version = self.data.active_version;
        let rec = self
            .data
            .records
            .iter()
            .find(|r| r.version == version)
            .ok_or_else(|| ClientError::Key("活动 KEK 版本缺失".into()))?;
        if rec.status != "ACTIVE" {
            return Err(ClientError::Key("活动 KEK 版本状态异常，拒绝包装".into()));
        }
        self.wrap_with(rec, dek)
    }

    fn wrap_with(&self, rec: &KekRecord, dek: &[u8]) -> Result<String> {
        if dek.len() != 32 {
            return Err(ClientError::Key("DEK 必须为 32 字节".into()));
        }
        let key = base64_decode(&rec.material)?;
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|_| ClientError::Key("KEK 无效".into()))?;
        let mut nonce = [0u8; 12];
        {
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut nonce);
        }
        let aad = aad_of(&self.data.kek_id, rec.version);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload { msg: dek, aad: &aad },
            )
            .map_err(|_| ClientError::Key("DEK 包装失败".into()))?;
        Ok(format!(
            "{ENVELOPE_PREFIX}:{}:{}:{}:{}",
            self.data.kek_id,
            rec.version,
            base64_encode(&nonce),
            base64_encode(&ct)
        ))
    }

    /// 解包服务端返回的信封（只允许本机 kekId 与已登记版本）。
    pub fn unwrap(&self, envelope: &str) -> Result<[u8; 32]> {
        let mut parts = envelope.split(':');
        let prefix = parts.next().unwrap_or_default();
        let kek_id = parts.next().unwrap_or_default();
        let version: u32 = parts
            .next()
            .unwrap_or_default()
            .parse()
            .map_err(|_| ClientError::Key("Wrapped DEK 版本字段非法".into()))?;
        let nonce_b64 = parts.next().unwrap_or_default();
        let ct_b64 = parts.next().unwrap_or_default();
        if prefix != ENVELOPE_PREFIX || parts.next().is_some() {
            return Err(ClientError::Key("Wrapped DEK 信封格式不被支持".into()));
        }
        if kek_id != self.data.kek_id {
            return Err(ClientError::Key("Wrapped DEK 属于其他设备的 KEK".into()));
        }
        let rec = self
            .data
            .records
            .iter()
            .find(|r| r.version == version)
            .ok_or_else(|| ClientError::Key(format!("本机不存在 KEK 版本 {version}")))?;
        if rec.status == "DISABLED" {
            return Err(ClientError::Key(format!("KEK 版本 {version} 已停用，拒绝解包")));
        }
        let key = base64_decode(&rec.material)?;
        let nonce = base64_decode(nonce_b64)?;
        let ct = base64_decode(ct_b64)?;
        if nonce.len() != 12 {
            return Err(ClientError::Key("nonce 长度异常".into()));
        }
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|_| ClientError::Key("KEK 无效".into()))?;
        let aad = aad_of(&self.data.kek_id, version);
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload { msg: &ct, aad: &aad },
            )
            .map_err(|_| ClientError::Key("DEK 解包失败（KEK 版本或数据损坏）".into()))?;
        if plain.len() != 32 {
            return Err(ClientError::Key("DEK 长度异常".into()));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&plain);
        Ok(dek)
    }

    /// 备份：把 DPAPI 密文复制到指定路径（同一 Windows 用户才可恢复）。
    pub fn backup(&self, dest: &Path) -> Result<()> {
        let src = &self.path;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&src, dest)?;
        Ok(())
    }

    /// 恢复：校验备份可被当前 Windows 用户解开后再覆盖，避免写坏现有密钥链。
    pub fn restore(&mut self, src: &Path, registered: &[String]) -> Result<()> {
        if !src.is_file() {
            return Err(ClientError::Config("备份文件不存在".into()));
        }
        let raw = fs::read(src)?;
        let plain = dpapi::unprotect(&raw)
            .map_err(|_| ClientError::Key("备份无法解开（必须由同一 Windows 用户恢复）".into()))?;
        let data: KekFile = serde_json::from_slice(&plain)
            .map_err(|e| ClientError::Key(format!("备份内容非法: {e}")))?;
        if data.kek_id.is_empty() || data.records.is_empty() {
            return Err(ClientError::Key("备份内容不完整".into()));
        }
        if !registered.contains(&data.kek_id) || (!self.kek_id().is_empty() && self.kek_id() != data.kek_id) {
            return Err(ClientError::Key("此备份不属于当前设备，已保留原密钥。换机请在「企业与设备」申请授权。".into()));
        }
        if self.data.records.iter().any(|old| !data.records.iter().any(|r| {
            r.version == old.version && r.material == old.material && r.status == old.status
        })) {
            return Err(ClientError::Key("备份过旧或与当前密钥不一致，已取消恢复".into()));
        }
        // 先备份当前状态，再落盘新内容
        let current = &self.path;
        if current.exists() {
            let keep = current.with_extension("before-restore.bin");
            fs::copy(current, keep)?;
        }
        let restored = Self { data, path: current.clone(), protected_by_os: dpapi::OS_PROTECTED };
        restored.persist()?;
        *self = restored;
        Ok(())
    }
}

fn aad_of(kek_id: &str, version: u32) -> Vec<u8> {
    format!("PLMSEC-CLIENT-KEK-V1:{kek_id}:{version}").into_bytes()
}

fn new_kek_id() -> String {
    use rand::RngCore;
    let mut b = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut b);
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("kek-{hex}")
}
