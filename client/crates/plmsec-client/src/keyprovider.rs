//! 密钥提供者抽象：同一套上传/下载代码，按文件的密钥模式选择 DEK 包装/解包实现。
//!
//! 两种模式（文件创建时确定，之后不得混用）：
//! - [`KeyMode::ServerManaged`] 服务端托管：DEK 由服务端传输公钥包裹，服务端 KEK 入库；
//!   下载时走 `grants/request`（AUTO）或 `grants/exchange`（APPROVAL）。**服务端具备解密能力**。
//! - [`KeyMode::ClientManaged`] 客户端托管：KEK 只存在本机（DPAPI 保护），
//!   Wrapped DEK 由本机 KEK 加密后交给服务端保存，服务端无法解包；
//!   服务端需要解密时必须先通过 WebSocket 反向申请授权。

use crate::api::Api;
use crate::client_kek::ClientKek;
use crate::config::{base64_decode, base64_encode, now_ms, random_nonce};
use crate::error::{ClientError, Result};
use rsa::pkcs8::{DecodePublicKey, EncodePublicKey};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;

/// 密钥模式。序列化为服务端 `sec_file.key_mode` 的取值，不得随意改名。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyMode {
    #[serde(rename = "SERVER_MANAGED")]
    ServerManaged,
    #[serde(rename = "CLIENT_MANAGED")]
    ClientManaged,
    /// 模式二：企业共享 KEK（成员各自持有密钥包，跨设备可解）
    #[serde(rename = "SHARED_KEK")]
    SharedKek,
}

impl KeyMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            KeyMode::ServerManaged => "SERVER_MANAGED",
            KeyMode::ClientManaged => "CLIENT_MANAGED",
            KeyMode::SharedKek => "SHARED_KEK",
        }
    }

    /// 兼容历史数据（旧版本写入的 PLATFORM / CUSTOMER）。
    pub fn parse(s: &str) -> Option<KeyMode> {
        match s.trim().to_ascii_uppercase().as_str() {
            "SERVER_MANAGED" | "PLATFORM" => Some(KeyMode::ServerManaged),
            "CLIENT_MANAGED" | "CUSTOMER" => Some(KeyMode::ClientManaged),
            "SHARED_KEK" => Some(KeyMode::SharedKek),
            _ => None,
        }
    }
}

/// 一次加密/解密所需的上下文（不含任何密钥材料）。
#[derive(Debug, Clone)]
pub struct KeyContext {
    pub file_id: String,
    pub file_name: String,
    pub tenant_code: String,
    pub device_id: String,
}

/// 用于上传的 Wrapped DEK：以请求头的形式交给服务端。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedKey {
    pub mode: KeyMode,
    pub header_name: String,
    pub header_value: String,
    pub key_ref: String,
    /// 包装 DEK 所用 KEK 的编号与版本（服务端据此校验归属；平台托管为空）
    pub kek_id: String,
    pub kek_version: u32,
}

/// 明文 DEK 的内存载体：离开作用域即清零，不实现序列化、不落盘。
pub struct SecretDek {
    bytes: [u8; 32],
}

impl SecretDek {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn from_slice(src: &[u8]) -> Result<Self> {
        if src.len() != 32 {
            return Err(ClientError::Key("DEK 长度异常".into()));
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(src);
        Ok(Self { bytes })
    }

    pub fn expose(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for SecretDek {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// 授权结果（已解包出 DEK，或等待人工审批）。
pub struct GrantOutcome {
    pub dek: SecretDek,
    pub grant_id: String,
    pub plain_sha256: String,
    pub plain_size: i64,
    pub chunk_size: i64,
    pub chunk_count: i64,
    pub format_version: i64,
    pub expires_at: String,
}

pub enum GrantState {
    Granted(GrantOutcome),
    /// 审批模式：申请单已创建，等待审批后调用 [`KeyProvider::exchange_dek`]。
    PendingApproval { request_no: String },
}

/// 密钥提供者：上传时包装 DEK，下载时申请授权并解包 DEK。
///
/// 平台模式的解包必须经服务端授权接口，因此 `api` 由调用方传入（provider 自身不持有会话）。
pub trait KeyProvider: Send + Sync {
    fn mode(&self) -> KeyMode;

    /// 上传前包装 DEK（平台模式：服务端传输公钥 RSA-OAEP）。
    fn wrap_dek(&self, api: &Api, dek: &[u8], ctx: &KeyContext) -> Result<WrappedKey>;

    /// 下载前申请授权。AUTO 直接返回 DEK；APPROVAL 返回待审批申请单号。
    fn unwrap_dek(&self, api: &Api, ctx: &KeyContext) -> Result<GrantState>;

    /// 审批通过后换取 DEK。仅对本次进程内发起过的申请有效（临时私钥不落盘）。
    fn exchange_dek(&self, api: &Api, ctx: &KeyContext, request_no: &str) -> Result<GrantOutcome>;
}

// ==================== 平台托管 ====================

struct PendingGrant {
    key: RsaPrivateKey,
    file_id: String,
    created_ms: i64,
}

/// 服务端托管：复用服务端 `transport-key` + `grants/request` + `grants/exchange`。
pub struct PlatformKeyProvider {
    /// 待审批申请：requestNo → 本次解密用的临时 RSA 私钥（只在内存，进程退出即失效）。
    pending: Mutex<HashMap<String, PendingGrant>>,
}

impl Default for PlatformKeyProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformKeyProvider {
    pub fn new() -> Self {
        Self { pending: Mutex::new(HashMap::new()) }
    }

    /// 丢弃全部待审批申请（退出登录/切换账号时调用）。
    pub fn clear_pending(&self) {
        if let Ok(mut m) = self.pending.lock() {
            m.clear();
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending.lock().map(|m| m.len()).unwrap_or(0)
    }

    fn ephemeral_key() -> Result<RsaPrivateKey> {
        RsaPrivateKey::new(&mut rand::thread_rng(), 2048)
            .map_err(|e| ClientError::Key(format!("临时密钥生成失败: {e}")))
    }

    fn public_b64(key: &RsaPrivateKey) -> Result<String> {
        let pubkey = RsaPublicKey::from(key);
        let der = pubkey
            .to_public_key_der()
            .map_err(|e| ClientError::Key(format!("公钥导出失败: {e}")))?;
        Ok(base64_encode(der.as_bytes()))
    }

    fn sign(key: &RsaPrivateKey, payload: &str) -> Result<String> {
        use rsa::pkcs1v15::SigningKey;
        use rsa::signature::{SignatureEncoding, Signer};
        let sk = SigningKey::<Sha256>::new(key.clone());
        Ok(base64_encode(&sk.sign(payload.as_bytes()).to_bytes()))
    }

    fn decrypt_dek(key: &RsaPrivateKey, wrapped_b64: &str) -> Result<SecretDek> {
        let plain = key
            .decrypt(Oaep::new::<Sha256>(), &base64_decode(wrapped_b64)?)
            .map_err(|e| ClientError::Key(format!("DEK 解包失败: {e}")))?;
        SecretDek::from_slice(&plain)
    }

    fn parse_outcome(g: &serde_json::Value, dek: SecretDek) -> GrantOutcome {
        let s = |k: &str| {
            g.get(k)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let n = |k: &str| g.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
        GrantOutcome {
            dek,
            grant_id: s("grantId"),
            plain_sha256: s("plainSha256"),
            plain_size: n("plainSize"),
            chunk_size: n("chunkSize"),
            chunk_count: n("chunkCount"),
            format_version: n("formatVersion"),
            expires_at: s("expiresAt"),
        }
    }
}

impl KeyProvider for PlatformKeyProvider {
    fn mode(&self) -> KeyMode {
        KeyMode::ServerManaged
    }

    fn wrap_dek(&self, api: &Api, dek: &[u8], _ctx: &KeyContext) -> Result<WrappedKey> {
        let tk = api.transport_key()?;
        let pub_b64 = tk
            .get("publicKey")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ClientError::Format("传输公钥缺失".into()))?;
        let key_ref = tk
            .get("keyName")
            .and_then(|v| v.as_str())
            .or_else(|| tk.get("keyId").and_then(|v| v.as_str()))
            .unwrap_or("transport")
            .to_string();
        let pubkey = RsaPublicKey::from_public_key_der(&base64_decode(pub_b64)?)
            .map_err(|e| ClientError::Key(format!("传输公钥解析失败: {e}")))?;
        let wrapped = pubkey
            .encrypt(&mut rand::thread_rng(), Oaep::new::<Sha256>(), dek)
            .map_err(|e| ClientError::Key(format!("DEK 包裹失败: {e}")))?;
        Ok(WrappedKey {
            mode: KeyMode::ServerManaged,
            header_name: "X-Dek-Wrapped".to_string(),
            header_value: base64_encode(&wrapped),
            key_ref,
            kek_id: String::new(),
            kek_version: 0,
        })
    }

    fn unwrap_dek(&self, api: &Api, ctx: &KeyContext) -> Result<GrantState> {
        let session = Self::ephemeral_key()?;
        let pub_b64 = Self::public_b64(&session)?;
        let nonce = random_nonce();
        let ts = now_ms();
        let payload = format!("{}\n{}\n{}", ctx.file_id, nonce, ts);
        let signature = Self::sign(&session, &payload)?;

        let g = api.grant_request(&ctx.file_id, &pub_b64, &nonce, ts, &signature)?;

        if let Some(request_no) = g.get("requestNo").and_then(|v| v.as_str()) {
            // APPROVAL 模式：保留临时私钥，等待审批后 exchange
            if let Ok(mut m) = self.pending.lock() {
                m.insert(
                    request_no.to_string(),
                    PendingGrant {
                        key: session,
                        file_id: ctx.file_id.clone(),
                        created_ms: now_ms(),
                    },
                );
            }
            return Ok(GrantState::PendingApproval {
                request_no: request_no.to_string(),
            });
        }

        let wrapped_b64 = g
            .get("wrappedDek")
            .and_then(|v| v.as_str())
            .ok_or(ClientError::Api {
                code: 40302,
                message: "授权未通过（设备或权限可能已失效）".to_string(),
            })?;
        let dek = Self::decrypt_dek(&session, wrapped_b64)?;
        Ok(GrantState::Granted(Self::parse_outcome(&g, dek)))
    }

    fn exchange_dek(&self, api: &Api, ctx: &KeyContext, request_no: &str) -> Result<GrantOutcome> {
        let pending = self
            .pending
            .lock()
            .ok()
            .and_then(|mut m| m.remove(request_no));
        let Some(p) = pending else {
            return Err(ClientError::Config(
                "审批申请已过期（客户端重启后需重新发起申请）".into(),
            ));
        };
        if p.file_id != ctx.file_id {
            return Err(ClientError::Config("申请单与文件不匹配".into()));
        }
        let pub_b64 = Self::public_b64(&p.key)?;
        let nonce = random_nonce();
        let ts = now_ms();
        let payload = format!("{}\n{}\n{}", ctx.file_id, nonce, ts);
        let signature = Self::sign(&p.key, &payload)?;
        let g = api.grant_exchange(request_no, &pub_b64, &nonce, ts, &signature)?;
        let wrapped_b64 = g
            .get("wrappedDek")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ClientError::Format("授权响应缺少 wrappedDek".into()))?;
        let dek = Self::decrypt_dek(&p.key, wrapped_b64)?;
        let _ = p.created_ms;
        Ok(Self::parse_outcome(&g, dek))
    }
}

// ==================== 客户端托管（本机 KEK） ====================

/// 客户端托管：KEK 只在本机（DPAPI 保护），服务端只保存被它包装的 Wrapped DEK。
///
/// - 上传：本机 KEK 包装 DEK（AES-256-GCM），信封字符串交给服务端；
/// - 下载：向服务端取回自己的 Wrapped DEK，本机 KEK 解包，绝不经过服务端解密。
pub struct ClientManagedKeyProvider {
    kek: Arc<Mutex<ClientKek>>,
}

impl ClientManagedKeyProvider {
    pub fn new(kek: Arc<Mutex<ClientKek>>) -> Self {
        Self { kek }
    }

    fn with_kek<T>(&self, f: impl FnOnce(&ClientKek) -> Result<T>) -> Result<T> {
        let k = self
            .kek
            .lock()
            .map_err(|_| ClientError::Key("本机 KEK 状态锁失败".into()))?;
        f(&k)
    }

    pub fn kek_id(&self) -> String {
        self.with_kek(|k| Ok(k.kek_id().to_string()))
            .unwrap_or_default()
    }

    pub fn kek_version(&self) -> u32 {
        self.with_kek(|k| Ok(k.active_version())).unwrap_or(0)
    }
}

impl KeyProvider for ClientManagedKeyProvider {
    fn mode(&self) -> KeyMode {
        KeyMode::ClientManaged
    }

    fn wrap_dek(&self, _api: &Api, dek: &[u8], _ctx: &KeyContext) -> Result<WrappedKey> {
        let (envelope, key_ref, kek_id, version) = self.with_kek(|k| {
            Ok((
                k.wrap_active(dek)?,
                format!("{}v{}", k.kek_id(), k.active_version()),
                k.kek_id().to_string(),
                k.active_version(),
            ))
        })?;
        Ok(WrappedKey {
            mode: KeyMode::ClientManaged,
            header_name: "X-Dek-Wrapped".to_string(),
            header_value: envelope,
            key_ref,
            kek_id,
            kek_version: version,
        })
    }

    fn unwrap_dek(&self, api: &Api, ctx: &KeyContext) -> Result<GrantState> {
        let meta = api.wrapped_dek(&ctx.file_id)?;
        let wrapped = meta
            .get("wrappedDek")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ClientError::Format("服务端未返回 Wrapped DEK".into()))?;
        let dek = SecretDek::new(self.with_kek(|k| k.unwrap(wrapped))?);
        let s = |k: &str| {
            meta.get(k)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let n = |k: &str| meta.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
        Ok(GrantState::Granted(GrantOutcome {
            dek,
            grant_id: String::new(),
            plain_sha256: s("plainSha256"),
            plain_size: n("plainSize"),
            chunk_size: n("chunkSize"),
            chunk_count: n("chunkCount"),
            format_version: n("formatVersion"),
            expires_at: String::new(),
        }))
    }

    fn exchange_dek(&self, _api: &Api, _ctx: &KeyContext, _request_no: &str) -> Result<GrantOutcome> {
        Err(ClientError::Config(
            "客户端托管文件直接由本机 KEK 解包，不使用审批换取接口".into(),
        ))
    }
}
