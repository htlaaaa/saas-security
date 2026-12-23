//! 模式二：用户身份密钥对 + 企业共享 KEK 密钥包。
//!
//! 安全边界（必须严格遵守）：
//! - 用户私钥只在本机，以 DPAPI 密文落盘（`userkey.bin`），永不上传；
//! - 服务端只保存公钥、以及用公钥加密后的 KEK 密钥包（密文）；
//! - 共享 KEK 只在成员客户端内存中短暂出现，用于包装/解包文件 DEK；
//! - 私钥备份必须用独立口令加密（PBKDF2-HMAC-SHA256 + AES-256-GCM），
//!   不得使用平台可重置的登录密码；
//! - 任何摘要/认证校验失败都不得输出明文。

use crate::config::{base64_decode, base64_encode, ensure_home, now_ms};
use crate::dpapi;
use crate::error::{ClientError, Result};
use crate::keyprovider::{
    GrantOutcome, GrantState, KeyContext, KeyMode, KeyProvider, SecretDek, WrappedKey,
};
use crate::api::Api;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rsa::pkcs8::spki::EncodePublicKey;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;

const ENVELOPE_PREFIX: &str = "sk1";
const BACKUP_MAGIC: &[u8] = b"PLMSEC-UKB1";
const BACKUP_ITERATIONS: u32 = 200_000;
const KEK_CACHE_TTL_MS: i64 = 5 * 60 * 1000;

/// 本机用户身份（长期密钥对）。私钥只存在于内存与 DPAPI 文件中。
pub struct UserIdentity {
    key: RsaPrivateKey,
    pub public_key_b64: String,
    pub fingerprint: String,
    pub protected_by_os: bool,
    created_ms: i64,
    /// 按账号隔离的私钥文件路径（同一台电脑切换账号不会互相覆盖）
    path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IdentityFile {
    version: u32,
    created_ms: i64,
    private_der_b64: String,
    fingerprint: String,
}

impl UserIdentity {
    fn path_for(account: &str) -> Result<PathBuf> {
        let scope: String = format!("userkey-{}", account)
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' })
            .collect();
        Ok(ensure_home()?.join(scope))
    }

    /// 加载该账号身份；不存在则生成新密钥对。
    ///
    /// 旧版本只有 `userkey.bin`：仅当它属于 config.json 记录的上次账号时迁移，
    /// 防止切换账号后把上一账号的私钥当成新账号身份。
    pub fn load_or_create(account: &str) -> Result<Self> {
        let path = Self::path_for(account)?;
        if !path.exists() {
            let legacy = ensure_home()?.join("userkey.bin");
            if legacy.exists() {
                let belongs = crate::config::Profile::load()
                    .map(|p| crate::config::account_scope(&p.tenant_code, &p.username) == account)
                    .unwrap_or(false);
                if belongs {
                    fs::copy(&legacy, &path)?;
                }
            }
        }
        if let Some(id) = Self::load_at(&path)? {
            return Ok(id);
        }
        let key = RsaPrivateKey::new(&mut rand::thread_rng(), 2048)
            .map_err(|e| ClientError::Key(format!("用户密钥生成失败: {e}")))?;
        let id = Self::from_key(key, dpapi::OS_PROTECTED, now_ms(), path);
        id.persist()?;
        Ok(id)
    }

    fn load_at(path: &Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read(path)?;
        let plain = dpapi::unprotect(&raw)?;
        let f: IdentityFile = serde_json::from_slice(&plain)
            .map_err(|e| ClientError::Key(format!("用户私钥文件解析失败: {e}")))?;
        let der = base64_decode(&f.private_der_b64)?;
        let key = RsaPrivateKey::from_pkcs8_der(&der)
            .map_err(|e| ClientError::Key(format!("用户私钥解析失败: {e}")))?;
        Ok(Some(Self::from_key(
            key,
            dpapi::OS_PROTECTED,
            f.created_ms,
            path.to_path_buf(),
        )))
    }

    fn from_key(key: RsaPrivateKey, protected: bool, created_ms: i64, path: PathBuf) -> Self {
        let public = RsaPublicKey::from(&key);
        let der = public.to_public_key_der().map(|d| d.as_bytes().to_vec()).unwrap_or_default();
        // 指纹必须与服务端一致：SHA-256(SPKI DER) 前 16 字节，不能对 base64 文本求哈希
        let digest: [u8; 32] = Sha256::digest(&der).into();
        let fingerprint: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
        Self {
            key,
            public_key_b64: base64_encode(&der),
            fingerprint,
            protected_by_os: protected,
            created_ms,
            path,
        }
    }

    fn persist(&self) -> Result<()> {
        let der = self
            .key
            .to_pkcs8_der()
            .map_err(|e| ClientError::Key(format!("用户私钥导出失败: {e}")))?;
        let f = IdentityFile {
            version: 1,
            created_ms: self.created_ms,
            private_der_b64: base64_encode(der.as_bytes()),
            fingerprint: self.fingerprint.clone(),
        };
        let plain = serde_json::to_vec(&f)
            .map_err(|e| ClientError::Key(format!("用户私钥序列化失败: {e}")))?;
        let wrapped = dpapi::protect(&plain)?;
        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, &wrapped)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// 用口令加密私钥，返回可直接上传服务端的备份密文（服务端无法解开）。
    pub fn backup_blob(&self, passphrase: &str) -> Result<String> {
        if passphrase.trim().chars().count() < 8 {
            return Err(ClientError::Config("解锁口令至少 8 个字符".into()));
        }
        let der = self
            .key
            .to_pkcs8_der()
            .map_err(|e| ClientError::Key(format!("用户私钥导出失败: {e}")))?;
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 12];
        {
            use rand::RngCore;
            let mut rng = rand::thread_rng();
            rng.fill_bytes(&mut salt);
            rng.fill_bytes(&mut nonce);
        }
        let mut key = pbkdf2_sha256(passphrase.as_bytes(), &salt, BACKUP_ITERATIONS);
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|_| ClientError::Key("备份密钥派生失败".into()))?;
        let aad = backup_aad();
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: der.as_bytes(), aad: &aad })
            .map_err(|_| ClientError::Key("私钥备份加密失败".into()))?;
        key.zeroize();

        let mut out = Vec::with_capacity(BACKUP_MAGIC.len() + 4 + 16 + 12 + ct.len());
        out.extend_from_slice(BACKUP_MAGIC);
        out.extend_from_slice(&BACKUP_ITERATIONS.to_be_bytes());
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(base64_encode(&out))
    }

    /// 用口令解密服务端备份，并把本机身份替换为原私钥（换电脑恢复的关键一步）。
    pub fn restore_into(&mut self, blob_b64: &str, passphrase: &str, expected: &str) -> Result<()> {
        let raw = base64_decode(blob_b64)?;
        let head = BACKUP_MAGIC.len();
        if raw.len() < head + 4 + 16 + 12 + 16 || &raw[..head] != BACKUP_MAGIC {
            return Err(ClientError::Key("备份格式无法识别".into()));
        }
        let iterations = u32::from_be_bytes([raw[head], raw[head + 1], raw[head + 2], raw[head + 3]]);
        if !(10_000..=5_000_000).contains(&iterations) {
            return Err(ClientError::Key("备份迭代次数异常".into()));
        }
        let salt = &raw[head + 4..head + 20];
        let nonce = &raw[head + 20..head + 32];
        let ct = &raw[head + 32..];
        let mut key = pbkdf2_sha256(passphrase.as_bytes(), salt, iterations);
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|_| ClientError::Key("备份密钥派生失败".into()))?;
        let aad = backup_aad();
        let plain = cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
            .map_err(|_| ClientError::Key("口令错误或备份已损坏".into()))?;
        key.zeroize();
        let key = RsaPrivateKey::from_pkcs8_der(&plain)
            .map_err(|e| ClientError::Key(format!("备份中的私钥无法解析: {e}")))?;
        let restored = Self::from_key(key, dpapi::OS_PROTECTED, self.created_ms, self.path.clone());
        if restored.fingerprint != expected {
            return Err(ClientError::Key("备份与本企业登记的身份不匹配，已保留原身份".into()));
        }
        let saved = IdentityFile {
            version: 1,
            created_ms: self.created_ms,
            private_der_b64: base64_encode(&plain),
            fingerprint: restored.fingerprint.clone(),
        };
        let encoded = serde_json::to_vec(&saved)
            .map_err(|e| ClientError::Key(format!("用户私钥序列化失败: {e}")))?;
        let wrapped = dpapi::protect(&encoded)?;
        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, &wrapped)?;
        fs::rename(&tmp, &self.path)?;
        *self = restored;
        Ok(())
    }
}

fn backup_aad() -> Vec<u8> {
    b"PLMSEC-USERKEY-BACKUP-V1".to_vec()
}

/// 用成员公钥加密共享 KEK（服务端保存的密钥包）。
pub fn wrap_kek_for(public_key_b64: &str, kek: &[u8; 32]) -> Result<String> {
    let pub_key = RsaPublicKey::from_public_key_der(&base64_decode(public_key_b64)?)
        .map_err(|e| ClientError::Key(format!("成员公钥解析失败: {e}")))?;
    let ct = pub_key
        .encrypt(&mut rand::thread_rng(), Oaep::new::<Sha256>(), kek)
        .map_err(|e| ClientError::Key(format!("共享 KEK 加密失败: {e}")))?;
    Ok(base64_encode(&ct))
}

fn unwrap_kek_with(identity: &UserIdentity, envelope_b64: &str) -> Result<[u8; 32]> {
    let plain = identity
        .key
        .decrypt(Oaep::new::<Sha256>(), &base64_decode(envelope_b64)?)
        .map_err(|_| {
            ClientError::Key(
                "密钥包解封失败：本机私钥与该密钥包不匹配，请恢复原私钥或让管理员重新授权".into(),
            )
        })?;
    if plain.len() != 32 {
        return Err(ClientError::Key("密钥包内容长度异常".into()));
    }
    let mut kek = [0u8; 32];
    kek.copy_from_slice(&plain);
    Ok(kek)
}

/// 共享 KEK 包装 DEK 的信封（与单机 KEK 的 `ck1` 严格区分）。
pub fn wrap_dek(kek: &[u8; 32], kek_id: &str, version: u32, dek: &[u8]) -> Result<String> {
    if dek.len() != 32 {
        return Err(ClientError::Key("DEK 必须为 32 字节".into()));
    }
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|_| ClientError::Key("KEK 无效".into()))?;
    let mut nonce = [0u8; 12];
    {
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut nonce);
    }
    let aad = shared_aad(kek_id, version);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: dek, aad: &aad })
        .map_err(|_| ClientError::Key("DEK 包装失败".into()))?;
    Ok(format!(
        "{ENVELOPE_PREFIX}:{kek_id}:{version}:{}:{}",
        base64_encode(&nonce),
        base64_encode(&ct)
    ))
}

pub fn unwrap_dek(kek: &[u8; 32], kek_id: &str, envelope: &str) -> Result<[u8; 32]> {
    let mut parts = envelope.split(':');
    let prefix = parts.next().unwrap_or_default();
    let id = parts.next().unwrap_or_default();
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
    if id != kek_id {
        return Err(ClientError::Key("Wrapped DEK 属于其他版本的共享 KEK".into()));
    }
    let nonce = base64_decode(nonce_b64)?;
    if nonce.len() != 12 {
        return Err(ClientError::Key("nonce 长度异常".into()));
    }
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|_| ClientError::Key("KEK 无效".into()))?;
    let aad = shared_aad(kek_id, version);
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: &base64_decode(ct_b64)?, aad: &aad },
        )
        .map_err(|_| ClientError::Key("DEK 解包失败（KEK 版本或数据损坏）".into()))?;
    if plain.len() != 32 {
        return Err(ClientError::Key("DEK 长度异常".into()));
    }
    let mut dek = [0u8; 32];
    dek.copy_from_slice(&plain);
    Ok(dek)
}

fn shared_aad(kek_id: &str, version: u32) -> Vec<u8> {
    format!("PLMSEC-SHARED-KEK-V1:{kek_id}:{version}").into_bytes()
}

/// 生成新的共享 KEK 编号（客户端生成，服务端只接收编号）。
pub fn new_kek_id() -> String {
    use rand::RngCore;
    let mut b = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut b);
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("skek-{hex}")
}

/// 生成 32 字节随机共享 KEK / DEK。
pub fn random_key32() -> [u8; 32] {
    use rand::RngCore;
    let mut k = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut k);
    k
}

// ==================== 密钥提供者（上传/下载共用） ====================

/// 模式二 provider：用企业共享 KEK 包装/解包 DEK。
///
/// KEK 来自「我的密钥包 + 本机私钥」，任何情况下都不经过服务端解密接口。
pub struct SharedKeyProvider {
    identity: Arc<Mutex<UserIdentity>>,
    cache: Mutex<HashMap<String, ([u8; 32], i64)>>,
}

impl SharedKeyProvider {
    pub fn new(identity: Arc<Mutex<UserIdentity>>) -> Self {
        Self { identity, cache: Mutex::new(HashMap::new()) }
    }

    pub fn clear(&self) {
        if let Ok(mut c) = self.cache.lock() {
            for (_, (mut k, _)) in c.drain() {
                k.zeroize();
            }
        }
    }

    fn cache_key(kek_id: &str, version: u32) -> String {
        format!("{kek_id}:{version}")
    }

    fn cached(&self, kek_id: &str, version: u32) -> Option<[u8; 32]> {
        let now = now_ms();
        let mut c = self.cache.lock().ok()?;
        let entry = c.get(&Self::cache_key(kek_id, version))?;
        if entry.1 + KEK_CACHE_TTL_MS < now {
            if let Some((mut k, _)) = c.remove(&Self::cache_key(kek_id, version)) {
                k.zeroize();
            }
            return None;
        }
        Some(entry.0)
    }

    fn remember(&self, kek_id: &str, version: u32, kek: [u8; 32]) {
        if let Ok(mut c) = self.cache.lock() {
            if let Some((mut old, _)) = c.insert(Self::cache_key(kek_id, version), (kek, now_ms())) {
                old.zeroize();
            }
        }
    }

    /// 供启用/轮换流程写入刚生成的共享 KEK（避免立即回读密钥包）。
    pub fn remember_public(&self, kek_id: &str, version: u32, kek: [u8; 32]) {
        self.remember(kek_id, version, kek);
    }

    /// 从服务端取回密钥包并用本机私钥解封指定版本的共享 KEK。
    pub fn kek_for(&self, api: &Api, kek_id: &str, version: u32) -> Result<[u8; 32]> {
        if let Some(k) = self.cached(kek_id, version) {
            return Ok(k);
        }
        let me = api.keys_me()?;
        let envelopes = me
            .get("shared")
            .and_then(|s| s.get("myEnvelopes"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let found = envelopes
            .iter()
            .find(|e| {
                e.get("version").and_then(|v| v.as_u64()) == Some(version as u64)
                    && e.get("kekId").and_then(|v| v.as_str()) == Some(kek_id)
            })
            .ok_or_else(|| {
                ClientError::Key(
                    "本账号没有该版本的企业共享密钥包：请让企业管理员在「团队密钥」中授权，或恢复原私钥"
                        .into(),
                )
            })?;
        let envelope = found
            .get("envelope")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ClientError::Format("密钥包内容缺失".into()))?;
        let identity = self
            .identity
            .lock()
            .map_err(|_| ClientError::Key("本机身份状态锁失败".into()))?;
        let kek = unwrap_kek_with(&identity, envelope)?;
        drop(identity);
        self.remember(kek_id, version, kek);
        Ok(kek)
    }

    /// 当前账号应使用的共享 KEK（活动版本，用于新文件上传）。
    pub fn active_kek(&self, api: &Api) -> Result<(String, u32, [u8; 32])> {
        let me = api.keys_me()?;
        let shared = me.get("shared").cloned().unwrap_or(serde_json::Value::Null);
        let kek_id = shared
            .get("kekId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ClientError::Config(
                    "企业尚未启用共享密钥：请先在本机「团队密钥」页启用企业加密".into(),
                )
            })?
            .to_string();
        let version = shared
            .get("activeVersion")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        if version == 0 {
            return Err(ClientError::Config("企业共享密钥版本异常，请刷新后重试".into()));
        }
        let kek = self.kek_for(api, &kek_id, version)?;
        Ok((kek_id, version, kek))
    }
}

impl KeyProvider for SharedKeyProvider {
    fn mode(&self) -> KeyMode {
        KeyMode::SharedKek
    }

    fn wrap_dek(&self, api: &Api, dek: &[u8], _ctx: &KeyContext) -> Result<WrappedKey> {
        let (kek_id, version, kek) = self.active_kek(api)?;
        let envelope = wrap_dek(&kek, &kek_id, version, dek)?;
        let mut k = kek;
        k.zeroize();
        Ok(WrappedKey {
            mode: KeyMode::SharedKek,
            header_name: "X-Dek-Wrapped".to_string(),
            header_value: envelope,
            key_ref: format!("{kek_id}v{version}"),
            kek_id,
            kek_version: version,
        })
    }

    fn unwrap_dek(&self, api: &Api, ctx: &KeyContext) -> Result<GrantState> {
        let meta = api.wrapped_dek(&ctx.file_id)?;
        let kek_id = meta
            .get("kekId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ClientError::Format("服务端未返回共享 KEK 编号".into()))?
            .to_string();
        let version = meta
            .get("kekVersion")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        if version == 0 {
            return Err(ClientError::Format("服务端未返回共享 KEK 版本".into()));
        }
        let wrapped = meta
            .get("wrappedDek")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ClientError::Format("服务端未返回 Wrapped DEK".into()))?;
        let mut kek = self.kek_for(api, &kek_id, version)?;
        let dek = unwrap_dek(&kek, &kek_id, wrapped);
        kek.zeroize();
        let dek = dek?;
        let s = |k: &str| {
            meta.get(k)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let n = |k: &str| meta.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
        Ok(GrantState::Granted(GrantOutcome {
            dek: SecretDek::new(dek),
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
            "企业共享密钥文件由本机密钥包直接解封，不需要审批换取接口".into(),
        ))
    }
}

// ==================== PBKDF2-HMAC-SHA256（避免新增依赖） ====================

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let d: [u8; 32] = Sha256::digest(key).into();
        block[..32].copy_from_slice(&d);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let mut inner_in = Vec::with_capacity(64 + data.len());
    inner_in.extend_from_slice(&ipad);
    inner_in.extend_from_slice(data);
    let inner: [u8; 32] = Sha256::digest(&inner_in).into();
    let mut outer_in = Vec::with_capacity(96);
    outer_in.extend_from_slice(&opad);
    outer_in.extend_from_slice(&inner);
    Sha256::digest(&outer_in).into()
}

fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut first = Vec::with_capacity(salt.len() + 4);
    first.extend_from_slice(salt);
    first.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &first);
    let mut out = u;
    for _ in 1..iterations.max(1) {
        u = hmac_sha256(password, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

/// 备份文件（可选落盘副本）：只保存口令加密后的密文。
pub fn write_backup_file(blob_b64: &str, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut data = b"PLMSEC-USERKEY-BACKUP-V1\n".to_vec();
    data.extend_from_slice(blob_b64.as_bytes());
    fs::write(dest, data)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_rfc4231_case1() {
        // RFC 4231 Test Case 1
        let key = vec![0x0bu8; 20];
        let data = b"Hi There";
        let out = hmac_sha256(&key, data);
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    }

    #[test]
    fn kek_and_dek_envelope_roundtrip() {
        let kek = random_key32();
        let dek = random_key32();
        let env = wrap_dek(&kek, "skek-test", 1, &dek).unwrap();
        assert_eq!(unwrap_dek(&kek, "skek-test", &env).unwrap(), dek);
        // 跨 KEK 解包必须失败
        let other = random_key32();
        assert!(unwrap_dek(&other, "skek-test", &env).is_err());
    }
}
