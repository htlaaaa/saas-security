//! 本地目录、配置与设备身份（私钥经 DPAPI 保护）。

use crate::dpapi;
use crate::error::{ClientError, Result};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::pkcs8::spki::EncodePublicKey;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

/// 客户端数据根目录：优先 `PLMSEC_HOME`，否则 `%APPDATA%\PLMSecurity`。
pub fn home() -> PathBuf {
    if let Ok(h) = std::env::var("PLMSEC_HOME") {
        if !h.trim().is_empty() {
            return PathBuf::from(h);
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("PLMSecurity");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".plmsec");
    }
    PathBuf::from(".plmsec")
}

pub fn ensure_home() -> Result<PathBuf> {
    let dir = home();
    fs::create_dir_all(dir.join("vault"))?;
    fs::create_dir_all(dir.join("cache"))?;
    Ok(dir)
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

// ==================== 连接配置（不含任何密钥） ====================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Profile {
    pub server_url: String,
    pub tenant_code: String,
    pub username: String,
    pub device_id: String,
    pub device_name: String,
    pub user_id: String,
    pub last_connected_at: Option<i64>,
}

impl Profile {
    fn path() -> Result<PathBuf> {
        Ok(ensure_home()?.join("config.json"))
    }

    pub fn load() -> Option<Profile> {
        let p = Self::path().ok()?;
        let data = fs::read(p).ok()?;
        serde_json::from_slice(&data).ok()
    }

    pub fn save(&self) -> Result<()> {
        let data = serde_json::to_vec_pretty(self).map_err(|e| ClientError::Format(e.to_string()))?;
        write_atomic(&Self::path()?, &data)
    }

    pub fn clear() -> Result<()> {
        let p = Self::path()?;
        if p.exists() {
            fs::remove_file(p)?;
        }
        Ok(())
    }
}

// ==================== 会话令牌（DPAPI 保护） ====================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionState {
    pub token: String,
    pub user_id: String,
    pub device_id: String,
    pub expires_at_ms: i64,
}

impl SessionState {
    fn path() -> Result<PathBuf> {
        Ok(ensure_home()?.join("session.bin"))
    }

    pub fn load() -> Option<SessionState> {
        let p = Self::path().ok()?;
        let raw = fs::read(p).ok()?;
        let plain = dpapi::unprotect(&raw).ok()?;
        serde_json::from_slice(&plain).ok()
    }

    pub fn save(&self) -> Result<()> {
        let plain = serde_json::to_vec(self).map_err(|e| ClientError::Format(e.to_string()))?;
        let wrapped = dpapi::protect(&plain)?;
        write_atomic(&Self::path()?, &wrapped)
    }

    pub fn clear() {
        if let Ok(p) = Self::path() {
            let _ = fs::remove_file(p);
        }
    }

    pub fn valid(&self) -> bool {
        let now = now_ms();
        !self.token.is_empty() && self.expires_at_ms > now + 30_000
    }
}

// ==================== 设备身份 ====================

/// 设备身份：RSA-2048。私钥只以 DPAPI 密文落盘。
pub struct DeviceIdentity {
    private_key: RsaPrivateKey,
    pub public_key_spki_b64: String,
    pub fingerprint: String,
    pub protected_by_os: bool,
}

impl DeviceIdentity {
    fn path() -> Result<PathBuf> {
        Ok(ensure_home()?.join("device.key"))
    }

    /// 加载已有设备私钥；不存在则生成并 DPAPI 保护保存。
    pub fn load_or_create() -> Result<Self> {
        let path = Self::path()?;
        if path.exists() {
            let raw = fs::read(&path)?;
            let der = dpapi::unprotect(&raw)?;
            let key = RsaPrivateKey::from_pkcs8_der(&der)
                .map_err(|e| ClientError::Key(format!("设备私钥解析失败: {e}")))?;
            return Ok(Self::from_key(key, dpapi::OS_PROTECTED));
        }
        let key = RsaPrivateKey::new(&mut rand::thread_rng(), 2048)
            .map_err(|e| ClientError::Key(format!("设备密钥生成失败: {e}")))?;
        let der = key
            .to_pkcs8_der()
            .map_err(|e| ClientError::Key(format!("设备私钥导出失败: {e}")))?;
        let wrapped = dpapi::protect(der.as_bytes())?;
        write_atomic(&path, &wrapped)?;
        Ok(Self::from_key(key, dpapi::OS_PROTECTED))
    }

    /// 重新生成设备密钥（设备重新注册/私钥损坏时）。
    pub fn regenerate() -> Result<Self> {
        let path = Self::path()?;
        let _ = fs::remove_file(&path);
        Self::load_or_create()
    }

    fn from_key(key: RsaPrivateKey, protected_by_os: bool) -> Self {
        let public = RsaPublicKey::from(&key);
        let spki = public
            .to_public_key_der()
            .map(|d| base64_encode(d.as_bytes()))
            .unwrap_or_default();
        let digest: [u8; 32] = Sha256::digest(spki.as_bytes()).into();
        let fingerprint = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
        Self {
            private_key: key,
            public_key_spki_b64: spki,
            fingerprint,
            protected_by_os,
        }
    }

    pub fn private_key(&self) -> &RsaPrivateKey {
        &self.private_key
    }

    /// 设备签名：对 `deviceId\nnonce\nts`（登录）或 `fileId\nnonce\nts`（授权）做 SHA256withRSA。
    pub fn sign(&self, payload: &str) -> Result<String> {
        use rsa::pkcs1v15::SigningKey;
        use rsa::signature::{SignatureEncoding, Signer};
        let signing = SigningKey::<Sha256>::new(self.private_key.clone());
        let sig = signing.sign(payload.as_bytes());
        Ok(base64_encode(&sig.to_bytes()))
    }
}

pub fn base64_encode(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn base64_decode(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| ClientError::Format(format!("base64 解码失败: {e}")))
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 生成请求 nonce（16 字节 hex）。
pub fn random_nonce() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}
