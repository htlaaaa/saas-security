//! 客户端 Key Agent：企业侧 KEK 与本地密钥保险箱。
//!
//! 职责边界（必须如实说明）：
//! - 这里的 KEK 属于**客户端/企业侧**，DPAPI 保护，用于包装"本机解密过的文件 DEK"，
//!   支撑密钥备份、离线重开与轮换。
//! - 它与服务端 OpenBao 中的租户 KEK **不是同一把密钥**：服务端 KEK 负责入库时的
//!   DEK 包装（兼容模式），客户端 KEK 负责本机密钥托管。两者互不替代。
//! - 客户端从不把 KEK 或明文 DEK 上传给 SaaS。上传时 DEK 只用服务端传输公钥包裹。

use crate::config::{base64_decode, base64_encode, ensure_home, now_ms};
use crate::dpapi;
use crate::error::{ClientError, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;

const AAD: &[u8] = b"PLMSEC-KEK-V1";
const KEK_LEN: usize = 32;
const _: () = assert!(KEK_LEN == 32);

/// 被 KEK 包装后的 DEK（可安全落盘）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedDek {
    pub key_id: String,
    pub nonce: String,
    pub ciphertext: String,
}

pub struct KeyAgent {
    kek: [u8; KEK_LEN],
    key_id: String,
    protected_by_os: bool,
}

impl KeyAgent {
    fn path() -> Result<PathBuf> {
        Ok(ensure_home()?.join("agent.key"))
    }

    pub fn load_or_create() -> Result<Self> {
        let path = Self::path()?;
        if path.exists() {
            let raw = fs::read(&path)?;
            let plain = dpapi::unprotect(&raw)?;
            if plain.len() != KEK_LEN {
                return Err(ClientError::Key("企业 KEK 长度异常".into()));
            }
            let mut kek = [0u8; KEK_LEN];
            kek.copy_from_slice(&plain);
            let key_id = Self::id_of(&kek);
            return Ok(Self { kek, key_id, protected_by_os: dpapi::OS_PROTECTED });
        }
        let mut kek = [0u8; KEK_LEN];
        {
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut kek);
        }
        Self::persist(&kek)?;
        let key_id = Self::id_of(&kek);
        Ok(Self { kek, key_id, protected_by_os: dpapi::OS_PROTECTED })
    }

    fn persist(kek: &[u8; KEK_LEN]) -> Result<()> {
        let path = Self::path()?;
        let wrapped = dpapi::protect(kek)?;
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, &wrapped)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    fn id_of(kek: &[u8; KEK_LEN]) -> String {
        let d: [u8; 32] = Sha256::digest(kek).into();
        d[..8].iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn protected_by_os(&self) -> bool {
        self.protected_by_os
    }

    /// 用企业 KEK 包装 DEK（AES-256-GCM，随机 nonce，AAD 固定）。
    pub fn wrap_dek(&self, dek: &[u8]) -> Result<WrappedDek> {
        if dek.len() != 32 {
            return Err(ClientError::Key("DEK 必须为 32 字节".into()));
        }
        let cipher = Aes256Gcm::new_from_slice(&self.kek)
            .map_err(|_| ClientError::Key("KEK 无效".into()))?;
        let mut nonce = [0u8; 12];
        {
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut nonce);
        }
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: dek, aad: AAD })
            .map_err(|_| ClientError::Key("DEK 包装失败".into()))?;
        Ok(WrappedDek {
            key_id: self.key_id.clone(),
            nonce: base64_encode(&nonce),
            ciphertext: base64_encode(&ct),
        })
    }

    pub fn unwrap_dek(&self, w: &WrappedDek) -> Result<[u8; 32]> {
        if w.key_id != self.key_id {
            return Err(ClientError::Key("密钥版本不匹配（KEK 已轮换）".into()));
        }
        let nonce = base64_decode(&w.nonce)?;
        let ct = base64_decode(&w.ciphertext)?;
        if nonce.len() != 12 {
            return Err(ClientError::Key("nonce 长度异常".into()));
        }
        let cipher = Aes256Gcm::new_from_slice(&self.kek)
            .map_err(|_| ClientError::Key("KEK 无效".into()))?;
        let plain = cipher
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad: AAD })
            .map_err(|_| ClientError::Key("DEK 解包失败（KEK 或数据损坏）".into()))?;
        if plain.len() != 32 {
            return Err(ClientError::Key("DEK 长度异常".into()));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&plain);
        Ok(dek)
    }

    /// 轮换企业 KEK：用旧 KEK 解出全部 DEK，用新 KEK 重包装写回，最后才替换 KEK 文件。
    /// 任一条目失败都会回滚 KEK 文件，避免"密钥换了、条目解不开"。
    pub fn rotate(&mut self) -> Result<usize> {
        use rand::RngCore;

        let entries = Vault::list()?;
        let mut plains: Vec<(VaultEntry, [u8; KEK_LEN])> = Vec::with_capacity(entries.len());
        for e in entries {
            let dek = self.unwrap_dek(&e.key)?;
            plains.push((e, dek));
        }

        let old_path = Self::path()?;
        let backup = old_path.with_extension("bak");
        fs::copy(&old_path, &backup)?;

        let mut new_kek = [0u8; KEK_LEN];
        rand::thread_rng().fill_bytes(&mut new_kek);
        let new_id = Self::id_of(&new_kek);
        let new_agent = KeyAgent {
            kek: new_kek,
            key_id: new_id.clone(),
            protected_by_os: self.protected_by_os,
        };

        let mut count = 0usize;
        for (mut e, dek) in plains {
            let wrapped = match new_agent.wrap_dek(&dek) {
                Ok(w) => w,
                Err(err) => {
                    let _ = fs::copy(&backup, &old_path);
                    return Err(err);
                }
            };
            e.key = wrapped;
            e.saved_at_ms = now_ms();
            if let Err(err) = Vault::save(&e) {
                let _ = fs::copy(&backup, &old_path);
                return Err(err);
            }
            count += 1;
        }

        Self::persist(&new_kek)?;
        self.kek = new_kek;
        self.key_id = new_id;
        let _ = fs::remove_file(&backup);
        Ok(count)
    }
}

/// 本地密钥保险箱条目（只保存被 KEK 包装的 DEK，绝不落明文）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntry {
    pub file_id: String,
    pub file_name: String,
    pub key: WrappedDek,
    pub plain_sha256: String,
    pub saved_at_ms: i64,
}

pub struct Vault;

impl Vault {
    fn dir() -> Result<PathBuf> {
        Ok(ensure_home()?.join("vault"))
    }

    fn path_of(file_id: &str) -> Result<PathBuf> {
        let safe: String = file_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        Ok(Self::dir()?.join(format!("{safe}.json")))
    }

    pub fn save(entry: &VaultEntry) -> Result<()> {
        let data = serde_json::to_vec_pretty(entry)
            .map_err(|e| ClientError::Format(e.to_string()))?;
        let path = Self::path_of(&entry.file_id)?;
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, data)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn list() -> Result<Vec<VaultEntry>> {
        let dir = Self::dir()?;
        let mut out = Vec::new();
        if !dir.exists() {
            return Ok(out);
        }
        for entry in fs::read_dir(dir)? {
            let p = entry?.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(data) = fs::read(&p) {
                if let Ok(v) = serde_json::from_slice::<VaultEntry>(&data) {
                    out.push(v);
                }
            }
        }
        out.sort_by_key(|e| std::cmp::Reverse(e.saved_at_ms));
        Ok(out)
    }

    pub fn remove(file_id: &str) -> Result<()> {
        let p = Self::path_of(file_id)?;
        if p.exists() {
            fs::remove_file(p)?;
        }
        Ok(())
    }
}
