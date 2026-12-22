//! TRD1 密文容器 —— Rust 实现，与 Java `com.mileworks.security.crypto.Trd1` 字节级兼容。
//!
//! 格式（不得改动，见 docs/02-加密格式与密钥管理.md）：
//! ```text
//! 偏移  长度  字段
//! 0     4     magic "TRD1"
//! 4     1     version = 1
//! 5     1     algo (1 = AES-256-GCM)
//! 6     1     flags (bit0 = 含 meta)
//! 7     1     chunkShift（块大小 = 1 << shift，默认 16 → 64KB）
//! 8     8     plainLen（大端）
//! 16    12    fileNonce
//! 28    4     metaLen（大端）
//! 32    32    plainSha256
//! 64    n     meta（UTF-8 JSON）
//! 之后：块序列，每块 = len(4,BE) ‖ nonce(12) ‖ cipher(len) ‖ tag(16)
//! ```
//! 每块 AAD = 头部(含 meta) ‖ 块序号(BE32)；块 nonce = fileNonce 低 4 字节与块序号异或。

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

pub const VERSION: u8 = 1;
pub const ALGO_AES256_GCM: u8 = 1;
pub const FIXED_HEADER: usize = 64;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const KEY_LEN: usize = 32;
pub const DEFAULT_CHUNK_SHIFT: u8 = 16;
pub const DEFAULT_CHUNK_SIZE: usize = 1 << DEFAULT_CHUNK_SHIFT;

const MAGIC: [u8; 4] = *b"TRD1";
/// 单块上限，防止恶意头部触发超大内存分配（与 Java 端 MAX_CHUNK 一致）。
const MAX_CHUNK: usize = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("IO 错误: {0}")]
    Io(#[from] io::Error),
    #[error("不是 TRD1 密文容器")]
    NotTrd1,
    #[error("不支持的容器版本: {0}")]
    UnsupportedVersion(u8),
    #[error("不支持的算法标识: {0}")]
    UnsupportedAlgo(u8),
    #[error("块大小参数非法: {0}")]
    BadChunkShift(u8),
    #[error("元数据长度非法: {0}")]
    BadMetaLen(u32),
    #[error("密文块不完整: {0}")]
    Truncated(&'static str),
    #[error("密文块长度非法: {0}")]
    BadChunkLen(u32),
    #[error("完整性校验失败（密文被篡改或 DEK 错误）")]
    IntegrityFailed,
    #[error("明文长度校验失败: 期望 {expect}, 实际 {actual}")]
    LengthMismatch { expect: u64, actual: u64 },
    #[error("明文 SHA-256 校验失败")]
    PlainShaMismatch,
    #[error("文件密钥必须为 {KEY_LEN} 字节")]
    BadKey,
    #[error("元数据超过上限")]
    MetaTooLarge,
}

pub type Result<T> = std::result::Result<T, CryptoError>;

/// 容器头。
#[derive(Debug, Clone)]
pub struct Header {
    pub version: u8,
    pub algo: u8,
    pub flags: u8,
    pub chunk_shift: u8,
    pub chunk_size: usize,
    pub plain_length: u64,
    pub file_nonce: [u8; NONCE_LEN],
    pub meta_len: u32,
    /// 明文 SHA-256；全零表示未写入。
    pub plain_sha256: [u8; 32],
    pub meta: Option<Vec<u8>>,
    /// 固定头 + meta 的原始字节，AAD 需要。
    pub header_prefix: Vec<u8>,
}

impl Header {
    /// 头中是否记录了有效明文摘要。
    pub fn has_sha(&self) -> bool {
        self.plain_sha256.iter().any(|b| *b != 0)
    }
}

fn derive_nonce(file_nonce: &[u8; NONCE_LEN], index: u64) -> [u8; NONCE_LEN] {
    let mut n = *file_nonce;
    let be = (index as u32).to_be_bytes();
    n[NONCE_LEN - 4] ^= be[0];
    n[NONCE_LEN - 3] ^= be[1];
    n[NONCE_LEN - 2] ^= be[2];
    n[NONCE_LEN - 1] ^= be[3];
    n
}

fn build_aad(header_prefix: &[u8], index: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header_prefix.len() + 4);
    aad.extend_from_slice(header_prefix);
    aad.extend_from_slice(&(index as u32).to_be_bytes());
    aad
}

fn build_header(
    file_nonce: &[u8; NONCE_LEN],
    plain_len: u64,
    meta: &[u8],
    plain_sha: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut h = vec![0u8; FIXED_HEADER];
    h[0..4].copy_from_slice(&MAGIC);
    h[4] = VERSION;
    h[5] = ALGO_AES256_GCM;
    h[6] = if meta.is_empty() { 0 } else { 1 };
    h[7] = DEFAULT_CHUNK_SHIFT;
    h[8..16].copy_from_slice(&plain_len.to_be_bytes());
    h[16..28].copy_from_slice(file_nonce);
    h[28..32].copy_from_slice(&(meta.len() as u32).to_be_bytes());
    if let Some(sha) = plain_sha {
        h[32..64].copy_from_slice(sha);
    }
    if meta.is_empty() {
        h
    } else {
        let mut p = h;
        p.extend_from_slice(meta);
        p
    }
}

fn read_exact_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut total = 0;
    while total < buf.len() {
        match r.read(&mut buf[total..]) {
            Ok(0) => return Ok(false),
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// 读取容器头，流指针停在第一个块。
pub fn read_header<R: Read>(r: &mut R) -> Result<Header> {
    let mut fixed = [0u8; FIXED_HEADER];
    if !read_exact_or_eof(r, &mut fixed)? {
        return Err(CryptoError::Truncated("头部缺失"));
    }
    if fixed[0..4] != MAGIC {
        return Err(CryptoError::NotTrd1);
    }
    let version = fixed[4];
    let algo = fixed[5];
    if version != VERSION {
        return Err(CryptoError::UnsupportedVersion(version));
    }
    if algo != ALGO_AES256_GCM {
        return Err(CryptoError::UnsupportedAlgo(algo));
    }
    let chunk_shift = fixed[7];
    if !(10..=24).contains(&chunk_shift) {
        return Err(CryptoError::BadChunkShift(chunk_shift));
    }
    let plain_length = u64::from_be_bytes(fixed[8..16].try_into().unwrap());
    let mut file_nonce = [0u8; NONCE_LEN];
    file_nonce.copy_from_slice(&fixed[16..28]);
    let meta_len = u32::from_be_bytes(fixed[28..32].try_into().unwrap());
    if meta_len > 1024 * 1024 {
        return Err(CryptoError::BadMetaLen(meta_len));
    }
    let mut plain_sha256 = [0u8; 32];
    plain_sha256.copy_from_slice(&fixed[32..64]);

    let mut meta_bytes = vec![0u8; meta_len as usize];
    if meta_len > 0 && !read_exact_or_eof(r, &mut meta_bytes)? {
        return Err(CryptoError::Truncated("meta 缺失"));
    }

    let mut header_prefix = fixed.to_vec();
    header_prefix.extend_from_slice(&meta_bytes);

    Ok(Header {
        version,
        algo,
        flags: fixed[6],
        chunk_shift,
        chunk_size: 1usize << chunk_shift,
        plain_length,
        file_nonce,
        meta_len,
        plain_sha256,
        meta: if meta_len > 0 { Some(meta_bytes) } else { None },
        header_prefix,
    })
}

/// 流式加密。`plain_len` / `plain_sha` 由调用方预先算好（Java 端同样要求）。
pub fn encrypt<R: Read, W: Write>(
    src: &mut R,
    dst: &mut W,
    dek: &[u8],
    plain_len: u64,
    plain_sha: Option<&[u8; 32]>,
    meta: Option<&str>,
) -> Result<()> {
    let cipher = new_cipher(dek)?;
    let meta_bytes = meta.map(|m| m.as_bytes().to_vec()).unwrap_or_default();
    if meta_bytes.len() > 1024 * 1024 {
        return Err(CryptoError::MetaTooLarge);
    }
    let mut file_nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut file_nonce);

    let header_prefix = build_header(&file_nonce, plain_len, &meta_bytes, plain_sha);
    dst.write_all(&header_prefix)?;

    let mut buf = vec![0u8; DEFAULT_CHUNK_SIZE];
    let mut index: u64 = 0;
    loop {
        // 与 Java readFully 语义一致：尽量填满缓冲，EOF 停止
        let mut filled = 0;
        while filled < buf.len() {
            match src.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        if filled == 0 {
            break;
        }
        let nonce = derive_nonce(&file_nonce, index);
        let aad = build_aad(&header_prefix, index);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &buf[..filled],
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::IntegrityFailed)?;
        if ct.len() != filled + TAG_LEN {
            return Err(CryptoError::IntegrityFailed);
        }
        dst.write_all(&(filled as u32).to_be_bytes())?;
        dst.write_all(&nonce)?;
        dst.write_all(&ct)?;
        index += 1;
    }
    dst.flush()?;
    Ok(())
}

/// 流式解密（头部已读出）。返回明文长度。
///
/// 注意：本函数按块直接写 `dst`，一旦中途失败，`dst` 中已写出的块是**未经认证**的。
/// 面向文件请用 [`decrypt_file`]（全有或全无），本函数仅供内存/管道场景，调用方需自行丢弃半成品。
pub fn decrypt_body<R: Read, W: Write>(
    src: &mut R,
    dst: &mut W,
    dek: &[u8],
    header: &Header,
) -> Result<u64> {
    let cipher = new_cipher(dek)?;
    let mut written: u64 = 0;
    let mut index: u64 = 0;
    let mut len_bytes = [0u8; 4];
    loop {
        if !read_exact_or_eof(src, &mut len_bytes)? {
            break;
        }
        let len = u32::from_be_bytes(len_bytes);
        if len as usize > MAX_CHUNK {
            return Err(CryptoError::BadChunkLen(len));
        }
        let mut nonce = [0u8; NONCE_LEN];
        if !read_exact_or_eof(src, &mut nonce)? {
            return Err(CryptoError::Truncated("nonce 缺失"));
        }
        let mut ct = vec![0u8; len as usize];
        if !read_exact_or_eof(src, &mut ct)? {
            return Err(CryptoError::Truncated("密文缺失"));
        }
        let mut tag = [0u8; TAG_LEN];
        if !read_exact_or_eof(src, &mut tag)? {
            return Err(CryptoError::Truncated("tag 缺失"));
        }
        ct.extend_from_slice(&tag);

        let aad = build_aad(&header.header_prefix, index);
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::IntegrityFailed)?;
        if plain.len() != len as usize {
            return Err(CryptoError::IntegrityFailed);
        }
        dst.write_all(&plain)?;
        written += len as u64;
        index += 1;
    }
    if written != header.plain_length {
        return Err(CryptoError::LengthMismatch {
            expect: header.plain_length,
            actual: written,
        });
    }
    Ok(written)
}

/// 流式解密（含读头）。
pub fn decrypt<R: Read, W: Write>(src: &mut R, dst: &mut W, dek: &[u8]) -> Result<u64> {
    let header = read_header(src)?;
    decrypt_body(src, dst, dek, &header)
}

fn new_cipher(dek: &[u8]) -> Result<Aes256Gcm> {
    if dek.len() != KEY_LEN {
        return Err(CryptoError::BadKey);
    }
    Aes256Gcm::new_from_slice(dek).map_err(|_| CryptoError::BadKey)
}

// ==================== 文件级 API（原子、失败清理） ====================

/// 加密结果统计。
#[derive(Debug, Clone, Copy)]
pub struct EncryptStats {
    pub plain_length: u64,
    pub plain_sha256: [u8; 32],
    pub cipher_length: u64,
    pub chunk_count: u32,
}

fn part_path(target: &Path) -> PathBuf {
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".part{}", std::process::id()));
    target.with_file_name(name)
}

/// 读取计数包装器：只用于向 UI 汇报进度，不接触任何密钥材料。
struct TapReader<'a, R, F: FnMut(u64)> {
    inner: R,
    read: u64,
    cb: &'a mut F,
}

impl<R: Read, F: FnMut(u64)> Read for TapReader<'_, R, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.read += n as u64;
            (self.cb)(self.read);
        }
        Ok(n)
    }
}

/// 计算文件长度与 SHA-256（单次读盘）。
pub fn hash_file(path: &Path) -> io::Result<(u64, [u8; 32])> {
    let mut f = BufReader::new(File::open(path)?);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hasher.finalize().into()))
}

/// 加密文件：先统计长度/摘要，再写 `.part`，成功后原子改名；任何失败删除临时文件。
pub fn encrypt_file(
    src: &Path,
    dst: &Path,
    dek: &[u8],
    meta: Option<&str>,
) -> Result<EncryptStats> {
    encrypt_file_with_progress(src, dst, dek, meta, |_| {})
}

/// 带进度的加密：`progress(已读明文字节)`。仅用于 UI 展示，不改变 TRD1 字节格式。
pub fn encrypt_file_with_progress<F: FnMut(u64)>(
    src: &Path,
    dst: &Path,
    dek: &[u8],
    meta: Option<&str>,
    progress: F,
) -> Result<EncryptStats> {
    let (plain_len, plain_sha) = hash_file(src)?;
    let tmp = part_path(dst);
    let mut progress = progress;
    let result = (|| -> Result<u64> {
        let input = BufReader::new(File::open(src)?);
        let mut tapped = TapReader { inner: input, read: 0, cb: &mut progress };
        let mut output = BufWriter::new(File::create(&tmp)?);
        encrypt(&mut tapped, &mut output, dek, plain_len, Some(&plain_sha), meta)?;
        output.flush()?;
        drop(output);
        Ok(fs::metadata(&tmp)?.len())
    })();
    match result {
        Ok(cipher_length) => {
            fs::rename(&tmp, dst)?;
            Ok(EncryptStats {
                plain_length: plain_len,
                plain_sha256: plain_sha,
                cipher_length,
                chunk_count: ((plain_len + DEFAULT_CHUNK_SIZE as u64 - 1) / DEFAULT_CHUNK_SIZE as u64)
                    as u32,
            })
        }
        Err(e) => {
            // 加密失败不得留下半成品
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// 解密文件：写入 `.part` 并同步计算 SHA-256，**全部通过后**才原子改名。
///
/// 任何失败（截断、篡改、长度不符、摘要不符）都会删除临时文件，
/// 目标路径保持不存在，确保不留下可用的部分明文。
pub fn decrypt_file(src: &Path, dst: &Path, dek: &[u8]) -> Result<u64> {
    decrypt_file_with_progress(src, dst, dek, |_| {})
}

/// 带进度的解密：`progress(已读密文字节)`。语义与 [`decrypt_file`] 完全一致（全有或全无）。
pub fn decrypt_file_with_progress<F: FnMut(u64)>(
    src: &Path,
    dst: &Path,
    dek: &[u8],
    progress: F,
) -> Result<u64> {
    let tmp = part_path(dst);
    let mut progress = progress;
    let result = (|| -> Result<u64> {
        let input = BufReader::new(File::open(src)?);
        let mut tapped = TapReader { inner: input, read: 0, cb: &mut progress };
        let header = read_header(&mut tapped)?;
        let mut output = BufWriter::new(File::create(&tmp)?);
        let mut hasher = Sha256::new();

        // 逐块解密 + 边写边算摘要；本块解密失败立即中止
        let cipher = new_cipher(dek)?;
        let mut written = 0u64;
        let mut index = 0u64;
        let mut len_bytes = [0u8; 4];
        loop {
            if !read_exact_or_eof(&mut tapped, &mut len_bytes)? {
                break;
            }
            let len = u32::from_be_bytes(len_bytes);
            if len as usize > MAX_CHUNK {
                return Err(CryptoError::BadChunkLen(len));
            }
            let mut nonce = [0u8; NONCE_LEN];
            if !read_exact_or_eof(&mut tapped, &mut nonce)? {
                return Err(CryptoError::Truncated("nonce 缺失"));
            }
            let mut ct = vec![0u8; len as usize];
            if !read_exact_or_eof(&mut tapped, &mut ct)? {
                return Err(CryptoError::Truncated("密文缺失"));
            }
            let mut tag = [0u8; TAG_LEN];
            if !read_exact_or_eof(&mut tapped, &mut tag)? {
                return Err(CryptoError::Truncated("tag 缺失"));
            }
            ct.extend_from_slice(&tag);

            let plain = cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &ct,
                        aad: &build_aad(&header.header_prefix, index),
                    },
                )
                .map_err(|_| CryptoError::IntegrityFailed)?;
            output.write_all(&plain)?;
            hasher.update(&plain);
            written += len as u64;
            index += 1;
        }
        output.flush()?;
        drop(output);

        if written != header.plain_length {
            return Err(CryptoError::LengthMismatch {
                expect: header.plain_length,
                actual: written,
            });
        }
        if header.has_sha() {
            let actual: [u8; 32] = hasher.finalize().into();
            if actual != header.plain_sha256 {
                return Err(CryptoError::PlainShaMismatch);
            }
        }
        Ok(written)
    })();

    match result {
        Ok(n) => {
            fs::rename(&tmp, dst)?;
            Ok(n)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// 生成 32 字节文件密钥（DEK），使用操作系统 CSPRNG。
pub fn generate_dek() -> [u8; KEY_LEN] {
    let mut dek = [0u8; KEY_LEN];
    rand::thread_rng().fill_bytes(&mut dek);
    dek
}

/// 校验两段摘要是否相等（常量时间比较由调用方语境决定，此处为标准比较）。
pub fn sha256_hex(bytes: &[u8]) -> String {
    let d: [u8; 32] = Sha256::digest(bytes).into();
    to_hex(&d)
}

pub fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// 读取整个 TRD1 头部（供诊断/审计展示用）。
pub fn inspect(path: &Path) -> Result<Header> {
    let mut f = BufReader::new(File::open(path)?);
    read_header(&mut f)
}
