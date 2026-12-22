//! PLM Security —— 客户端密码学核心。
//!
//! 只做一件事：TRD1 容器与 Java 服务端保持字节级兼容，并提供失败即清理的文件级 API。

pub mod trd1;

pub use trd1::{
    decrypt, decrypt_body, decrypt_file, decrypt_file_with_progress, encrypt, encrypt_file,
    encrypt_file_with_progress, generate_dek, hash_file, inspect, read_header, sha256_hex, to_hex,
    CryptoError, EncryptStats, Header, Result, ALGO_AES256_GCM, DEFAULT_CHUNK_SHIFT,
    DEFAULT_CHUNK_SIZE, FIXED_HEADER, KEY_LEN, NONCE_LEN, TAG_LEN, VERSION,
};
