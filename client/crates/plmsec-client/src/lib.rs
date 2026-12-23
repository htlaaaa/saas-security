//! PLM Security 客户端核心库。
//!
//! 设计约束：
//! - 加密格式只服从 `plmsec-crypto`（TRD1），不在此层做任何密码学变体。
//! - 设备私钥、企业 KEK 一律 DPAPI 保护后落盘，日志与错误信息不含密钥材料。
//! - 上传路径：租户模式决定执行端——托管=明文流直传由服务端加密；
//!   自管=本地生成 DEK → 本地加密 → 本机 KEK 包装 DEK → 流式上传密文。
//! - 下载路径：文件实际加密模式决定执行端——托管=服务端解密后下载明文；
//!   自管=取密文 → 本机 KEK 解包 DEK → 本地解密。两条路径都校验明文摘要。

pub mod api;
pub mod channel;
pub mod client;
pub mod client_kek;
pub mod config;
pub mod dpapi;
pub mod error;
pub mod keyprovider;
pub mod keys;
pub mod shared_key;
pub mod store;

pub use client::{
    cache_dir, cache_size, clear_cache, sha256_of, Client, ConnectResult, DeviceRow,
    DownloadOutcome, DownloadResult, FileRow, PendingUploadInfo, Progress, ProgressSink,
    UploadOutcome,
};
pub use channel::{AuthHistory, ChannelStatus, ClientChannel, PendingAuth, Policy};
pub use client_kek::{ClientKek, KekInfo, KekVersionInfo};
pub use config::{home, now_ms, DeviceIdentity, Profile, SessionState};
pub use error::{ClientError, Result};
pub use keyprovider::{
    ClientManagedKeyProvider, GrantOutcome, GrantState, KeyContext, KeyMode, KeyProvider,
    PlatformKeyProvider, SecretDek, WrappedKey,
};
pub use keys::{KeyAgent, Vault, VaultEntry, WrappedDek};
pub use shared_key::{SharedKeyProvider, UserIdentity};
pub use store::{Operation, OperationStats, Store};
