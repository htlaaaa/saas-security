//! 统一错误类型。所有对外错误都带可读中文描述，且**不包含密钥材料**。

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("网络错误: {0}")]
    Http(#[from] reqwest::Error),
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("TRD1 处理失败: {0}")]
    Crypto(#[from] plmsec_crypto::CryptoError),
    #[error("服务端错误 [{code}]: {message}")]
    Api { code: i64, message: String },
    #[error("密钥处理失败: {0}")]
    Key(String),
    #[error("配置错误: {0}")]
    Config(String),
    #[error("数据格式错误: {0}")]
    Format(String),
}

pub type Result<T> = std::result::Result<T, ClientError>;

impl ClientError {
    /// 是否为设备被吊销/禁用的错误（UI 需要提示重新注册）。
    pub fn is_device_disabled(&self) -> bool {
        matches!(self, ClientError::Api { message, .. }
            if message.contains("设备") && (message.contains("禁用") || message.contains("吊销")))
    }

    /// 是否为授权/权限类错误。
    pub fn is_denied(&self) -> bool {
        match self {
            ClientError::Api { code, .. } => *code == 40301 || *code == 40302 || *code == 40300,
            _ => false,
        }
    }
}
