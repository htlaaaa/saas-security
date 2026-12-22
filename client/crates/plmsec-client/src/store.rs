//! 本地 SQLite：操作记录、文件密钥模式、界面设置。
//!
//! 数据边界（安全要求）：
//! - 只保存**非敏感**信息：文件 ID/名称/大小、操作结果、耗用时间、密钥模式标识、界面偏好。
//! - 绝不保存 Token、密码、私钥、DEK、KEK 或任何可解包密钥的材料。
//! - 文件列表以服务端为权威数据源，此处的 `file_meta` 只用于记录「密钥模式」等服务端暂未提供的字段。

use crate::config::{ensure_home, now_ms};
use crate::error::{ClientError, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// 操作类型（与 UI 展示一致）。
pub const OP_UPLOAD: &str = "UPLOAD";
pub const OP_DOWNLOAD: &str = "DOWNLOAD";
pub const OP_EXCHANGE: &str = "EXCHANGE";
pub const OP_LOGIN: &str = "LOGIN";
pub const OP_DEVICE: &str = "DEVICE";
pub const OP_KEY: &str = "KEY";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Operation {
    pub id: i64,
    pub kind: String,
    pub file_id: String,
    pub file_name: String,
    pub size: i64,
    pub key_mode: String,
    /// OK / FAIL / PENDING
    pub result: String,
    pub error_code: String,
    pub error_message: String,
    pub elapsed_ms: i64,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OperationStats {
    pub total_uploads: i64,
    pub total_downloads: i64,
    pub today_uploads: i64,
    pub today_downloads: i64,
    pub failed_ops: i64,
}

pub struct Store {
    conn: Connection,
}

impl Store {
    fn path() -> Result<PathBuf> {
        Ok(ensure_home()?.join("client.db"))
    }

    pub fn open() -> Result<Self> {
        let conn = Connection::open(Self::path()?)
            .map_err(|e| ClientError::Config(format!("本地数据库打开失败: {e}")))?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS operations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                file_id TEXT NOT NULL DEFAULT '',
                file_name TEXT NOT NULL DEFAULT '',
                size INTEGER NOT NULL DEFAULT 0,
                key_mode TEXT NOT NULL DEFAULT '',
                result TEXT NOT NULL,
                error_code TEXT NOT NULL DEFAULT '',
                error_message TEXT NOT NULL DEFAULT '',
                elapsed_ms INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER NOT NULL,
                created_day TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ops_created ON operations(created_at_ms DESC);
            CREATE TABLE IF NOT EXISTS file_meta (
                file_id TEXT PRIMARY KEY,
                file_name TEXT NOT NULL DEFAULT '',
                key_mode TEXT NOT NULL,
                plain_sha256 TEXT NOT NULL DEFAULT '',
                updated_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            );
            "#,
        )
        .map_err(|e| ClientError::Config(format!("本地数据库初始化失败: {e}")))?;
        Ok(Self { conn })
    }

    /// 记录一次操作。失败只返回错误，不影响主流程（调用方通常忽略）。
    pub fn record(
        &self,
        kind: &str,
        file_id: &str,
        file_name: &str,
        size: i64,
        key_mode: &str,
        result: &str,
        error_code: &str,
        error_message: &str,
        elapsed_ms: i64,
    ) -> Result<i64> {
        let at = now_ms();
        self.conn
            .execute(
                "INSERT INTO operations
                 (kind, file_id, file_name, size, key_mode, result, error_code,
                  error_message, elapsed_ms, created_at_ms, created_day)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![
                    kind,
                    file_id,
                    file_name,
                    size,
                    key_mode,
                    result,
                    error_code,
                    trim_message(error_message),
                    elapsed_ms,
                    at,
                    today()
                ],
            )
            .map_err(|e| ClientError::Config(format!("操作记录写入失败: {e}")))?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_operations(&self, limit: usize) -> Result<Vec<Operation>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, kind, file_id, file_name, size, key_mode, result, error_code,
                        error_message, elapsed_ms, created_at_ms
                 FROM operations ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| ClientError::Config(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(Operation {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    file_id: r.get(2)?,
                    file_name: r.get(3)?,
                    size: r.get(4)?,
                    key_mode: r.get(5)?,
                    result: r.get(6)?,
                    error_code: r.get(7)?,
                    error_message: r.get(8)?,
                    elapsed_ms: r.get(9)?,
                    created_at_ms: r.get(10)?,
                })
            })
            .map_err(|e| ClientError::Config(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| ClientError::Config(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn stats(&self) -> Result<OperationStats> {
        let day = today();
        let count = |sql: &str| -> Result<i64> {
            self.conn
                .query_row(sql, [], |r| r.get::<_, i64>(0))
                .map_err(|e| ClientError::Config(e.to_string()))
        };
        let count_day = |sql: &str| -> Result<i64> {
            self.conn
                .query_row(sql, params![day], |r| r.get::<_, i64>(0))
                .map_err(|e| ClientError::Config(e.to_string()))
        };
        Ok(OperationStats {
            total_uploads: count("SELECT COUNT(*) FROM operations WHERE kind='UPLOAD' AND result='OK'")?,
            total_downloads: count("SELECT COUNT(*) FROM operations WHERE kind='DOWNLOAD' AND result='OK'")?,
            today_uploads: count_day(
                "SELECT COUNT(*) FROM operations WHERE kind='UPLOAD' AND result='OK' AND created_day=?1",
            )?,
            today_downloads: count_day(
                "SELECT COUNT(*) FROM operations WHERE kind='DOWNLOAD' AND result='OK' AND created_day=?1",
            )?,
            failed_ops: count("SELECT COUNT(*) FROM operations WHERE result='FAIL'")?,
        })
    }

    /// 文件密钥模式（服务端当前无该字段，由客户端在加密上传时记录）。
    pub fn set_file_mode(&self, file_id: &str, file_name: &str, mode: &str, sha: &str) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO file_meta (file_id, file_name, key_mode, plain_sha256, updated_at_ms)
                 VALUES (?1,?2,?3,?4,?5)
                 ON CONFLICT(file_id) DO UPDATE SET
                   file_name=excluded.file_name, key_mode=excluded.key_mode,
                   plain_sha256=excluded.plain_sha256, updated_at_ms=excluded.updated_at_ms",
                params![file_id, file_name, mode, sha, now_ms()],
            )
            .map_err(|e| ClientError::Config(e.to_string()))?;
        Ok(())
    }

    pub fn file_mode(&self, file_id: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT key_mode FROM file_meta WHERE file_id=?1",
                params![file_id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| ClientError::Config(e.to_string()))
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO settings (k, v) VALUES (?1, ?2)
                 ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                params![key, value],
            )
            .map_err(|e| ClientError::Config(e.to_string()))?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        self.conn
            .query_row("SELECT v FROM settings WHERE k=?1", params![key], |r| {
                r.get::<_, String>(0)
            })
            .optional()
            .map_err(|e| ClientError::Config(e.to_string()))
    }

    /// 本地库体积（设置页展示/清理用）。
    pub fn size_bytes(&self) -> i64 {
        Self::path()
            .ok()
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.len() as i64)
            .unwrap_or(0)
    }
}

/// 错误信息入库前截断，避免把超长内容写进本地库。
fn trim_message(msg: &str) -> String {
    let mut s: String = msg.chars().take(300).collect();
    if s.contains("Bearer ") {
        s = "（已隐藏敏感信息）".to_string();
    }
    s
}

fn today() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}
