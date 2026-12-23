//! Security Server HTTP 客户端（同步，便于 Tauri command 与 CLI 共用）。
//!
//! 统一响应包：`{"code":0,"message":"ok","data":{...}}`；`code != 0` 视为业务错误。

use crate::error::{ClientError, Result};
use serde_json::{json, Value};
use std::time::Duration;

pub struct Api {
    base: String,
    /// 普通 JSON 接口：必须有总超时，避免界面无限等待
    http: reqwest::blocking::Client,
    /// 大文件传输：只限制连接超时，不限制整体时长
    http_stream: reqwest::blocking::Client,
    token: Option<String>,
}

/// 下载密文的元信息（来自服务端响应头，不含密钥）。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct CipherDownload {
    pub bytes: u64,
    pub plain_sha256: String,
    pub format_version: String,
    pub chunk_size: String,
}

/// 上传/下载进度读取器：只统计字节数，不触碰密钥材料。
struct ProgressReader<F: FnMut(u64)> {
    inner: std::fs::File,
    read: u64,
    _total: u64,
    cb: F,
}

impl<F: FnMut(u64)> std::io::Read for ProgressReader<F> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = std::io::Read::read(&mut self.inner, buf)?;
        if n > 0 {
            self.read += n as u64;
            (self.cb)(self.read);
        }
        Ok(n)
    }
}

impl Api {
    pub fn new(base: &str) -> Result<Self> {
        let base = base.trim_end_matches('/').to_string();
        if base.is_empty() {
            return Err(ClientError::Config("服务端地址不能为空".into()));
        }
        let ua = format!("plmsec-client/{}", env!("CARGO_PKG_VERSION"));
        let http = reqwest::blocking::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .user_agent(ua.clone())
            .build()?;
        let http_stream = reqwest::blocking::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            // 大文件上传/下载不设总超时，避免 100MB 场景被误杀
            .timeout(None)
            .user_agent(ua)
            .build()?;
        Ok(Self { base, http, http_stream, token: None })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn set_token(&mut self, token: Option<String>) {
        self.token = token;
    }

    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    fn req(&self, method: reqwest::Method, path: &str) -> reqwest::blocking::RequestBuilder {
        self.req_with(&self.http, method, path)
    }

    fn req_stream(&self, method: reqwest::Method, path: &str) -> reqwest::blocking::RequestBuilder {
        self.req_with(&self.http_stream, method, path)
    }

    fn req_with(
        &self,
        client: &reqwest::blocking::Client,
        method: reqwest::Method,
        path: &str,
    ) -> reqwest::blocking::RequestBuilder {
        let mut b = client.request(method, format!("{}{}", self.base, path));
        if let Some(t) = &self.token {
            b = b.header("Authorization", format!("Bearer {t}"));
        }
        b
    }

    fn parse(&self, status: reqwest::StatusCode, body: &[u8]) -> Result<Value> {
        let v: Value = serde_json::from_slice(body).map_err(|_| {
            ClientError::Api {
                code: status.as_u16() as i64,
                message: format!("服务端返回非 JSON 响应（HTTP {}）", status.as_u16()),
            }
        })?;
        let code = v.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
        if code != 0 {
            let message = v
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("未知错误")
                .to_string();
            return Err(ClientError::Api { code, message });
        }
        Ok(v.get("data").cloned().unwrap_or(Value::Null))
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        let resp = self.req(reqwest::Method::GET, path).send()?;
        let status = resp.status();
        let body = resp.bytes()?;
        self.parse(status, &body)
    }

    pub(crate) fn cipher_stream(&self, file_id: &str) -> Result<reqwest::blocking::Response> {
        let response = self.req_stream(reqwest::Method::GET, &format!("/api/v1/files/{file_id}/download")).send()?;
        let status = response.status();
        if !status.is_success() {
            self.parse(status, &response.bytes()?)?;
            return Err(ClientError::Format("无法读取密文".into()));
        }
        Ok(response)
    }

    pub(crate) fn plm_cipher(&self, id: &str) -> Result<reqwest::blocking::Response> {
        let response = self.req_stream(reqwest::Method::GET, &format!("/api/v1/keys/deliveries/{id}/cipher")).send()?;
        if !response.status().is_success() {
            self.parse(response.status(), &response.bytes()?)?;
            return Err(ClientError::Format("申请已失效".into()));
        }
        Ok(response)
    }

    pub(crate) fn deliver(&self, id: &str, file: &str, body: Option<Vec<u8>>) -> Result<()> {
        let decision = if body.is_some() { "APPROVE" } else { "REJECT" };
        let response = self.req_stream(reqwest::Method::POST, &format!("/api/v1/keys/deliveries/{id}"))
            .header("X-Decision", decision)
            .header("X-File-Id", file)
            .header("Content-Type", "application/octet-stream")
            .body(body.unwrap_or_default()).send()?;
        self.parse(response.status(), &response.bytes()?)?;
        Ok(())
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Value> {
        let resp = self.req(reqwest::Method::POST, path).json(body).send()?;
        let status = resp.status();
        let raw = resp.bytes()?;
        self.parse(status, &raw)
    }

    pub fn delete(&self, path: &str, body: &Value) -> Result<Value> {
        let resp = self.req(reqwest::Method::DELETE, path).json(body).send()?;
        let status = resp.status();
        let raw = resp.bytes()?;
        self.parse(status, &raw)
    }

    /// 下载密文到本地文件（流式，不在内存里保留整份密文）。
    pub fn download_cipher_to<F: FnMut(u64)>(
        &self,
        file_id: &str,
        dest: &std::path::Path,
        mut progress: F,
    ) -> Result<CipherDownload> {
        use std::io::{Read, Write};
        let mut resp = self
            .req_stream(
                reqwest::Method::GET,
                &format!("/api/v1/files/{file_id}/download"),
            )
            .send()?;
        let status = resp.status();
        let hdr = |name: &str| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        let ct = hdr("content-type");
        let plain_sha256 = hdr("x-plain-sha256");
        let format_version = hdr("x-format-version");
        let chunk_size = hdr("x-chunk-size");
        if !status.is_success() || ct.contains("application/json") {
            let mut body = Vec::new();
            resp.read_to_end(&mut body)?;
            if ct.contains("application/json") {
                self.parse(status, &body)?;
            }
            return Err(ClientError::Api {
                code: status.as_u16() as i64,
                message: format!("下载失败（HTTP {}）", status.as_u16()),
            });
        }
        let total = resp.content_length().unwrap_or(0);
        let mut out = std::fs::File::create(dest)?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut done = 0u64;
        loop {
            let n = resp.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            done += n as u64;
            progress(if total > 0 { total } else { done });
        }
        out.flush()?;
        Ok(CipherDownload {
            bytes: done,
            plain_sha256,
            format_version,
            chunk_size,
        })
    }

    /// 下载服务端已解密的明文到本地（平台托管模式）。
    ///
    /// 返回服务端声明的明文 SHA-256（响应头），由调用方校验完整性。
    pub fn download_plain_to<F: FnMut(u64)>(
        &self,
        file_id: &str,
        dest: &std::path::Path,
        mut progress: F,
    ) -> Result<(u64, String)> {
        use std::io::{Read, Write};
        let mut resp = self
            .req_stream(
                reqwest::Method::POST,
                &format!("/api/v1/files/{file_id}/decrypt"),
            )
            .send()?;
        let status = resp.status();
        let hdr = |name: &str| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        let ct = hdr("content-type");
        let plain_sha256 = hdr("x-plain-sha256");
        if !status.is_success() || ct.contains("application/json") {
            let mut body = Vec::new();
            resp.read_to_end(&mut body)?;
            if ct.contains("application/json") {
                self.parse(status, &body)?;
            }
            return Err(ClientError::Api {
                code: status.as_u16() as i64,
                message: format!("明文下载失败（HTTP {}）", status.as_u16()),
            });
        }
        let total = resp.content_length().unwrap_or(0);
        let mut out = std::fs::File::create(dest)?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut done = 0u64;
        loop {
            let n = resp.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            done += n as u64;
            progress(if total > 0 { total } else { done });
        }
        out.flush()?;
        Ok((done, plain_sha256))
    }

    /// 流式上传文件：请求体直接从文件读，避免整份文件进内存。
    /// 平台托管模式传明文（服务端加密），客户自管模式传 TRD1 密文。
    pub fn post_file_stream<F: FnMut(u64) + Send + 'static>(
        &self,
        path: &str,
        headers: &[(&str, String)],
        src: &std::path::Path,
        len: u64,
        progress: F,
    ) -> Result<Value> {
        let reader = ProgressReader {
            inner: std::fs::File::open(src)?,
            read: 0,
            _total: len,
            cb: progress,
        };
        let mut b = self
            .req_stream(reqwest::Method::POST, path)
            .header("Content-Type", "application/octet-stream")
            .header(reqwest::header::CONTENT_LENGTH, len.to_string());
        for (k, v) in headers {
            b = b.header(*k, v);
        }
        let resp = b.body(reqwest::blocking::Body::new(reader)).send()?;
        let status = resp.status();
        let raw = resp.bytes()?;
        self.parse(status, &raw)
    }

    // ---------- 具体接口 ----------

    pub fn health(&self) -> Result<Value> {
        self.get("/api/v1/health")
    }

    pub fn transport_key(&self) -> Result<Value> {
        self.get("/api/v1/crypto/transport-key")
    }

    pub fn register_device(
        &self,
        tenant: &str,
        username: &str,
        password: &str,
        device_name: &str,
        os_info: &str,
        public_key: &str,
    ) -> Result<Value> {
        self.post(
            "/api/v1/devices/register",
            &json!({
                "tenantCode": tenant,
                "username": username,
                "password": password,
                "deviceName": device_name,
                "osInfo": os_info,
                "appVersion": env!("CARGO_PKG_VERSION"),
                "publicKey": public_key,
            }),
        )
    }

    pub fn login(
        &self,
        tenant: &str,
        username: &str,
        password: &str,
        device_id: &str,
        nonce: &str,
        ts: i64,
        signature: &str,
    ) -> Result<Value> {
        self.post(
            "/api/v1/auth/login",
            &json!({
                "tenantCode": tenant,
                "username": username,
                "password": password,
                "deviceId": device_id,
                "nonce": nonce,
                "ts": ts,
                "signature": signature,
            }),
        )
    }

    pub fn logout(&self) -> Result<Value> {
        self.get("/api/v1/auth/logout")
    }

    pub fn list_files(&self, page: u32, size: u32) -> Result<Value> {
        self.get(&format!("/api/v1/files?page={page}&size={size}"))
    }

    pub fn file_detail(&self, file_id: &str) -> Result<Value> {
        self.get(&format!("/api/v1/files/{file_id}"))
    }

    pub fn download_cipher(&self, file_id: &str, dest: &std::path::Path) -> Result<CipherDownload> {
        self.download_cipher_to(file_id, dest, |_| {})
    }

    pub fn grant_request(
        &self,
        file_id: &str,
        public_key: &str,
        nonce: &str,
        ts: i64,
        signature: &str,
    ) -> Result<Value> {
        self.post(
            "/api/v1/grants/request",
            &json!({
                "fileId": file_id,
                "publicKey": public_key,
                "nonce": nonce,
                "ts": ts,
                "signature": signature,
                "reason": "客户端本地解密",
            }),
        )
    }

    /// 审批通过后换取 DEK（APPROVAL 模式）。
    pub fn grant_exchange(
        &self,
        request_no: &str,
        public_key: &str,
        nonce: &str,
        ts: i64,
        signature: &str,
    ) -> Result<Value> {
        self.post(
            "/api/v1/grants/exchange",
            &json!({
                "requestNo": request_no,
                "publicKey": public_key,
                "nonce": nonce,
                "ts": ts,
                "signature": signature,
            }),
        )
    }

    pub fn devices(&self) -> Result<Value> {
        self.get("/api/v1/devices")
    }

    /// 客户端解密事件上报（服务端审计用）。
    pub fn client_event(&self, body: &Value) -> Result<Value> {
        self.post("/api/v1/client-events", body)
    }

    pub fn disable_device(&self, device_id: &str, reason: &str) -> Result<Value> {
        self.post(
            &format!("/api/v1/devices/{device_id}/disable"),
            &json!({ "reason": reason }),
        )
    }

    // ---------- 客户端通道与客户端托管密钥 ----------

    /// WebSocket 地址（沿用同一基地址，http→ws / https→wss）。
    pub fn ws_url(&self) -> String {
        let base = self.base.as_str();
        let rest = if let Some(r) = base.strip_prefix("https://") {
            format!("wss://{r}")
        } else if let Some(r) = base.strip_prefix("http://") {
            format!("ws://{r}")
        } else {
            base.to_string()
        };
        format!("{rest}/api/v1/client/ws")
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    /// 取回自己的 Wrapped DEK（仅 CLIENT_MANAGED 文件，且必须是 KEK 归属设备）。
    pub fn wrapped_dek(&self, file_id: &str) -> Result<Value> {
        self.get(&format!("/api/v1/files/{file_id}/wrapped-dek"))
    }

    /// 上报本机 KEK 元数据（不含任何密钥材料）。
    pub fn register_client_kek(&self, kek_id: &str, version: u32) -> Result<Value> {
        self.post(
            "/api/v1/client-keks",
            &json!({
                "kekId": kek_id,
                "kekVersion": version,
                "algorithm": "AES-256-GCM",
                "status": "ACTIVE",
            }),
        )
    }

    pub fn disable_client_kek(&self, kek_id: &str, version: u32) -> Result<Value> {
        self.post(
            &format!("/api/v1/client-keks/{kek_id}/disable?version={version}"),
            &json!({}),
        )
    }

    pub fn client_keks(&self) -> Result<Value> {
        self.get("/api/v1/client-keks")
    }

    pub fn client_status(&self) -> Result<Value> {
        self.get("/api/v1/client/status")
    }

    /// 本设备的反向授权历史（服务端记录，不含密钥材料）。
    pub fn client_auth_requests(&self) -> Result<Value> {
        self.get("/api/v1/client/auth-requests")
    }

    // ---------- 模式二：用户公钥 / 企业共享 KEK / 密钥包 ----------

    /// 当前账号模式二状态：身份公钥、私钥备份状态、共享 KEK 与我自己的密钥包。
    pub fn keys_me(&self) -> Result<Value> {
        self.get("/api/v1/keys/me")
    }

    /// 登记本机用户公钥（只上传公钥）。
    pub fn register_user_key(&self, public_key_b64: &str) -> Result<Value> {
        self.post(
            "/api/v1/keys/me",
            &json!({ "publicKey": public_key_b64, "algorithm": "RSA-OAEP-SHA256" }),
        )
    }

    pub fn keys_backup_get(&self) -> Result<Value> {
        self.get("/api/v1/keys/me/backup")
    }

    /// 上传口令加密后的私钥备份（服务端无法解开）。
    pub fn keys_backup_put(&self, blob_b64: &str, iterations: u32, key_version: u32) -> Result<Value> {
        self.post(
            "/api/v1/keys/me/backup",
            &json!({
                "blob": blob_b64,
                "kdf": "PBKDF2-HMAC-SHA256",
                "iterations": iterations,
                "keyVersion": key_version,
            }),
        )
    }

    pub fn keys_members(&self) -> Result<Value> {
        self.get("/api/v1/keys/members")
    }

    /// 创建共享 KEK 版本并提交各成员密钥包（首次启用或轮换）。
    pub fn shared_create(&self, kek_id: &str, version: u32, envelopes: Value) -> Result<Value> {
        self.post(
            "/api/v1/keys/shared",
            &json!({
                "kekId": kek_id,
                "kekVersion": version,
                "algorithm": "AES-256-GCM",
                "envelopes": envelopes,
            }),
        )
    }

    /// 管理员为单个成员分发密钥包。
    pub fn shared_grant(
        &self,
        user_id: &str,
        version: u32,
        envelope_b64: &str,
        fingerprint: &str,
    ) -> Result<Value> {
        self.post(
            "/api/v1/keys/shared/envelopes",
            &json!({
                "userId": user_id,
                "kekVersion": version,
                "envelope": envelope_b64,
                "keyFingerprint": fingerprint,
            }),
        )
    }

    /// 撤销成员的企业共享密钥授权。
    pub fn shared_revoke(&self, user_id: &str) -> Result<Value> {
        self.post(
            &format!("/api/v1/keys/shared/envelopes/{user_id}/revoke"),
            &json!({}),
        )
    }
}
