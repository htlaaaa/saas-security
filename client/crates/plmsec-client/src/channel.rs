//! 客户端长连接通道：接收服务端的反向解密授权申请，按策略自动批准或人工审批。
//!
//! 安全边界：
//! - 批准时只交付**本次申请的单个文件 DEK**，用服务端本次请求的一次性 RSA 公钥包裹；
//! - 绝不发送 KEK；本地 KEK 只在本进程内用于解包 Wrapped DEK；
//! - 断线即离线：服务端会因为客户端离线直接拒绝，客户端不提供绕过路径；
//! - 只记录授权行为（文件、操作、来源、结果），不记录任何密钥材料。

use crate::api::Api;
use crate::client_kek::ClientKek;
use crate::config::{base64_decode, base64_encode, home, now_ms};
use crate::error::{ClientError, Result};
use rsa::pkcs8::DecodePublicKey;
use rsa::{Oaep, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;
use tungstenite::client::IntoClientRequest;
use tungstenite::http::HeaderValue;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::Message;
use zeroize::Zeroize;

/// 授权策略：来源系统 + 操作类型 → 自动批准 / 人工审批 / 直接拒绝。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    /// 默认动作（未命中任何规则时）：AUTO / MANUAL / DENY
    pub default_action: String,
    /// 允许发起申请的业务系统；不在列表内直接拒绝
    pub allowed_sources: Vec<String>,
    /// 命中即自动批准的操作类型（建议只包含 PREVIEW）
    pub auto_ops: Vec<String>,
    /// 命中即转人工审批的操作类型（建议包含 DOWNLOAD / EXPORT）
    pub manual_ops: Vec<String>,
    /// 文件范围：ALL（当前版本仅支持全部文件）
    pub file_scope: String,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            default_action: "MANUAL".to_string(),
            allowed_sources: vec!["PLM".to_string()],
            auto_ops: vec!["PREVIEW".to_string()],
            manual_ops: vec!["DOWNLOAD".to_string(), "EXPORT".to_string()],
            file_scope: "ALL".to_string(),
        }
    }
}

impl Policy {
    /// 返回 AUTO / MANUAL / DENY
    pub fn decide(&self, requester: &str, op_type: &str) -> &'static str {
        let requester = requester.trim().to_uppercase();
        let op = op_type.trim().to_uppercase();
        // 完整原件下载必须由客户确认，不按预览规则自动放行。
        if matches!(requester.as_str(), "MEMBER" | "CONSOLE") {
            return if op == "DOWNLOAD" && self.allowed_sources.iter()
                .any(|s| s.trim().eq_ignore_ascii_case("PLM") || s.trim().eq_ignore_ascii_case(&requester)) {
                "MANUAL"
            } else {
                "DENY"
            };
        }
        let allowed = self
            .allowed_sources
            .iter()
            .any(|s| s.trim().to_uppercase() == requester);
        if !allowed {
            // 未知来源直接拒绝，不给人工审批留口子
            return "DENY";
        }
        if self.auto_ops.iter().any(|o| o.trim().to_uppercase() == op) {
            return "AUTO";
        }
        if self.manual_ops.iter().any(|o| o.trim().to_uppercase() == op) {
            return "MANUAL";
        }
        match self.default_action.trim().to_uppercase().as_str() {
            "AUTO" => "AUTO",
            "DENY" => "DENY",
            _ => "MANUAL",
        }
    }

    fn path() -> std::path::PathBuf {
        home().join("policy.json")
    }

    pub fn load() -> Self {
        std::fs::read(Self::path())
            .ok()
            .and_then(|d| serde_json::from_slice(&d).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> Result<()> {
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| ClientError::Format(e.to_string()))?;
        let path = Self::path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, data)?;
        Ok(())
    }
}

/// 待人工审批的申请（server_public_key 是服务端公钥，非机密，仅在内存保存）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingAuth {
    pub request_id: String,
    pub file_id: String,
    pub file_name: String,
    pub op_type: String,
    pub requester: String,
    pub reason: String,
    pub expires_at: String,
    #[serde(default)]
    pub expires_at_ms: i64,
    pub received_ms: i64,
    #[serde(skip_serializing)]
    pub server_public_key: String,
    pub kek_id: String,
    pub kek_version: i64,
}

/// 授权行为记录（本机展示，不含密钥材料）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthHistory {
    pub request_id: String,
    pub file_id: String,
    pub file_name: String,
    pub op_type: String,
    pub requester: String,
    /// AUTO_APPROVED / MANUAL_APPROVED / REJECTED / DENIED_BY_POLICY / FAILED
    pub result: String,
    pub message: String,
    pub at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelStatus {
    pub connected: bool,
    pub last_error: String,
    pub last_heartbeat_ms: i64,
    pub device_id: String,
    pub kek_id: String,
    pub kek_version: u32,
    pub policy: Policy,
    pub pending: Vec<PendingAuth>,
    pub recent: Vec<AuthHistory>,
}

struct Inner {
    base: String,
    ws_url: String,
    token: String,
    device_id: String,
    kek: Arc<Mutex<ClientKek>>,
    state: Mutex<State>,
    outbound: Mutex<mpsc::Sender<String>>,
}

struct State {
    connected: bool,
    last_error: String,
    last_heartbeat_ms: i64,
    pending: Vec<PendingAuth>,
    recent: Vec<AuthHistory>,
}

impl Inner {
    fn kek_id(&self) -> String {
        self.kek
            .lock()
            .map(|k| k.kek_id().to_string())
            .unwrap_or_default()
    }

    fn kek_version(&self) -> u32 {
        self.kek.lock().map(|k| k.active_version()).unwrap_or(0)
    }

    fn unwrap_dek(&self, envelope: &str) -> Result<[u8; 32]> {
        let k = self
            .kek
            .lock()
            .map_err(|_| ClientError::Key("本机 KEK 状态锁失败".into()))?;
        k.unwrap(envelope)
    }
}

/// 通道句柄：持有后台线程与共享状态。
pub struct ClientChannel {
    inner: Arc<Inner>,
    stop: Arc<AtomicBool>,
    policy: Mutex<Policy>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl ClientChannel {
    /// 启动通道（登录成功后调用）。未连上不影响本地加解密，只是「离线」。
    pub fn start(api: &Api, kek: Arc<Mutex<ClientKek>>, device_id: &str) -> Result<Self> {
        let token = api
            .token()
            .ok_or_else(|| ClientError::Config("尚未登录，无法建立客户端通道".into()))?
            .to_string();
        let (tx, rx) = mpsc::channel::<String>();
        let inner = Arc::new(Inner {
            base: api.base().to_string(),
            ws_url: api.ws_url(),
            token,
            device_id: device_id.to_string(),
            kek,
            state: Mutex::new(State {
                connected: false,
                last_error: String::new(),
                last_heartbeat_ms: 0,
                pending: Vec::new(),
                recent: Vec::new(),
            }),
            outbound: Mutex::new(tx),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let inner = inner.clone();
            let stop = stop.clone();
            std::thread::spawn(move || run_loop(inner, stop, rx))
        };
        Ok(Self {
            inner,
            stop,
            policy: Mutex::new(Policy::load()),
            worker: Mutex::new(Some(worker)),
        })
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(mut w) = self.worker.lock() {
            if let Some(h) = w.take() {
                let _ = h.join();
            }
        }
    }

    pub fn status(&self) -> ChannelStatus {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_ms();
        st.pending.retain(|p| p.expires_at_ms == 0 || p.expires_at_ms > now);
        let policy = self
            .policy
            .lock()
            .map(|p| p.clone())
            .unwrap_or_default();
        ChannelStatus {
            connected: st.connected,
            last_error: st.last_error.clone(),
            last_heartbeat_ms: st.last_heartbeat_ms,
            device_id: self.inner.device_id.clone(),
            kek_id: self.inner.kek_id(),
            kek_version: self.inner.kek_version(),
            policy,
            pending: st.pending.clone(),
            recent: st.recent.iter().take(50).cloned().collect(),
        }
    }

    pub fn policy(&self) -> Policy {
        self.policy
            .lock()
            .map(|p| p.clone())
            .unwrap_or_default()
    }

    pub fn set_policy(&self, policy: Policy) -> Result<()> {
        policy.save()?;
        if let Ok(mut p) = self.policy.lock() {
            *p = policy;
        }
        Ok(())
    }

    /// 人工审批：批准时回传本次 DEK（服务端公钥包裹），拒绝只回传原因。
    pub fn decide(&self, request_id: &str, approve: bool, reason: &str) -> Result<()> {
        let pending = {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = now_ms();
            st.pending.retain(|p| p.expires_at_ms == 0 || p.expires_at_ms > now);
            st.pending.iter().find(|p| p.request_id == request_id).cloned()
        };
        let Some(req) = pending else {
            return Err(ClientError::Config("该申请不存在或已被处理".into()));
        };
        let msg = if approve {
            build_decision(&self.inner, &req, true, false, "")?
        } else {
            serde_json::json!({
                "type": "auth.decision",
                "requestId": req.request_id,
                "decision": "REJECT",
                "reason": if reason.trim().is_empty() { "用户拒绝" } else { reason },
                "auto": false,
            })
            .to_string()
        };
        self.send(msg)?;
        // 本地立即移除，避免重复批准；服务端 CAS 会拒绝重复提交
        if let Ok(mut st) = self.inner.state.lock() {
            st.pending.retain(|p| p.request_id != request_id);
            st.recent.insert(0, history_of(&req, if approve { "MANUAL_APPROVED" } else { "REJECTED" }, reason));
            st.recent.truncate(200);
        }
        Ok(())
    }

    fn send(&self, msg: String) -> Result<()> {
        let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.connected {
            return Err(ClientError::Config(
                "客户端通道未连接，无法回复服务端授权申请".into(),
            ));
        }
        drop(st);
        self.inner
            .outbound
            .lock()
            .map_err(|_| ClientError::Config("通道发送队列不可用".into()))?
            .send(msg)
            .map_err(|_| ClientError::Config("通道发送队列已关闭".into()))
    }
}

impl Drop for ClientChannel {
    fn drop(&mut self) {
        self.stop();
    }
}

// ==================== 后台线程 ====================

fn run_loop(inner: Arc<Inner>, stop: Arc<AtomicBool>, rx: mpsc::Receiver<String>) {
    while !stop.load(Ordering::SeqCst) {
        match connect_socket(&inner) {
            Ok(mut socket) => {
                set_state(&inner, |s| {
                    s.connected = true;
                    s.last_error.clear();
                    s.last_heartbeat_ms = now_ms();
                });
                let hello = serde_json::json!({
                    "type": "hello",
                    "deviceId": inner.device_id,
                    "clientVersion": env!("CARGO_PKG_VERSION"),
                    "kekId": inner.kek_id(),
                    "kekVersion": inner.kek_version(),
                })
                .to_string();
                let _ = socket.send(Message::Text(hello.into()));

                let mut last_beat = now_ms();
                loop {
                    if stop.load(Ordering::SeqCst) {
                        let _ = socket.close(None);
                        break;
                    }
                    match socket.read() {
                        Ok(Message::Text(text)) => {
                            handle_message(&inner, text.as_str());
                        }
                        Ok(Message::Close(_)) => break,
                        Ok(_) => {}
                        Err(tungstenite::Error::Io(e))
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut => {}
                        Err(e) => {
                            set_state(&inner, |s| {
                                s.last_error = format!("连接中断: {e}");
                            });
                            break;
                        }
                    }
                    // 发送队列：人工审批/策略决定都从这里出去
                    while let Ok(msg) = rx.try_recv() {
                        if socket.send(Message::Text(msg.into())).is_err() {
                            break;
                        }
                    }
                    if now_ms() - last_beat > 15_000 {
                        last_beat = now_ms();
                        let beat = serde_json::json!({
                            "type": "heartbeat",
                            "ts": now_ms(),
                            "kekId": inner.kek_id(),
                            "kekVersion": inner.kek_version(),
                        })
                        .to_string();
                        if socket.send(Message::Text(beat.into())).is_err() {
                            break;
                        }
                    }
                }
                set_state(&inner, |s| {
                    s.connected = false;
                    // 断线后未决申请全部失效（服务端也会超时置 EXPIRED）
                    s.pending.clear();
                });
            }
            Err(e) => {
                set_state(&inner, |s| {
                    s.connected = false;
                    s.last_error = e;
                });
            }
        }
        // 5 秒重连间隔（期间保持「离线」状态）
        for _ in 0..50 {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn connect_socket(
    inner: &Arc<Inner>,
) -> std::result::Result<tungstenite::WebSocket<MaybeTlsStream<std::net::TcpStream>>, String> {
    let mut request = inner
        .ws_url
        .as_str()
        .into_client_request()
        .map_err(|e| format!("WebSocket 地址非法: {e}"))?;
    let auth = HeaderValue::from_str(&format!("Bearer {}", inner.token))
        .map_err(|_| "会话令牌无法写入握手头".to_string())?;
    request.headers_mut().insert("Authorization", auth);
    let dev = HeaderValue::from_str(&inner.device_id)
        .map_err(|_| "设备 ID 无法写入握手头".to_string())?;
    request.headers_mut().insert("X-Device-Id", dev);

    let (mut socket, _resp) =
        tungstenite::connect(request).map_err(|e| format!("连接服务端失败: {e}"))?;
    // 读超时用于在阻塞读上周期性发送心跳、并在本地处理审批回复
    set_read_timeout(socket.get_mut(), Some(Duration::from_secs(1)))
        .map_err(|e| format!("设置读超时失败: {e}"))?;
    Ok(socket)
}

fn set_read_timeout(
    stream: &mut MaybeTlsStream<std::net::TcpStream>,
    d: Option<Duration>,
) -> std::io::Result<()> {
    match stream {
        MaybeTlsStream::Plain(s) => s.set_read_timeout(d),
        MaybeTlsStream::Rustls(s) => s.sock.set_read_timeout(d),
        _ => Ok(()),
    }
}

fn handle_message(inner: &Arc<Inner>, text: &str) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return;
    };
    let kind = v.get("type").and_then(|x| x.as_str()).unwrap_or_default();
    match kind {
        "auth.request" => {
            let req = PendingAuth {
                request_id: s_of(&v, "requestId"),
                file_id: s_of(&v, "fileId"),
                file_name: s_of(&v, "fileName"),
                op_type: s_of(&v, "opType"),
                requester: s_of(&v, "requester"),
                reason: s_of(&v, "reason"),
                expires_at: s_of(&v, "expiresAt"),
                expires_at_ms: v.get("expiresInSeconds").and_then(|x| x.as_i64())
                    .map(|ttl| now_ms().saturating_add(ttl.saturating_mul(1000))).unwrap_or(0),
                received_ms: now_ms(),
                server_public_key: s_of(&v, "serverPublicKey"),
                kek_id: s_of(&v, "kekId"),
                kek_version: v.get("kekVersion").and_then(|x| x.as_i64()).unwrap_or(0),
            };
            let policy = Policy::load();
            let decision = policy.decide(&req.requester, &req.op_type);
            match decision {
                "DENY" => {
                    let msg = serde_json::json!({
                        "type": "auth.decision",
                        "requestId": req.request_id,
                        "decision": "REJECT",
                        "reason": format!("策略拒绝：来源 {} / 操作 {}", req.requester, req.op_type),
                        "auto": true,
                    })
                    .to_string();
                    queue(inner, msg);
                    push_history(inner, history_of(&req, "DENIED_BY_POLICY", "来源或操作不符合策略"));
                }
                "AUTO" => match build_decision(inner, &req, true, true, "") {
                    Ok(msg) => {
                        queue(inner, msg);
                        push_history(inner, history_of(&req, "AUTO_APPROVED", "命中自动批准规则"));
                    }
                    Err(e) => {
                        let msg = serde_json::json!({
                            "type": "auth.decision",
                            "requestId": req.request_id,
                            "decision": "REJECT",
                            "reason": format!("客户端无法完成本次解包: {e}"),
                            "auto": true,
                        })
                        .to_string();
                        queue(inner, msg);
                        push_history(inner, history_of(&req, "FAILED", &e.to_string()));
                    }
                },
                _ => {
                    if let Ok(mut st) = inner.state.lock() {
                        st.pending.retain(|p| p.request_id != req.request_id);
                        st.pending.push(req.clone());
                    }
                    push_history(inner, history_of(&req, "PENDING", "等待人工审批"));
                }
            }
        }
        "hello.ack" | "heartbeat.ack" => {
            set_state(inner, |s| s.last_heartbeat_ms = now_ms());
        }
        "auth.cancelAll" => {
            if let Ok(mut st) = inner.state.lock() {
                st.pending.clear();
            }
        }
        "error" => {
            let msg = s_of(&v, "message");
            set_state(inner, |s| s.last_error = msg);
        }
        _ => {}
    }
}

/// 用本机 KEK 解包本次文件的 DEK，再用服务端一次性公钥 RSA-OAEP 包裹。
fn build_decision(
    inner: &Arc<Inner>,
    req: &PendingAuth,
    approve: bool,
    auto: bool,
    reason: &str,
) -> Result<String> {
    let mut api = Api::new(&inner.base)?;
    api.set_token(Some(inner.token.clone()));
    let meta = api.wrapped_dek(&req.file_id)?;
    let wrapped = meta
        .get("wrappedDek")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ClientError::Format("未能取得该文件的 Wrapped DEK".into()))?;
    let mut dek = inner.unwrap_dek(wrapped)?;
    let pubkey = RsaPublicKey::from_public_key_der(&base64_decode(&req.server_public_key)?)
        .map_err(|e| ClientError::Key(format!("服务端公钥解析失败: {e}")))?;
    let wrapped_dek = pubkey
        .encrypt(&mut rand::thread_rng(), Oaep::new::<Sha256>(), &dek)
        .map_err(|e| ClientError::Key(format!("DEK 包裹失败: {e}")))?;
    dek.zeroize();
    Ok(serde_json::json!({
        "type": "auth.decision",
        "requestId": req.request_id,
        "decision": if approve { "APPROVE" } else { "REJECT" },
        "dekCipher": base64_encode(&wrapped_dek),
        "reason": reason,
        "auto": auto,
        "decidedAt": now_ms(),
    })
    .to_string())
}

fn queue(inner: &Arc<Inner>, msg: String) {
    if let Ok(tx) = inner.outbound.lock() {
        let _ = tx.send(msg);
    }
}

fn push_history(inner: &Arc<Inner>, h: AuthHistory) {
    if let Ok(mut st) = inner.state.lock() {
        st.recent.insert(0, h);
        st.recent.truncate(200);
    }
}

fn history_of(req: &PendingAuth, result: &str, message: &str) -> AuthHistory {
    AuthHistory {
        request_id: req.request_id.clone(),
        file_id: req.file_id.clone(),
        file_name: req.file_name.clone(),
        op_type: req.op_type.clone(),
        requester: req.requester.clone(),
        result: result.to_string(),
        message: message.to_string(),
        at_ms: now_ms(),
    }
}

fn set_state(inner: &Arc<Inner>, f: impl FnOnce(&mut State)) {
    if let Ok(mut st) = inner.state.lock() {
        f(&mut st);
    }
}

fn s_of(v: &serde_json::Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string()
}
