//! 端到端验收：租户级密钥模式自动分流。
//!
//! 覆盖的接口分流（与设计表一致）：
//!
//! | 业务接口 | 托管模式 | 自管模式 |
//! |---|---|---|
//! | 上传文件 | `/files/upload`（服务端加密） | `/files/upload-cipher`（客户端加密） |
//! | 下载密文 | 仅运维角色 | 客户端使用 |
//! | 下载明文 | `/files/{id}/decrypt` 服务端自动解密 | 需客户端反向授权 |
//!
//! 需要真实运行中的 Security Server（自管模式必须走 WebSocket 反向授权，
//! 因此不能用纯 HTTP 模拟）。运行方式：
//!
//! ```text
//! PLMSEC_E2E_BASE=http://localhost:18090 cargo test -p plmsec-client --test e2e_modes -- --test-threads=1
//! ```
//!
//! 未设置 `PLMSEC_E2E_BASE` 时自动跳过，保证离线环境 `cargo test` 仍然通过。
//! 测试只使用临时目录作为 PLMSEC_HOME，不会污染真实用户数据。

use plmsec_client::{now_ms, Client, Policy};
use serde_json::json;

const TENANT: &str = "tenant-A";

struct Harness {
    base: String,
    token: String,
}

impl Harness {
    /// 用一个全新设备注册第二个会话（模拟「服务端/PLM 侧」调用方）。
    fn new_caller(base: &str) -> Self {
        let (_, pub_b64) = rsa_keypair();
        let body = json!({
            "tenantCode": TENANT,
            "username": "alice",
            "password": "alice-pass-123",
            "deviceName": format!("e2e-caller-{}", now_ms()),
            "osInfo": "windows",
            "appVersion": "e2e",
            "publicKey": pub_b64,
        });
        let resp: serde_json::Value = reqwest::blocking::Client::new()
            .post(format!("{base}/api/v1/devices/register"))
            .json(&body)
            .send()
            .expect("设备注册请求失败")
            .json()
            .expect("设备注册响应不是 JSON");
        let token = resp["data"]["sessionToken"]
            .as_str()
            .expect("注册响应缺少 sessionToken")
            .to_string();
        Self { base: base.to_string(), token }
    }

    /// 调用服务端解密接口，返回 (HTTP 状态, 明文或错误体)
    fn decrypt(&self, file_id: &str, query: &str) -> (u16, Vec<u8>) {
        let resp = reqwest::blocking::Client::new()
            .post(format!("{}/api/v1/files/{file_id}/decrypt?{query}", self.base))
            .header("Authorization", format!("Bearer {}", self.token))
            .send()
            .expect("解密请求失败");
        let status = resp.status().as_u16();
        (status, resp.bytes().expect("读取响应失败").to_vec())
    }

    fn get_status(&self, path: &str) -> u16 {
        reqwest::blocking::Client::new()
            .get(format!("{}{path}", self.base))
            .header("Authorization", format!("Bearer {}", self.token))
            .send()
            .expect("GET 请求失败")
            .status()
            .as_u16()
    }

    /// 原始上传请求：用于验证服务端按租户模式拒绝错误通道
    fn upload(&self, path: &str, headers: &[(&str, &str)], body: &[u8]) -> u16 {
        let mut b = reqwest::blocking::Client::new()
            .post(format!("{}{path}", self.base))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/octet-stream");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(body.to_vec())
            .send()
            .expect("上传请求失败")
            .status()
            .as_u16()
    }
}

fn rsa_keypair() -> (Vec<u8>, String) {
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
    let key = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).expect("生成 RSA 密钥失败");
    let pubkey = rsa::RsaPublicKey::from(&key);
    let der = pubkey.to_public_key_der().expect("导出公钥失败");
    use base64::Engine;
    (
        key.to_pkcs8_der().expect("导出私钥失败").as_bytes().to_vec(),
        base64::engine::general_purpose::STANDARD.encode(der.as_bytes()),
    )
}

fn wait_pending(client: &Client, file_id: &str, seconds: u64) -> Option<String> {
    for _ in 0..seconds * 10 {
        let st = client.channel_status();
        if let Some(p) = st.pending.iter().find(|p| p.file_id == file_id) {
            return Some(p.request_id.clone());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    None
}

fn wait_online(client: &Client, seconds: u64) -> bool {
    for _ in 0..seconds * 4 {
        if client.channel_status().connected {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    false
}

fn connect(base: &str) -> Client {
    let (client, info) = Client::connect(base, TENANT, "alice", "alice-pass-123", "e2e-client")
        .expect("客户端连接失败");
    assert!(wait_online(&client, 20), "客户端长连接未建立");
    // 客户端持有本机 KEK，恒按客户自管处理
    assert_eq!(info.key_mode, "CLIENT_MANAGED");
    client
}

#[test]
fn e2e_tenant_mode_dispatch() {
    let Ok(base) = std::env::var("PLMSEC_E2E_BASE") else {
        eprintln!("未设置 PLMSEC_E2E_BASE，跳过端到端测试");
        return;
    };

    // 独立的数据根目录，避免影响真实用户客户端数据
    let home = std::env::temp_dir().join(format!("plmsec-e2e-{}", now_ms()));
    std::fs::create_dir_all(&home).expect("创建临时目录失败");
    std::env::set_var("PLMSEC_HOME", &home);

    let plain = "端到端测试：租户模式决定执行端\n".repeat(3);
    let src = home.join("plain.txt");
    std::fs::write(&src, plain.as_bytes()).expect("写入明文失败");
    let out = home.join("download.txt");

    let caller = Harness::new_caller(&base);
    let sink: plmsec_client::ProgressSink = std::sync::Arc::new(|_| {});

    // ==================== 阶段一：平台托管（服务端 KEK） ====================
    let client = connect(&base);

    // 平台托管通道：明文直达服务端，由服务端 OpenBao KEK 加密（PLM Web 走这条）
    let sm_file_id = format!("F-e2e-sm-{}", now_ms());
    assert_eq!(
        caller.upload(
            "/api/v1/files/upload",
            &[
                ("X-Tenant-Id", TENANT),
                ("X-File-Id", sm_file_id.as_str()),
                ("X-File-Name", "server-managed.txt"),
            ],
            plain.as_bytes(),
        ),
        200,
        "平台托管明文上传失败"
    );

    // 托管模式密文下载仅限运维：普通用户被拒绝
    assert_eq!(
        caller.get_status(&format!("/api/v1/files/{}/download", sm_file_id)),
        403,
        "普通用户不应能下载托管模式密文"
    );

    // 托管模式下面向 PLM 的明文解密由服务端自动完成，无需客户端参与
    let (status, body) = caller.decrypt(&sm_file_id, "opType=PREVIEW&requester=PLM");
    assert_eq!(status, 200, "服务端托管解密失败: {}", String::from_utf8_lossy(&body));
    assert_eq!(String::from_utf8_lossy(&body), plain, "服务端托管明文不一致");

    // 客户端下载：直接拿到明文并校验摘要
    let dl = client
        .download_with_progress(&sm_file_id, &out, &sink)
        .expect("平台托管下载失败");
    let dl = match dl {
        plmsec_client::DownloadResult::Completed(o) => o,
        other => panic!("平台托管下载不应进入审批: {other:?}"),
    };
    assert!(dl.sha256_verified, "平台托管下载摘要校验失败");
    assert_eq!(std::fs::read_to_string(&out).expect("读取明文失败"), plain);
    drop(client);

    // ==================== 阶段二：客户自管（客户端 KEK） ====================
    let client = connect(&base);
    assert_eq!(client.tenant_mode().as_str(), "CLIENT_MANAGED");


    // 客户端本地加密上传
    let cm = client
        .upload_with_progress(&src, "P-DEFAULT", &sink)
        .expect("客户自管上传失败");
    assert_eq!(cm.key_mode, "CLIENT_MANAGED");

    // 客户端下载：密文 + 本机 KEK 解包
    let dl = client
        .download_with_progress(&cm.file_id, &out, &sink)
        .expect("客户自管下载失败");
    let dl = match dl {
        plmsec_client::DownloadResult::Completed(o) => o,
        other => panic!("客户自管下载不应进入审批: {other:?}"),
    };
    assert!(dl.sha256_verified);
    assert_eq!(std::fs::read_to_string(&out).expect("读取明文失败"), plain);

    // ---------- 反向授权：自动批准 ----------
    let (status, body) = caller.decrypt(&cm.file_id, "opType=PREVIEW&requester=PLM&reason=e2e");
    assert_eq!(
        status, 200,
        "客户端托管解密（自动批准）失败: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(String::from_utf8_lossy(&body), plain, "客户端托管明文不一致");
    assert!(
        client
            .channel_status()
            .recent
            .iter()
            .any(|h| h.result == "AUTO_APPROVED"),
        "未记录自动批准行为"
    );

    // ---------- 未知来源：策略直接拒绝 ----------
    let (status, body) = caller.decrypt(&cm.file_id, "opType=PREVIEW&requester=UNKNOWN");
    assert_eq!(status, 403, "未知来源应被拒绝: {}", String::from_utf8_lossy(&body));

    // ---------- 人工审批：批准 ----------
    let mut policy = client.policy();
    policy.auto_ops.clear();
    policy.manual_ops = vec!["PREVIEW".to_string()];
    client.set_policy(policy).expect("写入人工审批策略失败");

    let caller_manual = Harness::new_caller(&base);
    let file_for_manual = cm.file_id.clone();
    let approve = std::thread::spawn(move || {
        caller_manual.decrypt(&file_for_manual, "opType=PREVIEW&requester=PLM&reason=manual")
    });
    let rid = wait_pending(&client, &cm.file_id, 15).expect("未收到人工审批申请");
    client.auth_decide(&rid, true, "e2e 人工批准").expect("人工批准失败");
    let (status, body) = approve.join().expect("审批线程失败");
    assert_eq!(status, 200, "人工批准后解密失败: {}", String::from_utf8_lossy(&body));
    assert_eq!(String::from_utf8_lossy(&body), plain);
    assert!(
        client.auth_decide(&rid, true, "重复提交").is_err(),
        "同一申请不应允许重复批准"
    );

    // ---------- 人工审批：拒绝 ----------
    let caller_reject = Harness::new_caller(&base);
    let file_for_reject = cm.file_id.clone();
    let reject = std::thread::spawn(move || {
        caller_reject.decrypt(&file_for_reject, "opType=PREVIEW&requester=PLM&reason=reject")
    });
    let rid2 = wait_pending(&client, &cm.file_id, 15).expect("未收到人工审批申请");
    client.auth_decide(&rid2, false, "e2e 人工拒绝").expect("人工拒绝失败");
    let (status, body) = reject.join().expect("拒绝线程失败");
    assert_eq!(status, 403, "拒绝后不应解密成功: {}", String::from_utf8_lossy(&body));

    // 恢复默认策略，继续后续场景
    let mut restore = client.policy();
    restore.auto_ops = vec!["PREVIEW".to_string()];
    restore.manual_ops = vec!["DOWNLOAD".to_string(), "EXPORT".to_string()];
    client.set_policy(restore).expect("恢复策略失败");

    // ---------- KEK 轮换后：新文件用新版本，历史文件仍可解 ----------
    let v2 = client.client_kek_rotate().expect("KEK 轮换失败");
    assert!(v2 >= 2);
    let cm2 = client
        .upload_with_progress(&src, "P-DEFAULT", &sink)
        .expect("轮换后上传失败");
    let (s2, b2) = caller.decrypt(&cm2.file_id, "opType=PREVIEW&requester=PLM");
    assert_eq!(s2, 200, "轮换后新文件解密失败: {}", String::from_utf8_lossy(&b2));
    let (s1, b1) = caller.decrypt(&cm.file_id, "opType=PREVIEW&requester=PLM");
    assert_eq!(s1, 200, "轮换后历史文件解密失败: {}", String::from_utf8_lossy(&b1));

    // ---------- 客户端离线：服务端必须拒绝 ----------
    drop(client);
    std::thread::sleep(std::time::Duration::from_millis(500));
    let (status, body) = caller.decrypt(&cm.file_id, "opType=PREVIEW&requester=PLM");
    assert_eq!(
        status, 409,
        "客户端离线时服务端不应解密成功: {}",
        String::from_utf8_lossy(&body)
    );

    // 模式由 KEK 归属决定，无需切换租户状态

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn policy_defaults_are_safe() {
    let p = Policy::default();
    assert_eq!(p.decide("PLM", "PREVIEW"), "AUTO");
    assert_eq!(p.decide("PLM", "DOWNLOAD"), "MANUAL");
    assert_eq!(p.decide("PLM", "EXPORT"), "MANUAL");
    assert_eq!(p.decide("OTHER", "PREVIEW"), "DENY");
}
