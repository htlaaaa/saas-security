//! 在隔离测试租户下验证模式二（企业共享 KEK）与平台托管的边界。
//! 设置 PLMSEC_E2E_BASE 后以 --test-threads=1 执行，需已存在 alice / bob 测试账号。
//! 未配置服务时跳过网络测试。
use plmsec_client::{now_ms, Client, Policy};
use serde_json::json;

const TENANT: &str = "tenant-A";
const ALICE_PASS: &str = "alice-pass-12345";
const BOB_PASS: &str = "bob-pass-12345";
/// 私钥备份口令：独立于平台登录密码，用于验证换电脑恢复
const BACKUP_PASS: &str = "E2E-UserKey-Backup-2026";

struct Harness {
    base: String,
    token: String,
}

impl Harness {
    /// 用一个全新设备注册会话（模拟「服务端/PLM 侧」调用方）。
    fn member(base: &str, username: &str, password: &str) -> Self {
        let (_, pub_b64) = rsa_keypair();
        let body = json!({
            "tenantCode": TENANT,
            "username": username,
            "password": password,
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

    fn decrypt(&self, file_id: &str, query: &str) -> (u16, Vec<u8>) {
        let resp = reqwest::blocking::Client::new()
            .post(format!("{}/api/v1/files/{file_id}/decrypt?{query}", self.base))
            .header("Authorization", format!("Bearer {}", self.token))
            .send()
            .expect("解密请求失败");
        (resp.status().as_u16(), resp.bytes().expect("读取响应失败").to_vec())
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

fn connect(base: &str, user: &str, password: &str, device: &str) -> Client {
    let (client, info) = Client::connect(base, TENANT, user, password, device)
        .unwrap_or_else(|e| panic!("客户端连接失败 {user}: {e}"));
    assert!(matches!(info.key_mode.as_str(), "SERVER_MANAGED" | "SHARED_KEK"));
    client
}

#[test]
fn e2e_shared_kek_mode() {
    let Ok(base) = std::env::var("PLMSEC_E2E_BASE") else {
        eprintln!("未设置 PLMSEC_E2E_BASE，跳过端到端测试");
        return;
    };

    let home = std::env::temp_dir().join(format!("plmsec-e2e-{}", now_ms()));
    std::fs::create_dir_all(&home).expect("创建临时目录失败");
    std::env::set_var("PLMSEC_HOME", &home);

    let plain = "模式二端到端：企业共享密钥 + 每成员密钥包\n".repeat(3);
    let src = home.join("plain.txt");
    std::fs::write(&src, plain.as_bytes()).expect("写入明文失败");
    let out = home.join("download.txt");
    let sink: plmsec_client::ProgressSink = std::sync::Arc::new(|_| {});

    // ==================== 启用企业加密 ====================
    let client = connect(&base, "alice", ALICE_PASS, "e2e-alice-pc1");
    let first = client.client_kek_info().unwrap().kek_id;
    let original = std::fs::read_dir(&home).unwrap().flatten()
        .map(|entry| entry.path())
        .find(|p| p.file_name().unwrap().to_string_lossy().starts_with("clientkek-")).unwrap();
    let hosted = client.upload_with_progress(&src, "P-DEFAULT", &sink).unwrap();
    assert_eq!(hosted.key_mode, "SERVER_MANAGED");
    let local = client.upload_local_with_retry_id(&src, "P-DEFAULT", &sink).0.unwrap();
    assert_eq!(local.key_mode, "CLIENT_MANAGED");
    client.download_with_progress(&local.file_id, &out, &sink).unwrap();
    assert_eq!(std::fs::read_to_string(&out).unwrap(), plain);
    // 幂等：已启用时返回 ALREADY_ENROLLED / 或提示等待授权
    assert!(client.shared_enable().is_err(), "管理员未备份时不能启用");
    client.identity_backup(BACKUP_PASS).unwrap();
    client.shared_enable().expect("启用失败");
    let status = client.shared_status().expect("读取共享密钥状态失败");
    assert_eq!(status["identityState"], "MATCH", "本机私钥必须与服务端公钥一致");
    assert_eq!(status["enrolled"], true, "启用后应当持有自己的密钥包");

    let package = home.join("plain.txt.plmenc");
    client.seal_portable(&src, &mut std::fs::File::create(&package).unwrap()).unwrap();
    client.open_portable(&package, &mut std::fs::File::create(&out).unwrap()).unwrap();
    assert_eq!(std::fs::read_to_string(&out).unwrap(), plain);
    // 超过旧版 63 MiB 内存限制，分块处理并验证完整性、错误清理。
    let large = home.join("large.dat");
    let sealed = home.join("large.dat.plmenc");
    std::fs::File::create(&large).unwrap().set_len(64 * 1024 * 1024 + 7).unwrap();
    client.seal_portable(&large, &mut std::fs::File::create(&sealed).unwrap()).unwrap();
    client.open_portable(&sealed, &mut std::fs::File::create(&out).unwrap()).unwrap();
    assert_eq!(plmsec_crypto::hash_file(&large).unwrap(), plmsec_crypto::hash_file(&out).unwrap());
    std::fs::OpenOptions::new().write(true).open(&sealed).unwrap().set_len(100000).unwrap();
    assert!(client.open_portable(&sealed, &mut std::fs::File::create(&out).unwrap()).is_err());
    assert_eq!(std::fs::metadata(&out).unwrap().len(), 0);

    let mut changed = std::fs::read(&package).unwrap();
    *changed.last_mut().unwrap() ^= 1;
    let bad = home.join("changed.plmenc");
    std::fs::write(&bad, changed).unwrap();
    assert!(client.open_portable(&bad, &mut std::fs::File::create(&out).unwrap()).is_err());
    assert_eq!(std::fs::metadata(&out).unwrap().len(), 0);
    if let Ok(secret) = std::env::var("PLMSEC_TEST_PLM") {
        let url = format!("{base}/api/v1/plm/requests");
        let no_auth = reqwest::blocking::Client::new().post(&url).send().unwrap();
        assert_eq!(no_auth.status().as_u16(), 401);
        for (purpose, approve) in [("PREVIEW", false), ("DOWNLOAD", true), ("PREVIEW", true)] {
            let bytes = std::fs::read(&package).unwrap();
            let request = reqwest::blocking::Client::new().post(&url).bearer_auth(&secret)
                .header("X-Plm-User", "demo").header("X-Plm-Purpose", purpose)
                .header("Content-Type", "application/octet-stream").body(bytes);
            let response = std::thread::spawn(move || request.send().unwrap());
            let mut pending = None;
            for _ in 0..40 {
                let view = client.shared_status().unwrap();
                let item = &view["plmRequests"][0];
                if item["id"].is_string() {
                    pending = Some(item.clone());
                    break;
                }
                if response.is_finished() { break; }
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
            let Some(item) = pending else { panic!("PLM 未送达 {:?}",response.join().unwrap().status()) };
            assert_eq!(item["purpose"], purpose);
            assert_eq!(item["fileName"], "plain.txt");
            let id = item["id"].as_str().unwrap();
            let file = item["fileId"].as_str().unwrap();
            client.decide_plm(id, file, approve).unwrap();
            let r = response.join().unwrap();
            assert_eq!(r.status().as_u16(), if approve {200} else {403});
            if approve { assert_eq!(r.bytes().unwrap().as_ref(), plain.as_bytes()); }
            assert!(client.decide_plm(id, file, true).is_err());
        }
    }
    // ==================== 上传 / 下载 ====================
    let up = client
        .upload_with_progress(&src, "P-DEFAULT", &sink)
        .expect("企业共享上传失败");
    assert_eq!(up.key_mode, "SHARED_KEK");
    let dl = match client.download_with_progress(&up.file_id, &out, &sink).expect("下载失败") {
        plmsec_client::DownloadResult::Completed(o) => o,
        other => panic!("共享文件本地解密不应进入审批: {other:?}"),
    };
    assert!(dl.sha256_verified);
    assert_eq!(std::fs::read_to_string(&out).unwrap(), plain);

    if let Ok(token) = std::env::var("PLMSEC_TEST_CONSOLE") {
        // 模拟旧版本已建企业密钥但仍由平台托管。管理员应复用原密钥完成启用。
        let resp = reqwest::blocking::Client::new()
            .post(format!("{base}/api/v1/console/tenants/{TENANT}/key-mode"))
            .bearer_auth(&token).json(&json!({"keyMode":"SERVER_MANAGED"})).send().unwrap();
        assert!(resp.status().is_success());
        client.shared_enable().unwrap();
        assert!(client.upload_server_managed(&src, "P-DEFAULT", &sink).is_err());
        for approve in [false, true] {
            let url = format!("{base}/api/v1/console/files/{}/download", up.file_id);
            let auth = token.clone();
            let download = std::thread::spawn(move || {
                let r = reqwest::blocking::Client::new().get(url).bearer_auth(auth)
                    .header("X-Tenant-Id", TENANT).send().unwrap();
                (r.status().as_u16(), r.bytes().unwrap())
            });
            let mut request = String::new();
            for _ in 0..40 {
                let view = client.shared_status().unwrap();
                if let Some(id) = view["deliveries"][0]["id"].as_str() {
                    request = id.to_owned();
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
            assert!(!request.is_empty(), "管理台申请未到达");
            client.deliver_to_console(&request, &up.file_id, approve).unwrap();
            let (code, bytes) = download.join().unwrap();
            if approve {
                assert_eq!(code, 200);
                assert_eq!(bytes.as_ref(), plain.as_bytes());
            } else {
                assert_eq!(code, 403);
            }
            assert!(client.deliver_to_console(&request, &up.file_id, true).is_err());
        }
    }

    // ==================== 服务端无法解密 ====================
    let caller = Harness::member(&base, "alice", ALICE_PASS);
    let (code, body) = caller.decrypt(&up.file_id, "opType=PREVIEW&requester=PLM");
    assert_eq!(code, 409, "服务端不应能解密企业共享文件");
    assert!(
        String::from_utf8_lossy(&body).contains("企业共享"),
        "错误信息应说明企业共享密钥: {}",
        String::from_utf8_lossy(&body)
    );

    // ==================== 未授权的成员：不可见、取不到密钥包 ====================
    let bob = Harness::member(&base, "bob", BOB_PASS);
    let meta = format!("/api/v1/files/{}", up.file_id);
    let (code, content) = bob.decrypt(&hosted.file_id, "");
    assert_eq!(code, 200, "同企业无需逐份共享");
    assert_eq!(content, plain.as_bytes());
    client.set_sharing(&hosted.file_id, false).unwrap();
    assert_eq!(bob.decrypt(&hosted.file_id, "").0, 403);
    assert_eq!(bob.get_status(&meta), 200, "同企业新文件默认可见");
    client.set_sharing(&up.file_id, false).unwrap();
    assert_eq!(bob.get_status(&meta), 403, "停止共享应当生效");
    client.set_sharing(&up.file_id, true).expect("开启企业共享失败");
    assert_eq!(bob.get_status(&meta), 200, "共享后文件应可见");
    assert_eq!(bob.get_status(&format!("{meta}/wrapped-dek")), 403, "无密钥包不得取 DEK");

    // 未登记用户公钥的成员无法被授权（必须先在客户端登录一次）
    let bob_id = client
        .shared_members()
        .expect("读取成员失败")
        .get("records")
        .and_then(|v| v.as_array())
        .and_then(|rows| {
            rows.iter()
                .find(|m| m.get("username").and_then(|u| u.as_str()) == Some("bob"))
                .and_then(|m| m.get("userId").and_then(|u| u.as_str()).map(str::to_string))
        })
        .expect("成员列表缺少 bob");
    assert!(
        client.shared_grant(&bob_id).is_err(),
        "未登记公钥的成员不应被授权"
    );

    // ==================== 换电脑：先拒绝，恢复私钥后可解密 ====================
    assert!(client.identity_backup(BACKUP_PASS).is_err(), "不得覆盖原有恢复备份");
    drop(client);

    // 同一 Windows 用户下切换成员，必须使用独立设备和本机密钥。
    // 模拟旧版本误把 alice 的设备文件迁到 bob 的文件名。
    let old = home.join("device-tenant-A-alice.key");
    let misnamed = home.join("device-tenant-A-bob.key");
    std::fs::copy(&old, &misnamed).unwrap();
    let second = connect(&base, "bob", BOB_PASS, "e2e-bob");
    assert_ne!(std::fs::read(&old).unwrap(), std::fs::read(&misnamed).unwrap());
    assert!(std::fs::read_dir(&home).unwrap().flatten().any(|entry| {
        entry.path().extension().is_some_and(|s| s == "bak")
            && std::fs::read(entry.path()).unwrap() == std::fs::read(&old).unwrap()
    }));
    assert_ne!(first, second.client_kek_info().unwrap().kek_id);
    assert!(second.download_with_progress(&local.file_id, &out, &sink).is_err());
    let foreign = home.join("other-device.bin");
    second.client_kek_backup(foreign.to_str().unwrap()).unwrap();
    drop(second);

    // 重现旧版跨设备恢复后登录触发 40306。没有匹配的备份时只暂停单机功能。
    let saved = std::fs::read(&original).unwrap();
    std::fs::copy(&foreign, &original).unwrap();
    let limited = connect(&base, "alice", ALICE_PASS, "e2e-alice-pc1");
    assert!(limited.client_kek_info().is_err());
    assert!(limited.client_kek_restore(foreign.to_str().unwrap()).is_err());
    limited.download_with_progress(&hosted.file_id, &out, &sink).unwrap();
    assert_eq!(std::fs::read_to_string(&out).unwrap(), plain);
    drop(limited);

    let previous = original.with_extension("before-restore.bin");
    std::fs::write(&previous, &saved).unwrap();
    let owner = connect(&base, "alice", ALICE_PASS, "e2e-alice-pc1");
    assert_eq!(first, owner.client_kek_info().unwrap().kek_id);
    assert!(owner.client_kek_restore(foreign.to_str().unwrap()).is_err());
    assert_eq!(std::fs::read(&original).unwrap(), std::fs::read(&foreign).unwrap());
    assert_eq!(std::fs::read(&previous).unwrap(), saved);
    owner.download_with_progress(&local.file_id, &out, &sink).unwrap();
    assert_eq!(std::fs::read_to_string(&out).unwrap(), plain);
    let decide = |approver: &Client, name: &str, approve: bool| {
        let state = approver.shared_status().unwrap();
        let r = state["requests"].as_array().unwrap().iter().find(|r| r["username"] == name).expect("未收到设备申请");
        let id = r["requestId"].as_str().unwrap();
        let fp = r["fingerprint"].as_str().unwrap();
        assert!(approver.decide_device(id, "invalid", true).is_err());
        approver.decide_device(id, fp, approve).unwrap();
        assert!(approver.decide_device(id, fp, true).is_err());
    };
    decide(&owner, "bob", false);
    drop(owner);
    let second = connect(&base, "bob", BOB_PASS, "e2e-bob");
    assert_eq!(second.shared_status().unwrap()["deviceStatus"], "REJECTED");
    second.join_team(true).unwrap();
    drop(second);
    let owner = connect(&base, "alice", ALICE_PASS, "e2e-alice-pc1");
    decide(&owner, "bob", true);
    drop(owner);
    let second = connect(&base, "bob", BOB_PASS, "e2e-bob");
    assert!(second.shared_rotate().is_err());
    second.open_portable(&package, &mut std::fs::File::create(&out).unwrap()).unwrap();
    assert_eq!(std::fs::read_to_string(&out).unwrap(), plain);
    second.download_with_progress(&up.file_id, &out, &sink).unwrap();
    assert_eq!(std::fs::read_to_string(&out).unwrap(), plain);
    drop(second);
    let owner = connect(&base, "alice", ALICE_PASS, "e2e-alice-pc1");
    let bob_home = home.join("bob-pc2");
    std::env::set_var("PLMSEC_HOME", &bob_home);
    let new_bob = connect(&base, "bob", BOB_PASS, "e2e-bob-pc2");
    assert!(new_bob.open_portable(&package, &mut std::fs::File::create(&out).unwrap()).is_err());
    assert!(new_bob.download_with_progress(&up.file_id, &out, &sink).is_err());
    drop(new_bob);
    std::env::set_var("PLMSEC_HOME", &home);
    let old_bob = connect(&base, "bob", BOB_PASS, "e2e-bob");
    decide(&old_bob, "bob", true);
    drop(old_bob);
    let replacement = home.join("replacement");
    std::env::set_var("PLMSEC_HOME", &replacement);
    let replacement_bob = connect(&base, "bob", BOB_PASS, "replacement");
    assert_eq!(replacement_bob.shared_status().unwrap()["deviceStatus"], "PENDING");
    decide(&owner, "bob", true);
    replacement_bob.download_with_progress(&up.file_id, &out, &sink).unwrap();
    drop(replacement_bob);
    std::env::set_var("PLMSEC_HOME", &home);
    owner.shared_rotate().expect("管理员更新密钥");
    let next = owner.upload_with_progress(&src, "P-DEFAULT", &sink).unwrap();
    drop(owner);
    std::env::set_var("PLMSEC_HOME", &bob_home);
    let new_bob = connect(&base, "bob", BOB_PASS, "e2e-bob-pc2");
    for id in [&up.file_id, &next.file_id] {
        new_bob.download_with_progress(id, &out, &sink).unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), plain);
    }
    drop(new_bob);
    std::env::set_var("PLMSEC_HOME", &home);
    let owner = connect(&base, "alice", ALICE_PASS, "e2e-alice-pc1");
    owner.set_sharing(&up.file_id, false).unwrap();
    assert_eq!(bob.get_status(&format!("{meta}/wrapped-dek")), 403);
    assert_eq!(bob.get_status(&format!("{meta}/download")), 403);
    drop(owner);

    let new_home = home.join("new-pc");
    std::fs::create_dir_all(&new_home).unwrap();
    std::env::set_var("PLMSEC_HOME", &new_home);
    let other = connect(&base, "alice", ALICE_PASS, "e2e-alice-pc2");
    let st = other.shared_status().expect("读取新机状态失败");
    assert!(other.identity_backup(BACKUP_PASS).is_err(), "新机不得覆盖原机备份");
    assert_eq!(st["identityState"], "MISMATCH", "新机应识别出私钥不匹配");
    assert!(
        other.download_with_progress(&up.file_id, &out, &sink).is_err(),
        "未恢复私钥时不得输出明文"
    );

    other.identity_restore(BACKUP_PASS).expect("恢复原私钥失败");
    let dl = match other.download_with_progress(&up.file_id, &out, &sink).expect("恢复后下载失败") {
        plmsec_client::DownloadResult::Completed(o) => o,
        other => panic!("恢复私钥后应直接解密: {other:?}"),
    };
    assert!(dl.sha256_verified);
    assert_eq!(std::fs::read_to_string(&out).unwrap(), plain);

    other.set_sharing(&up.file_id, true).unwrap();
    other.shared_revoke(&bob_id).unwrap();
    other.shared_rotate().unwrap();
    drop(other);
    std::env::set_var("PLMSEC_HOME", &bob_home);
    let revoked = connect(&base, "bob", BOB_PASS, "e2e-bob-pc2");
    assert_eq!(revoked.shared_status().unwrap()["deviceStatus"], "REVOKED");
    assert!(revoked.download_with_progress(&up.file_id, &out, &sink).is_err());
    drop(revoked);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn policy_defaults_are_safe() {
    let p = Policy::default();
    assert_eq!(p.decide("PLM", "PREVIEW"), "AUTO");
    assert_eq!(p.decide("PLM", "DOWNLOAD"), "MANUAL");
    assert_eq!(p.decide("PLM", "EXPORT"), "MANUAL");
    assert_eq!(p.decide("MEMBER", "DOWNLOAD"), "MANUAL");
    assert_eq!(p.decide("CONSOLE", "DOWNLOAD"), "MANUAL");
    assert_eq!(p.decide("OTHER", "PREVIEW"), "DENY");
}
