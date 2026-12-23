//! PLM Security 客户端命令行通道。
//!
//! 与 Tauri 桌面端**共用同一套 plmsec-client 库**，用于真机/CI 验收：
//! 连接注册 → 本地加密上传 → 授权下载 → 本地解密 → 保险箱/轮换/缓存清理。

use plmsec_client::{clear_cache, sha256_of, Client, Profile};
use std::path::PathBuf;

fn usage() -> ! {
    eprintln!(
        "PLM Security Client CLI v{}
用法:
  plmsec-cli connect <server> <tenant> <user> <password> [device-name]
  plmsec-cli status
  plmsec-cli upload <file> [projectId]
  plmsec-cli list
  plmsec-cli download <fileId> <outFile>
  plmsec-cli vault
  plmsec-cli rotate-key
  plmsec-cli clear-cache
  plmsec-cli sha256 <file>
  plmsec-cli share <fileId> [on|off]
  plmsec-cli reregister <password>
  plmsec-cli disable-device <deviceId> [reason]
  plmsec-cli shared-status
  plmsec-cli shared-enable
  plmsec-cli shared-members
  plmsec-cli shared-grant <userId>
  plmsec-cli shared-revoke <userId>
  plmsec-cli shared-rotate
  plmsec-cli identity-backup <passphrase>
  plmsec-cli identity-restore <passphrase>",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2);
}

fn need(args: &[String], n: usize) {
    if args.len() < n {
        usage();
    }
}

/// 读取本机已保存的会话并构造客户端（需先 connect）。
fn connected_client() -> plmsec_client::Result<Client> {
    let profile = Profile::load().ok_or(plmsec_client::ClientError::Config(
        "未连接，请先执行 connect".into(),
    ))?;
    Client::new(profile)
}

fn j<T: serde::Serialize>(v: &T) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        usage();
    }
    let code = match run(&args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ERROR: {e}");
            // 便于脚本判定错误类别
            println!("{}", serde_json::json!({"ok": false, "error": e.to_string()}));
            1
        }
    };
    std::process::exit(code);
}

fn run(args: &[String]) -> plmsec_client::Result<()> {
    match args[1].as_str() {
        "connect" => {
            need(args, 6);
            let device = args.get(6).cloned().unwrap_or_default();
            let (_client, info) = Client::connect(&args[2], &args[3], &args[4], &args[5], &device)?;
            j(&serde_json::json!({"ok": true, "connect": info}));
            Ok(())
        }
        "status" => {
            let profile = Profile::load().unwrap_or_default();
            if profile.server_url.is_empty() {
                j(&serde_json::json!({"ok": true, "connected": false}));
                return Ok(());
            }
            let client = Client::new(profile.clone())?;
            j(&serde_json::json!({
                "ok": true,
                "connected": true,
                "profile": profile,
                "device_fingerprint": client.device().fingerprint,
                "device_protected_by_os": client.device().protected_by_os,
                "agent_key_id": client.agent().key_id(),
                "agent_protected_by_os": client.agent().protected_by_os(),
                "home": plmsec_client::home().display().to_string(),
            }));
            Ok(())
        }
        "upload" => {
            need(args, 3);
            let profile = Profile::load().ok_or(plmsec_client::ClientError::Config(
                "未连接，请先执行 connect".into(),
            ))?;
            let client = Client::new(profile)?;
            let project = args.get(3).cloned().unwrap_or_else(|| "P-DEFAULT".into());
            let path = PathBuf::from(&args[2]);
            let out = client.upload(&path, &project)?;
            j(&serde_json::json!({"ok": true, "upload": out}));
            Ok(())
        }
        "list" => {
            let profile = Profile::load().ok_or(plmsec_client::ClientError::Config(
                "未连接，请先执行 connect".into(),
            ))?;
            let client = Client::new(profile)?;
            let files = client.list_files()?;
            j(&serde_json::json!({"ok": true, "count": files.len(), "files": files}));
            Ok(())
        }
        "download" => {
            need(args, 4);
            let profile = Profile::load().ok_or(plmsec_client::ClientError::Config(
                "未连接，请先执行 connect".into(),
            ))?;
            let client = Client::new(profile)?;
            let out_path = PathBuf::from(&args[3]);
            let r = client.download(&args[2], &out_path)?;
            j(&serde_json::json!({"ok": true, "download": r}));
            Ok(())
        }
        "vault" => {
            let profile = Profile::load().unwrap_or_default();
            let client = Client::new(profile)?;
            let entries = client.vault_entries()?;
            j(&serde_json::json!({
                "ok": true,
                "agent_key_id": client.agent().key_id(),
                "count": entries.len(),
                "entries": entries,
            }));
            Ok(())
        }
        "rotate-key" => {
            let profile = Profile::load().unwrap_or_default();
            let mut client = Client::new(profile)?;
            let n = client.rotate_agent_key()?;
            j(&serde_json::json!({
                "ok": true,
                "rewrapped": n,
                "agent_key_id": client.agent().key_id(),
            }));
            Ok(())
        }
        "clear-cache" => {
            let n = clear_cache()?;
            j(&serde_json::json!({"ok": true, "removed": n}));
            Ok(())
        }
        "sha256" => {
            need(args, 3);
            let h = sha256_of(&PathBuf::from(&args[2]))?;
            j(&serde_json::json!({"ok": true, "sha256": h}));
            Ok(())
        }
        "share" => {
            need(args, 3);
            let client = connected_client()?;
            let on = args.get(3).map(|s| s != "off").unwrap_or(true);
            client.set_sharing(&args[2], on)?;
            j(&serde_json::json!({"ok": true, "fileId": args[2], "shared": on}));
            Ok(())
        }
        "disable-device" => {
            need(args, 3);
            let client = connected_client()?;
            let reason = args.get(3).cloned().unwrap_or_else(|| "客户端吊销".into());
            client.disable_device(&args[2], &reason)?;
            j(&serde_json::json!({"ok": true, "disabled": args[2]}));
            Ok(())
        }
        // ---------- 模式二：企业共享 KEK ----------
        "shared-status" => {
            let client = connected_client()?;
            j(&serde_json::json!({"ok": true, "status": client.shared_status()?}));
            Ok(())
        }
        "shared-enable" => {
            let client = connected_client()?;
            j(&serde_json::json!({"ok": true, "result": client.shared_enable()?}));
            Ok(())
        }
        "shared-members" => {
            let client = connected_client()?;
            j(&serde_json::json!({"ok": true, "members": client.shared_members()?}));
            Ok(())
        }
        "shared-grant" => {
            need(args, 3);
            let client = connected_client()?;
            j(&serde_json::json!({"ok": true, "result": client.shared_grant(&args[2])?}));
            Ok(())
        }
        "shared-revoke" => {
            need(args, 3);
            let client = connected_client()?;
            j(&serde_json::json!({"ok": true, "result": client.shared_revoke(&args[2])?}));
            Ok(())
        }
        "shared-rotate" => {
            let client = connected_client()?;
            j(&serde_json::json!({"ok": true, "result": client.shared_rotate()?}));
            Ok(())
        }
        "identity-backup" => {
            need(args, 3);
            let client = connected_client()?;
            j(&serde_json::json!({"ok": true, "result": client.identity_backup(&args[2])?}));
            Ok(())
        }
        "identity-restore" => {
            need(args, 3);
            let client = connected_client()?;
            j(&serde_json::json!({"ok": true, "result": client.identity_restore(&args[2])?}));
            Ok(())
        }
        "reregister" => {
            need(args, 3);
            let profile = Profile::load().ok_or(plmsec_client::ClientError::Config(
                "未连接，请先执行 connect".into(),
            ))?;
            let mut client = Client::new(profile)?;
            let r = client.reregister(&args[2])?;
            j(&serde_json::json!({"ok": true, "reregister": r}));
            Ok(())
        }
        _ => usage(),
    }
}
