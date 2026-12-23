// 生产构建不弹控制台窗口
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use plmsec_client::{
    clear_cache, Client, ConnectResult, KeyMode, Policy, Profile, Progress, ProgressSink,
};
use std::sync::Mutex;
use tauri::{AppHandle, Emitter, Manager, State};

struct AppState {
    client: Mutex<Option<Client>>,
}

impl AppState {
    fn with_client<T>(&self, f: impl FnOnce(&Client) -> plmsec_client::Result<T>) -> Result<T, String> {
        let guard = self.client.lock().map_err(|_| "内部状态锁失败".to_string())?;
        match guard.as_ref() {
            Some(c) => f(c).map_err(|e| e.to_string()),
            None => Err("尚未连接服务端，请先登录".to_string()),
        }
    }

    fn with_client_mut<T>(
        &self,
        f: impl FnOnce(&mut Client) -> plmsec_client::Result<T>,
    ) -> Result<T, String> {
        let mut guard = self.client.lock().map_err(|_| "内部状态锁失败".to_string())?;
        match guard.as_mut() {
            Some(c) => f(c).map_err(|e| e.to_string()),
            None => Err("尚未连接服务端，请先登录".to_string()),
        }
    }
}

/// 启动时若已有配置，直接恢复客户端（令牌在 DPAPI 保护下持久化）。
fn restore() -> Option<Client> {
    let profile = Profile::load()?;
    if profile.server_url.is_empty() {
        return None;
    }
    Client::new(profile).ok()
}

/// 把 Rust 侧进度转成前端事件：事件里只有阶段与字节数，不含任何密钥信息。
fn progress_sink(app: AppHandle, task_id: String, file_name: String) -> ProgressSink {
    std::sync::Arc::new(move |p: Progress| {
        let _ = app.emit(
            "task-progress",
            serde_json::json!({
                "taskId": task_id,
                "file": file_name,
                "stage": p.stage,
                "done": p.done,
                "total": p.total,
            }),
        );
    })
}

#[tauri::command]
fn state_info(state: State<AppState>) -> Result<serde_json::Value, String> {
    let profile = Profile::load().unwrap_or_default();
    let client = state.client.lock().map_err(|_| "内部状态锁失败".to_string())?;
    // 只有存在有效会话令牌才算“已登录”；仅有本地 profile 时回到登录页
    let connected = client
        .as_ref()
        .map(|c| c.has_session())
        .unwrap_or(false);

    let mut out = serde_json::json!({
        "connected": connected,
        "profile": profile,
        "home": plmsec_client::home().display().to_string(),
        "version": env!("CARGO_PKG_VERSION"),
        "key_mode": KeyMode::ServerManaged.as_str(),
        "device_protected_by_os": false,
        "agent_protected_by_os": false,
        "device_fingerprint": "",
        "agent_key_id": "",
        "pending_approvals": 0,
        "pending_uploads": [],
        "stats": plmsec_client::OperationStats::default(),
        "channel": serde_json::Value::Null,
        "client_kek": serde_json::Value::Null,
    });

    if let Some(c) = client.as_ref() {
        out["device_protected_by_os"] = serde_json::json!(c.device().protected_by_os);
        out["agent_protected_by_os"] = serde_json::json!(c.agent().protected_by_os());
        out["device_fingerprint"] = serde_json::json!(c.device().fingerprint);
        out["agent_key_id"] = serde_json::json!(c.agent().key_id());
        out["pending_approvals"] = serde_json::json!(c.pending_approvals());
        out["pending_uploads"] = serde_json::json!(c.pending_uploads());
        out["stats"] = serde_json::json!(c.stats().unwrap_or_default());
        out["shared"] = serde_json::json!(c.shared_status().ok());
        out["key_mode"] = serde_json::json!(c.tenant_mode().as_str());
        out["tenant_mode"] = serde_json::json!(c.tenant_mode().as_str());
        out["pending_approvals"] = serde_json::json!(c.channel_status().pending.len());
        out["channel"] = serde_json::json!(c.channel_status());
        out["client_kek"] = serde_json::json!(c.client_kek_info().ok());
        // 模式二状态（失败不影响界面启动）
        out["identity_state"] = serde_json::json!(c.identity_state());
    }
    Ok(out)
}

#[tauri::command]
fn connect(
    state: State<AppState>,
    server: String,
    tenant: String,
    username: String,
    password: String,
    device_name: String,
) -> Result<ConnectResult, String> {
    if server.trim().is_empty() || tenant.trim().is_empty() || username.trim().is_empty() {
        return Err("服务端地址、企业编码、用户名不能为空".into());
    }
    let (client, info) = Client::connect(&server, &tenant, &username, &password, &device_name)
        .map_err(|e| e.to_string())?;
    let mut guard = state.client.lock().map_err(|_| "内部状态锁失败".to_string())?;
    *guard = Some(client);
    Ok(info)
}

#[tauri::command]
fn logout(state: State<AppState>) -> Result<(), String> {
    let mut guard = state.client.lock().map_err(|_| "内部状态锁失败".to_string())?;
    if let Some(c) = guard.as_mut() {
        let _ = c.logout();
    }
    *guard = None;
    Ok(())
}

#[tauri::command]
fn health(state: State<AppState>, server: Option<String>) -> Result<serde_json::Value, String> {
    match server {
        Some(url) => plmsec_client::api::Api::new(&url).and_then(|api| api.health()).map_err(|e| e.to_string()),
        None => state.with_client(|c| c.health()),
    }
}

#[tauri::command]
fn list_files(
    state: State<AppState>,
    page: Option<u32>,
    size: Option<u32>,
    query: Option<String>,
) -> Result<serde_json::Value, String> {
    let rows = state.with_client(|c| {
        c.list_files_page(page.unwrap_or(1), size.unwrap_or(200), &query.unwrap_or_default())
    })?;
    Ok(serde_json::json!(rows))
}

#[tauri::command]
fn file_detail(state: State<AppState>, file_id: String) -> Result<serde_json::Value, String> {
    state.with_client(|c| c.file_detail(&file_id))
}

/// 批量加密上传：逐个文件独立 DEK、独立进度事件。
#[tauri::command]
async fn upload_files(
    app: AppHandle,
    task_id: String,
    paths: Vec<String>,
    project: String,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        upload_files_blocking(app.clone(), app.state::<AppState>(), task_id, paths, project)
    })
    .await
    .map_err(|e| format!("上传任务中断: {e}"))?
}

fn upload_files_blocking(
    app: AppHandle,
    state: State<AppState>,
    task_id: String,
    paths: Vec<String>,
    project: String,
) -> Result<serde_json::Value, String> {
    if paths.is_empty() {
        return Err("请先选择要加密的文件".into());
    }
    let project = if project.trim().is_empty() {
        "P-DEFAULT".to_string()
    } else {
        project
    };
    let mut results = Vec::with_capacity(paths.len());
    for path in paths {
        let p = std::path::PathBuf::from(&path);
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&path)
            .to_string();
        if !p.is_file() {
            results.push(serde_json::json!({
                "path": path, "file": name, "ok": false, "error": "文件不存在或不可读"
            }));
            continue;
        }
        let sink = progress_sink(app.clone(), task_id.clone(), name.clone());
        let (outcome, retry_id) = state.with_client(|c| {
            Ok(c.upload_with_retry_id(&p, &project, &sink))
        })?;
        match outcome {
            Ok(o) => results.push(serde_json::json!({
                "path": path, "file": name, "ok": true, "outcome": o
            })),
            Err(e) => results.push(serde_json::json!({
                "path": path, "file": name, "ok": false, "error": e.to_string(), "retryId": retry_id
            })),
        }
    }
    Ok(serde_json::json!({ "taskId": task_id, "results": results }))
}

#[tauri::command]
async fn retry_upload(
    app: AppHandle,
    task_id: String,
    file_id: String,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        retry_upload_blocking(app.clone(), app.state::<AppState>(), task_id, file_id)
    })
    .await
    .map_err(|e| format!("上传任务中断: {e}"))?
}

fn retry_upload_blocking(
    app: AppHandle,
    state: State<AppState>,
    task_id: String,
    file_id: String,
) -> Result<serde_json::Value, String> {
    let sink = progress_sink(app, task_id, file_id.clone());
    let outcome = state.with_client(|c| c.retry_upload(&file_id, &sink))?;
    Ok(serde_json::json!(outcome))
}

#[tauri::command]
fn pending_uploads(state: State<AppState>) -> Result<serde_json::Value, String> {
    let rows = state.with_client(|c| Ok(c.pending_uploads()))?;
    Ok(serde_json::json!(rows))
}

/// 下载并解密：返回 {status:"OK", ...} 或 {status:"PENDING", requestNo}
#[tauri::command]
fn set_file_sharing(state: State<AppState>, file_id: String, shared: bool) -> Result<(), String> {
    state.with_client(|c| c.set_sharing(&file_id, shared))
}

#[tauri::command]
async fn download_file(
    app: AppHandle,
    task_id: String,
    file_id: String,
    out_path: String,
    request_approval: Option<bool>,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        if out_path.trim().is_empty() {
            return Err("请选择保存位置".to_string());
        }
        let dest = std::path::PathBuf::from(&out_path);
        let name = dest.file_name().and_then(|s| s.to_str()).unwrap_or(&file_id);
        let sink = progress_sink(app.clone(), task_id, name.to_string());
        // 拒绝、超时和校验失败时不触碰已有目标文件。
        let folder = tempfile::Builder::new().prefix(".plm-")
            .tempdir_in(dest.parent().ok_or("保存路径无效")?).map_err(|e| e.to_string())?;
        let temp = folder.path().join(name);
        let result = state.with_client(|c| {
            if request_approval.unwrap_or(false) {
                c.request_plain(&file_id, &temp, &sink)
            } else {
                c.download_with_progress(&file_id, &temp, &sink)
            }
        });
        let mut result = match result {
            Ok(r) => r,
            Err(e) => {
                let _ = std::fs::remove_file(&temp);
                return Err(e);
            }
        };
        if let plmsec_client::DownloadResult::Completed(ref mut outcome) = result {
            if let Err(e) = std::fs::rename(&temp, &dest) {
                let _ = std::fs::remove_file(&temp);
                return Err(format!("无法保存文件: {e}"));
            }
            outcome.out_path = out_path;
        }
        serde_json::to_value(result).map_err(|e| e.to_string())
    }).await.map_err(|e| format!("下载任务中断: {e}"))?
}

/// 只导出密文（.trd1），不触碰明文与 DEK。
#[tauri::command]
fn download_cipher(
    state: State<AppState>,
    file_id: String,
    out_path: String,
) -> Result<serde_json::Value, String> {
    if out_path.trim().is_empty() {
        return Err("请选择保存位置".into());
    }
    let p = std::path::PathBuf::from(&out_path);
    let size = state.with_client(|c| c.download_cipher(&file_id, &p))?;
    Ok(serde_json::json!({ "status": "OK", "size": size, "out_path": out_path }))
}

/// 审批通过后继续解密。
#[tauri::command]
fn exchange_grant(
    app: AppHandle,
    state: State<AppState>,
    task_id: String,
    file_id: String,
    request_no: String,
    out_path: String,
) -> Result<serde_json::Value, String> {
    if out_path.trim().is_empty() {
        return Err("请选择保存位置".into());
    }
    let sink = progress_sink(app, task_id, file_id.clone());
    let p = std::path::PathBuf::from(&out_path);
    let outcome = state.with_client(|c| {
        c.exchange_and_download(&file_id, &request_no, &p, &sink)
    })?;
    Ok(serde_json::json!({ "status": "OK", "outcome": outcome }))
}

#[tauri::command]
fn list_devices(state: State<AppState>) -> Result<serde_json::Value, String> {
    Ok(serde_json::json!(state.with_client(|c| c.list_devices())?))
}

#[tauri::command]
fn disable_device(state: State<AppState>, device_id: String, reason: String) -> Result<(), String> {
    let reason = if reason.trim().is_empty() {
        "客户端主动吊销".to_string()
    } else {
        reason
    };
    state.with_client(|c| c.disable_device(&device_id, &reason))
}

#[tauri::command]
fn rename_device(state: State<AppState>, name: String) -> Result<(), String> {
    state.with_client_mut(|c| c.rename_device_local(&name))
}

#[tauri::command]
fn reregister(state: State<AppState>, password: String) -> Result<ConnectResult, String> {
    let mut guard = state.client.lock().map_err(|_| "内部状态锁失败".to_string())?;
    match guard.as_mut() {
        Some(c) => c.reregister(&password).map_err(|e| e.to_string()),
        None => Err("尚未连接服务端".into()),
    }
}

#[tauri::command]
fn vault_entries(state: State<AppState>) -> Result<serde_json::Value, String> {
    Ok(serde_json::json!(state.with_client(|c| c.vault_entries())?))
}

#[tauri::command]
fn rotate_agent_key(state: State<AppState>) -> Result<serde_json::Value, String> {
    let n = state.with_client_mut(|c| c.rotate_agent_key())?;
    let key_id = state.with_client(|c| Ok(c.agent().key_id().to_string()))?;
    Ok(serde_json::json!({ "rewrapped": n, "agent_key_id": key_id }))
}

#[tauri::command]
fn operations(state: State<AppState>, limit: Option<usize>) -> Result<serde_json::Value, String> {
    Ok(serde_json::json!(state.with_client(|c| c.operations(limit.unwrap_or(50)))?))
}

#[tauri::command]
fn stats(state: State<AppState>) -> Result<serde_json::Value, String> {
    Ok(serde_json::json!(state.with_client(|c| c.stats())?))
}

#[tauri::command]
fn cache_info(state: State<AppState>) -> Result<serde_json::Value, String> {
    let bytes = plmsec_client::cache_size().map_err(|e| e.to_string())?;
    let db = state
        .client
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|c| c.local_db_size()))
        .unwrap_or(0);
    Ok(serde_json::json!({
        "cache_bytes": bytes,
        "db_bytes": db,
        "home": plmsec_client::home().display().to_string(),
    }))
}

#[tauri::command]
fn clear_local_cache() -> Result<usize, String> {
    clear_cache().map_err(|e| e.to_string())
}

#[tauri::command]
fn setting_get(state: State<AppState>, key: String) -> Result<Option<String>, String> {
    state.with_client(|c| c.get_setting(&key))
}

#[tauri::command]
fn setting_set(state: State<AppState>, key: String, value: String) -> Result<(), String> {
    state.with_client(|c| c.set_setting(&key, &value))
}

#[tauri::command]
fn client_kek_info(state: State<AppState>) -> Result<serde_json::Value, String> {
    Ok(serde_json::json!(state.with_client(|c| c.client_kek_info())?))
}

#[tauri::command]
fn client_kek_rotate(state: State<AppState>) -> Result<serde_json::Value, String> {
    let v = state.with_client(|c| c.client_kek_rotate())?;
    Ok(serde_json::json!({ "activeVersion": v, "info": state.with_client(|c| c.client_kek_info())? }))
}

#[tauri::command]
fn client_kek_disable(state: State<AppState>, version: u32) -> Result<serde_json::Value, String> {
    state.with_client(|c| c.client_kek_disable(version))?;
    Ok(serde_json::json!({ "info": state.with_client(|c| c.client_kek_info())? }))
}

#[tauri::command]
fn client_kek_backup(state: State<AppState>, dest: String) -> Result<serde_json::Value, String> {
    let path = state.with_client(|c| c.client_kek_backup(&dest))?;
    Ok(serde_json::json!({ "path": path }))
}

#[tauri::command]
fn client_kek_restore(state: State<AppState>, src: String) -> Result<serde_json::Value, String> {
    state.with_client(|c| c.client_kek_restore(&src))?;
    Ok(serde_json::json!({ "info": state.with_client(|c| c.client_kek_info())? }))
}

#[tauri::command]
fn server_client_keks(state: State<AppState>) -> Result<serde_json::Value, String> {
    state.with_client(|c| c.server_client_keks())
}

#[tauri::command]
fn channel_status(state: State<AppState>) -> Result<serde_json::Value, String> {
    Ok(serde_json::json!(state.with_client(|c| Ok(c.channel_status()))?))
}

#[tauri::command]
fn auth_decide(
    state: State<AppState>,
    request_id: String,
    approve: bool,
    reason: String,
) -> Result<serde_json::Value, String> {
    state.with_client(|c| c.auth_decide(&request_id, approve, &reason))?;
    Ok(serde_json::json!({ "ok": true }))
}

#[tauri::command]
fn policy_get(state: State<AppState>) -> Result<serde_json::Value, String> {
    Ok(serde_json::json!(state.with_client(|c| Ok(c.policy()))?))
}

#[tauri::command]
fn policy_set(state: State<AppState>, policy: Policy) -> Result<serde_json::Value, String> {
    state.with_client(|c| c.set_policy(policy))?;
    Ok(serde_json::json!({ "ok": true }))
}

/// 租户密钥模式（只读）：由服务端下发，客户端不提供修改入口。
#[tauri::command]
fn key_mode_get(state: State<AppState>) -> Result<String, String> {
    Ok(state.with_client(|c| Ok(c.tenant_mode().as_str().to_string()))?)
}

// ==================== 模式二：企业共享 KEK ====================

/// 当前账号的模式二状态：本机身份、服务端公钥、共享 KEK 与我的密钥包（不含任何密钥材料）。
#[tauri::command]
async fn portable_file(app: AppHandle, src: String, dest: String, decrypt: bool) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let src = std::path::Path::new(&src);
        let dest = std::path::Path::new(&dest);
        if dest.exists() {
            return Err("目标文件已存在，请另选文件名，原文件会保留。".into());
        }
        if !decrypt && !dest.extension().is_some_and(|v| v.eq_ignore_ascii_case("plmenc")) {
            return Err("请将加密文件保存为 .plmenc 格式。".into());
        }
        let progress = progress_sink(app.clone(), "portable".into(), String::new());
        let parent = dest.parent().ok_or("请选择保存目录")?;
        let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
        app.state::<AppState>().with_client(|c| {
            if decrypt {
                c.open_with_progress(src, temp.as_file_mut(), &progress)
            } else {
                c.seal_with_progress(src, temp.as_file_mut(), &progress)
            }
        })?;
        temp.as_file().sync_all().map_err(|e| e.to_string())?;
        temp.persist_noclobber(dest).map_err(|e| e.to_string())?;
        Ok(())
    }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn decide_plm(app: AppHandle, request_id: String, file_id: String, approve: bool) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<AppState>().with_client(|c| c.decide_plm(&request_id, &file_id, approve))
    }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn deliver_to_console(app: AppHandle, request_id: String, file_id: String, approve: bool) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<AppState>().with_client(|c| c.deliver_to_console(&request_id, &file_id, approve))
    }).await.map_err(|e| format!("交付任务中断: {e}"))?
}

#[tauri::command]
fn join_team_device(state: State<AppState>) -> Result<(), String> {
    state.with_client(|c| c.join_team(true))
}

#[tauri::command]
fn decide_team_device(state: State<AppState>, request_id: String, fingerprint: String, approve: bool) -> Result<(), String> {
    state.with_client(|c| c.decide_device(&request_id, &fingerprint, approve))
}

#[tauri::command]
fn shared_key_status(state: State<AppState>) -> Result<serde_json::Value, String> {
    state.with_client(|c| c.shared_status())
}

/// 首次启用企业加密：生成共享 KEK 并为自己生成密钥包。
#[tauri::command]
fn shared_key_enable(state: State<AppState>) -> Result<serde_json::Value, String> {
    state.with_client(|c| c.shared_enable())
}

#[tauri::command]
fn shared_key_members(state: State<AppState>) -> Result<serde_json::Value, String> {
    state.with_client(|c| c.shared_members())
}

/// 管理员为成员授权（用成员公钥加密共享 KEK）。
#[tauri::command]
fn shared_key_grant(state: State<AppState>, user_id: String) -> Result<serde_json::Value, String> {
    state.with_client(|c| c.shared_grant(&user_id))
}

/// 撤销成员的密钥包（只影响后续获取）。
#[tauri::command]
fn shared_key_revoke(state: State<AppState>, user_id: String) -> Result<serde_json::Value, String> {
    state.with_client(|c| c.shared_revoke(&user_id))
}

/// 轮换共享 KEK：新版本只用于新文件，历史文件仍用旧版本解密。
#[tauri::command]
fn shared_key_rotate(state: State<AppState>) -> Result<serde_json::Value, String> {
    state.with_client(|c| c.shared_rotate())
}

/// 用独立口令备份本机私钥（服务端只保存密文）。
#[tauri::command]
fn identity_backup(state: State<AppState>, passphrase: String) -> Result<serde_json::Value, String> {
    state.with_client(|c| c.identity_backup(&passphrase))
}

/// 换电脑后恢复原私钥（口令解锁服务端备份）。
#[tauri::command]
fn identity_restore(state: State<AppState>, passphrase: String) -> Result<serde_json::Value, String> {
    state.with_client(|c| c.identity_restore(&passphrase))
}

/// 同步本机公钥与服务端登记状态（返回 MATCH / CREATED / MISMATCH）。
#[tauri::command]
fn identity_sync(state: State<AppState>) -> Result<serde_json::Value, String> {
    let state_value = state.with_client(|c| c.sync_identity())?;
    Ok(serde_json::json!({ "state": state_value }))
}

#[tauri::command]
fn sha256_of_file(path: String) -> Result<String, String> {
    plmsec_client::sha256_of(std::path::Path::new(&path)).map_err(|e| e.to_string())
}

/// 选择文件后展示大小/名称（只读元数据，不读取文件内容）。
#[tauri::command]
fn file_stat(path: String) -> Result<serde_json::Value, String> {
    let p = std::path::PathBuf::from(&path);
    let meta = std::fs::metadata(&p).map_err(|e| format!("无法读取文件信息: {e}"))?;
    if !meta.is_file() {
        return Err("不是有效的文件".into());
    }
    Ok(serde_json::json!({
        "path": path,
        "name": p.file_name().and_then(|s| s.to_str()).unwrap_or(""),
        "size": meta.len(),
    }))
}

fn main() {
    let state = AppState {
        client: Mutex::new(restore()),
    };

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            state_info,
            connect,
            logout,
            health,
            list_files,
            file_detail,
            upload_files,
            retry_upload,
            pending_uploads,
            set_file_sharing,
            download_file,
            download_cipher,
            exchange_grant,
            list_devices,
            disable_device,
            rename_device,
            reregister,
            vault_entries,
            rotate_agent_key,
            operations,
            stats,
            cache_info,
            clear_local_cache,
            setting_get,
            setting_set,
            sha256_of_file,
            file_stat,
            client_kek_info,
            client_kek_rotate,
            client_kek_disable,
            client_kek_backup,
            client_kek_restore,
            server_client_keks,
            channel_status,
            auth_decide,
            policy_get,
            policy_set,
            key_mode_get,
            portable_file,
            decide_plm,
            deliver_to_console,
            join_team_device,
            decide_team_device,
            shared_key_status,
            shared_key_enable,
            shared_key_members,
            shared_key_grant,
            shared_key_revoke,
            shared_key_rotate,
            identity_backup,
            identity_restore,
            identity_sync
        ])
        .run(tauri::generate_context!())
        .expect("客户端启动失败");
}
