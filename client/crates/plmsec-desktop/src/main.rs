// 原生窗口程序：生产构建不弹控制台
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use plmsec_client::{Client, ConnectResult, DownloadOutcome, FileRow, Profile, UploadOutcome};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Login,
    Overview,
    Upload,
    Files,
    Keys,
    Diag,
}

impl Tab {
    fn title(self) -> &'static str {
        match self {
            Tab::Login => "连接与登录",
            Tab::Overview => "概览",
            Tab::Upload => "加密上传",
            Tab::Files => "文件与解密",
            Tab::Keys => "密钥与备份",
            Tab::Diag => "诊断与服务",
        }
    }
}

enum Msg {
    Connected(ConnectResult),
    Files(Vec<FileRow>),
    Uploaded(UploadOutcome),
    Downloaded(DownloadOutcome),
    Vault(usize),
    Rotated(usize, String),
    Health(String, bool),
    /// 自动启动本地服务成功后回传的健康摘要
    Booted(String),
    LoggedOut,
}

struct App {
    tab: Tab,
    client: Arc<Mutex<Option<Client>>>,

    // 登录表单
    server: String,
    tenant: String,
    username: String,
    password: String,
    device_name: String,

    // 业务
    upload_path: String,
    project: String,
    files: Vec<FileRow>,
    vault_count: usize,
    info: Option<ConnectResult>,
    health: Option<(String, bool)>,

    // 服务管理
    jar_path: String,
    booting: bool,

    job: Option<(String, Receiver<Result<Msg, String>>, f64)>,
    toast: Option<(String, bool, f64)>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_cjk_font(&cc.egui_ctx);

        let profile = Profile::load().unwrap_or_default();
        let client = Client::new(profile.clone()).ok();
        let info = client.as_ref().map(|c| ConnectResult {
            server_url: c.profile().server_url.clone(),
            tenant_code: c.profile().tenant_code.clone(),
            username: c.profile().username.clone(),
            user_id: c.profile().user_id.clone(),
            device_id: c.profile().device_id.clone(),
            device_fingerprint: c.device().fingerprint.clone(),
            device_protected_by_os: c.device().protected_by_os,
            agent_key_id: c.agent().key_id().to_string(),
            agent_protected_by_os: c.agent().protected_by_os(),
            mode: "RESTORE".into(),
            key_mode: plmsec_client::KeyMode::ServerManaged.as_str().to_string(),
        });

        let mut app = Self {
            tab: if client.is_some() { Tab::Overview } else { Tab::Login },
            client: Arc::new(Mutex::new(client)),
            server: if profile.server_url.is_empty() {
                "http://localhost:18090".into()
            } else {
                profile.server_url.clone()
            },
            tenant: profile.tenant_code.clone(),
            username: profile.username.clone(),
            password: String::new(),
            device_name: if profile.device_name.is_empty() {
                std::env::var("COMPUTERNAME").unwrap_or_else(|_| "我的电脑".into())
            } else {
                profile.device_name.clone()
            },
            upload_path: String::new(),
            project: String::new(),
            files: Vec::new(),
            vault_count: 0,
            info,
            health: None,
            jar_path: default_jar_path(),
            booting: false,
            job: None,
            toast: None,
        };
        // 双击即用：本机地址时自动拉起容器 + 服务端，无需手动操作
        app.ensure_server();

        if app.connected() && !app.busy() {
            app.start_job("检查服务端", |c| {
                let guard = c.lock().unwrap();
                let client = guard.as_ref().ok_or("未连接")?;
                let h = client.health().map_err(|e| e.to_string())?;
                Ok(Msg::Health(describe_health(&h), true))
            });
            app.start_job("读取文件列表", |c| {
                let guard = c.lock().unwrap();
                let client = guard.as_ref().ok_or("未连接")?;
                Ok(Msg::Files(client.list_files().map_err(|e| e.to_string())?))
            });
        }
        app
    }

    /// 首次启动自动拉起本地服务：docker 容器 → 服务端 jar → 轮询健康。
    /// 非本机地址（远程服务端）时不做任何事，避免误启动。
    fn ensure_server(&mut self) {
        if !is_local(&self.server) || self.busy() {
            return;
        }
        let server = self.server.clone();
        let jar = self.jar_path.clone();
        self.booting = true;

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            // 已经在跑就不重启（避免打断正在进行的上传/下载）
            if probe_health(&server) {
                if let Some(v) = fetch_health(&server) {
                    let _ = tx.send(Ok(Msg::Booted(describe_health(&v))));
                    return;
                }
            }
            // 1) 依赖容器（未安装 docker 时静默失败，由最终健康检查给出提示）
            hidden(
                "docker",
                &["start", "plmsec-pg", "plmsec-redis", "plmsec-minio", "plmsec-bao"],
            );
            std::thread::sleep(std::time::Duration::from_secs(5));
            // 2) 服务端
            hidden("javaw", &["-jar", &jar]);

            // 3) 轮询（最多 ~90 秒）
            for _ in 0..45 {
                if let Some(v) = fetch_health(&server) {
                    let _ = tx.send(Ok(Msg::Booted(describe_health(&v))));
                    return;
                }
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
            let _ = tx.send(Err(
                "本地服务 90 秒内未就绪：请确认 Docker Desktop 在运行、已安装 Java 17".into(),
            ));
        });
        self.job = Some(("启动本地服务".into(), rx, now()));
    }

    fn connected(&self) -> bool {
        self.client.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    fn busy(&self) -> bool {
        self.job.is_some()
    }

    fn toast(&mut self, msg: impl Into<String>, ok: bool) {
        self.toast = Some((msg.into(), ok, now() + 6.0));
    }

    fn start_job<F>(&mut self, label: &str, f: F)
    where
        F: FnOnce(Arc<Mutex<Option<Client>>>) -> Result<Msg, String> + Send + 'static,
    {
        if self.busy() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let client = self.client.clone();
        std::thread::spawn(move || {
            let _ = tx.send(f(client));
        });
        self.job = Some((label.to_string(), rx, now()));
    }

    fn poll_job(&mut self) {
        let mut done: Option<Result<Msg, String>> = None;
        if let Some((_, rx, _)) = self.job.as_ref() {
            match rx.try_recv() {
                Ok(r) => done = Some(r),
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => done = Some(Err("任务异常结束".into())),
            }
        }
        let Some(result) = done else { return };
        self.job = None;
        match result {
            Ok(Msg::Connected(info)) => {
                self.info = Some(info);
                self.tab = Tab::Overview;
                self.toast("连接成功，设备已就绪", true);
                self.start_job("检查服务端", |c| {
                    let guard = c.lock().unwrap();
                    let client = guard.as_ref().ok_or("未连接")?;
                    let h = client.health().map_err(|e| e.to_string())?;
                    Ok(Msg::Health(describe_health(&h), true))
                });
                self.start_job("读取文件列表", |c| {
                    let guard = c.lock().unwrap();
                    let client = guard.as_ref().ok_or("未连接")?;
                    Ok(Msg::Files(client.list_files().map_err(|e| e.to_string())?))
                });
            }
            Ok(Msg::Files(files)) => {
                self.files = files;
            }
            Ok(Msg::Uploaded(u)) => {
                self.toast(
                    format!(
                        "上传完成：密文 {} 字节，{} 个分块（对象 {}）",
                        u.cipher_size, u.chunk_count, u.object_key
                    ),
                    true,
                );
                self.upload_path.clear();
                self.refresh_files();
            }
            Ok(Msg::Downloaded(d)) => {
                self.toast(
                    format!(
                        "解密完成：{}（SHA-256 {}）",
                        d.out_path,
                        if d.sha256_verified { "校验通过" } else { "校验失败" }
                    ),
                    d.sha256_verified,
                );
                self.refresh_vault();
            }
            Ok(Msg::Vault(n)) => {
                self.vault_count = n;
            }
            Ok(Msg::Rotated(n, key_id)) => {
                if let Some(info) = self.info.as_mut() {
                    info.agent_key_id = key_id.clone();
                }
                self.toast(format!("企业密钥已轮换，重新包装 {n} 个条目（{key_id}）"), true);
            }
            Ok(Msg::Health(s, ok)) => {
                self.health = Some((s, ok));
            }
            Ok(Msg::Booted(s)) => {
                self.booting = false;
                self.health = Some((s, true));
                self.toast("本地服务已就绪", true);
                if self.connected() {
                    self.refresh_files();
                }
            }
            Ok(Msg::LoggedOut) => {
                self.info = None;
                self.files.clear();
                self.tab = Tab::Login;
                self.toast("已退出登录", true);
            }
            Err(e) => {
                self.booting = false;
                self.toast(format!("操作失败：{e}"), false);
            }
        }
    }

    fn refresh_files(&mut self) {
        if !self.connected() {
            return;
        }
        self.start_job("读取文件列表", |c| {
            let guard = c.lock().unwrap();
            let client = guard.as_ref().ok_or("未连接")?;
            Ok(Msg::Files(client.list_files().map_err(|e| e.to_string())?))
        });
    }

    fn refresh_vault(&mut self) {
        if !self.connected() {
            return;
        }
        self.start_job("读取密钥保险箱", |c| {
            let guard = c.lock().unwrap();
            let client = guard.as_ref().ok_or("未连接")?;
            let n = client.vault_entries().map_err(|e| e.to_string())?.len();
            Ok(Msg::Vault(n))
        });
    }

    // ---------- 各个页 ----------

    fn page_login(&mut self, ui: &mut egui::Ui) {
        ui.add_space(18.0);
        ui.heading("连接到 PLM 文件安全服务");
        ui.label(
            egui::RichText::new(
                "首次连接会自动生成设备密钥（Windows DPAPI 保护）并注册本机设备；之后用设备签名登录。",
            )
            .color(egui::Color32::from_gray(110)),
        );
        ui.add_space(14.0);

        egui::Grid::new("login-form")
            .num_columns(2)
            .spacing([14.0, 10.0])
            .show(ui, |ui| {
                ui.label("服务端地址");
                ui.add(
                    egui::TextEdit::singleline(&mut self.server)
                        .desired_width(320.0)
                        .hint_text("http://192.168.0.104:18090"),
                );
                ui.end_row();

                ui.label("企业编码");
                ui.add(
                    egui::TextEdit::singleline(&mut self.tenant)
                        .desired_width(320.0)
                        .hint_text("t-cli"),
                );
                ui.end_row();

                ui.label("用户名");
                ui.add(
                    egui::TextEdit::singleline(&mut self.username)
                        .desired_width(320.0)
                        .hint_text("alice"),
                );
                ui.end_row();

                ui.label("密码");
                ui.add(
                    egui::TextEdit::singleline(&mut self.password)
                        .password(true)
                        .desired_width(320.0),
                );
                ui.end_row();

                ui.label("设备名称");
                ui.add(egui::TextEdit::singleline(&mut self.device_name).desired_width(320.0));
                ui.end_row();
            });

        ui.add_space(16.0);
        let enabled = !self.busy()
            && !self.server.trim().is_empty()
            && !self.tenant.trim().is_empty()
            && !self.username.trim().is_empty();
        if ui
            .add_enabled(enabled, egui::Button::new("连接并注册设备").min_size([140.0, 30.0].into()))
            .clicked()
        {
            let (server, tenant, user, pwd, dev) = (
                self.server.trim().to_string(),
                self.tenant.trim().to_string(),
                self.username.trim().to_string(),
                self.password.clone(),
                self.device_name.trim().to_string(),
            );
            self.start_job("连接服务端", move |c| {
                let (client, info) = Client::connect(&server, &tenant, &user, &pwd, &dev)
                    .map_err(|e| e.to_string())?;
                *c.lock().unwrap() = Some(client);
                Ok(Msg::Connected(info))
            });
        }
        ui.add_space(8.0);
        ui.label(
            egui::RichText::new("提示：服务端未启动时，可在「诊断与服务」里一键启动本地服务。")
                .small()
                .color(egui::Color32::from_gray(120)),
        );
    }

    fn page_overview(&mut self, ui: &mut egui::Ui) {
        let Some(info) = self.info.clone() else {
            ui.label("尚未连接");
            return;
        };
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("当前企业");
            ui.add_space(6.0);
            egui::Frame::group(ui.style()).show(ui, |ui| {
                egui::Grid::new("ov-tenant")
                    .num_columns(2)
                    .spacing([18.0, 8.0])
                    .show(ui, |ui| {
                        kv(ui, "企业编码", &info.tenant_code);
                        kv(ui, "用户名", &info.username);
                        kv(ui, "用户 ID", &info.user_id);
                        kv(ui, "服务端", &info.server_url);
                    });
            });

            ui.add_space(14.0);
            ui.heading("本机设备");
            ui.add_space(6.0);
            egui::Frame::group(ui.style()).show(ui, |ui| {
                egui::Grid::new("ov-device")
                    .num_columns(2)
                    .spacing([18.0, 8.0])
                    .show(ui, |ui| {
                        kv(ui, "设备 ID", &info.device_id);
                        kv(ui, "设备名称", &self.device_name);
                        kv(ui, "设备指纹", &info.device_fingerprint);
                        ui.label("私钥保护");
                        if info.device_protected_by_os {
                            ui.colored_label(egui::Color32::from_rgb(23, 120, 74), "Windows DPAPI");
                        } else {
                            ui.colored_label(egui::Color32::from_rgb(140, 100, 0), "非系统保护");
                        }
                        ui.end_row();
                        ui.label("企业密钥 ID");
                        ui.monospace(info.agent_key_id.clone());
                        ui.end_row();
                    });
            });

            ui.add_space(12.0);
            if ui
                .add_enabled(
                    !self.busy(),
                    egui::Button::new("吊销本机设备")
                        .fill(egui::Color32::from_rgb(253, 236, 235)),
                )
                .clicked()
            {
                let device_id = info.device_id.clone();
                self.start_job("吊销设备", move |c| {
                    let guard = c.lock().unwrap();
                    let client = guard.as_ref().ok_or("未连接")?;
                    client
                        .disable_device(&device_id, "客户端主动吊销")
                        .map_err(|e| e.to_string())?;
                    Ok(Msg::Health("设备已吊销，会话失效".into(), true))
                });
            }
            ui.label(
                egui::RichText::new("吊销后本机无法再获得新的解密授权；已解密文件无法技术回收。")
                    .small()
                    .color(egui::Color32::from_gray(120)),
            );
        });
    }

    fn page_upload(&mut self, ui: &mut egui::Ui) {
        ui.heading("加密上传");
        ui.label(
            egui::RichText::new(
                "文件在本机用独立密钥加密成 TRD1 密文后才上传；密钥用服务端传输公钥包裹后提交。",
            )
            .color(egui::Color32::from_gray(110)),
        );
        ui.add_space(12.0);

        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.upload_path)
                    .desired_width(420.0)
                    .hint_text("选择要加密上传的文件"),
            );
            if ui.button("浏览…").clicked() {
                if let Some(p) = rfd::FileDialog::new().set_title("选择文件").pick_file() {
                    self.upload_path = p.display().to_string();
                }
            }
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("项目编号");
            ui.add(
                egui::TextEdit::singleline(&mut self.project)
                    .desired_width(180.0)
                    .hint_text("P-2001（可空）"),
            );
        });
        ui.add_space(14.0);

        let path = PathBuf::from(self.upload_path.trim());
        let can = !self.busy() && path.is_file() && self.connected();
        if ui
            .add_enabled(can, egui::Button::new("加密并上传").min_size([140.0, 30.0].into()))
            .clicked()
        {
            let project = if self.project.trim().is_empty() {
                "P-DEFAULT".to_string()
            } else {
                self.project.trim().to_string()
            };
            self.start_job("加密并上传", move |c| {
                let guard = c.lock().unwrap();
                let client = guard.as_ref().ok_or("未连接")?;
                Ok(Msg::Uploaded(
                    client.upload(&path, &project).map_err(|e| e.to_string())?,
                ))
            });
        }

        if let Some((label, _, started)) = &self.job {
            let elapsed = now() - started;
            let label = label.clone();
            let mut cancel = false;
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!(
                    "{label}…已用 {:.0} 秒（大文件需要时间，请勿关闭窗口）",
                    elapsed
                ));
                if elapsed > 20.0 && ui.button("放弃等待").clicked() {
                    cancel = true;
                }
            });
            if cancel {
                self.job = None;
                self.toast("已停止等待（后台请求可能仍在继续）", false);
            }
        }

        ui.add_space(18.0);
        ui.heading("文件列表");
        ui.add_space(6.0);
        self.file_table(ui, true);
    }

    fn page_files(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("文件与解密");
            ui.add_space(10.0);
            if ui.add_enabled(!self.busy(), egui::Button::new("刷新")).clicked() {
                self.refresh_files();
            }
        });
        ui.label(
            egui::RichText::new(
                "下载需通过服务端授权：校验设备状态、文件授权与有效期后交付密钥，再在本机解密并校验摘要。",
            )
            .color(egui::Color32::from_gray(110)),
        );
        ui.add_space(10.0);
        self.file_table(ui, false);
    }

    fn file_table(&mut self, ui: &mut egui::Ui, compact: bool) {
        if self.files.is_empty() {
            ui.label(egui::RichText::new("暂无文件").color(egui::Color32::from_gray(130)));
            return;
        }
        let mut to_download: Option<(String, String)> = None;
        egui::ScrollArea::vertical()
            .max_height(if compact { 240.0 } else { f32::INFINITY })
            .show(ui, |ui| {
                egui::Grid::new("files-grid")
                    .striped(true)
                    .num_columns(5)
                    .spacing([16.0, 6.0])
                    .show(ui, |ui| {
                        ui.strong("文件名");
                        ui.strong("明文大小");
                        ui.strong("密钥版本");
                        ui.strong("创建时间");
                        ui.strong("操作");
                        ui.end_row();

                        for f in &self.files {
                            ui.label(&f.file_name);
                            ui.label(human(f.plain_size));
                            ui.label(format!("v{}", f.key_version));
                            ui.label(f.created_at.replace('T', " ").chars().take(19).collect::<String>());
                            if ui
                                .add_enabled(!self.busy(), egui::Button::new("下载并解密"))
                                .clicked()
                            {
                                to_download = Some((f.file_id.clone(), f.file_name.clone()));
                            }
                            ui.end_row();
                        }
                    });
            });

        if let Some((file_id, name)) = to_download {
            if let Some(target) = rfd::FileDialog::new()
                .set_title("保存解密后的文件")
                .set_file_name(&name)
                .save_file()
            {
                let fname = name.clone();
                self.start_job("下载并解密", move |c| {
                    let guard = c.lock().unwrap();
                    let client = guard.as_ref().ok_or("未连接")?;
                    let r = client.download(&file_id, &target).map_err(|e| e.to_string())?;
                    let _ = fname;
                    Ok(Msg::Downloaded(r))
                });
                self.toast("正在申请授权并解密…", true);
            }
        }
    }

    fn page_keys(&mut self, ui: &mut egui::Ui) {
        ui.heading("密钥与备份");
        ui.add_space(6.0);
        if let Some(info) = self.info.clone() {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                egui::Grid::new("keys-info")
                    .num_columns(2)
                    .spacing([18.0, 8.0])
                    .show(ui, |ui| {
                        kv(ui, "企业密钥 ID", &info.agent_key_id);
                        ui.label("保护方式");
                        if info.agent_protected_by_os {
                            ui.colored_label(egui::Color32::from_rgb(23, 120, 74), "Windows DPAPI");
                        } else {
                            ui.colored_label(egui::Color32::from_rgb(140, 100, 0), "非系统保护");
                        }
                        ui.end_row();
                        kv(ui, "保险箱条目", &format!("{} 个", self.vault_count));
                    });
            });
        }
        ui.add_space(8.0);
        ui.label(
            egui::RichText::new(
                "企业密钥只在本机（DPAPI 保护）用于包装已解密文件的密钥，便于备份与轮换；\
                 它不用于上传，也从不上传给服务端。",
            )
            .small()
            .color(egui::Color32::from_gray(120)),
        );
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            let can = !self.busy() && self.connected();
            if ui.add_enabled(can, egui::Button::new("刷新保险箱")).clicked() {
                self.refresh_vault();
            }
            if ui.add_enabled(can, egui::Button::new("轮换企业密钥")).clicked() {
                self.start_job("轮换企业密钥", |c| {
                    let mut guard = c.lock().unwrap();
                    let client = guard.as_mut().ok_or("未连接")?;
                    let n = client.rotate_agent_key().map_err(|e| e.to_string())?;
                    let key_id = client.agent().key_id().to_string();
                    Ok(Msg::Rotated(n, key_id))
                });
            }
        });
    }

    fn page_diag(&mut self, ui: &mut egui::Ui) {
        ui.heading("服务端");
        ui.add_space(6.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            egui::Grid::new("diag-health")
                .num_columns(2)
                .spacing([18.0, 8.0])
                .show(ui, |ui| {
                    ui.label("依赖状态");
                    match &self.health {
                        Some((s, ok)) => {
                            let color = if *ok {
                                egui::Color32::from_rgb(23, 120, 74)
                            } else {
                                egui::Color32::from_rgb(168, 35, 42)
                            };
                            ui.colored_label(color, s);
                        }
                        None => {
                            ui.label("未检查");
                        }
                    }
                    ui.end_row();
                    ui.label("本地服务 jar");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.jar_path)
                            .desired_width(420.0)
                            .hint_text("plm-security-server.jar 路径"),
                    );
                    ui.end_row();
                });
        });

        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!self.busy(), egui::Button::new("检查服务端"))
                .clicked()
            {
                self.start_job("检查服务端", |c| {
                    let guard = c.lock().unwrap();
                    let client = guard.as_ref().ok_or("未连接，无法检查")?;
                    let h = client.health().map_err(|e| e.to_string())?;
                    Ok(Msg::Health(describe_health(&h), true))
                });
            }
            if ui.button("一键启动服务").clicked() {
                hidden(
                    "docker",
                    &[
                        "start",
                        "plmsec-pg",
                        "plmsec-redis",
                        "plmsec-minio",
                        "plmsec-bao",
                    ],
                );
                hidden("javaw", &["-jar", self.jar_path.as_str()]);
                self.toast(
                    "已启动依赖容器与服务端；约 20 秒后点「检查服务端」确认",
                    true,
                );
            }
            if ui.button("打开数据目录").clicked() {
                let home = plmsec_client::home();
                let _ = std::process::Command::new("explorer").arg(home).spawn();
            }
        });

        ui.add_space(16.0);
        ui.heading("本地缓存");
        ui.label(
            egui::RichText::new("缓存中只有加密过程中的临时密文，操作结束立即删除，不含明文与明文密钥。")
                .small()
                .color(egui::Color32::from_gray(120)),
        );
        ui.add_space(6.0);
        if ui.button("清理本地缓存").clicked() {
            match plmsec_client::clear_cache() {
                Ok(n) => self.toast(format!("已清理 {n} 个缓存文件"), true),
                Err(e) => self.toast(format!("清理失败：{e}"), false),
            }
        }

        ui.add_space(16.0);
        ui.heading("安全边界");
        ui.label(
            egui::RichText::new(
                "· MinIO 中只有 TRD1 密文，可从对象存储直接核对\n\
                 · 解密必须通过服务端授权，吊销设备后无法再取得密钥\n\
                 · 密文被篡改会导致完整性校验失败，且不留残留明文\n\
                 · 服务端在授权流程中具备交付密钥的能力（既定边界）",
            )
            .small()
            .color(egui::Color32::from_gray(120)),
        );
        ui.add_space(10.0);
        if self.connected() && ui.button("退出登录").clicked() {
            self.start_job("退出登录", |c| {
                if let Some(client) = c.lock().unwrap().as_mut() {
                    let _ = client.logout();
                }
                *c.lock().unwrap() = None;
                Ok(Msg::LoggedOut)
            });
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_job();
        ctx.request_repaint_after(std::time::Duration::from_millis(120));

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading("PLM 文件安全客户端");
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(self.tab.title())
                        .color(egui::Color32::from_gray(120)),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.booting {
                        let secs = self
                            .job
                            .as_ref()
                            .map(|(_, _, started)| now() - started)
                            .unwrap_or(0.0);
                        ui.colored_label(
                            egui::Color32::from_rgb(180, 120, 10),
                            format!("正在启动本地服务 {secs:.0}s"),
                        );
                        ui.spinner();
                    }
                    if let Some((_, ok)) = &self.health {
                        let color = if *ok {
                            egui::Color32::from_rgb(23, 120, 74)
                        } else {
                            egui::Color32::from_rgb(168, 35, 42)
                        };
                        ui.colored_label(
                            color,
                            if *ok { "服务端正常" } else { "服务端异常" },
                        );
                    }
                    if self.connected() {
                        ui.colored_label(egui::Color32::from_rgb(23, 120, 74), "已连接");
                    } else {
                        ui.colored_label(egui::Color32::from_gray(130), "未连接");
                    }
                });
            });
            ui.add_space(4.0);
        });

        egui::SidePanel::left("nav")
            .exact_width(190.0)
            .resizable(false)
            .show(ctx, |ui| {
                ui.add_space(10.0);
                for (tab, label) in [
                    (Tab::Login, "连接与登录"),
                    (Tab::Overview, "概览"),
                    (Tab::Upload, "加密上传"),
                    (Tab::Files, "文件与解密"),
                    (Tab::Keys, "密钥与备份"),
                    (Tab::Diag, "诊断与服务"),
                ] {
                    let enabled = tab == Tab::Login || tab == Tab::Diag || self.connected();
                    if ui
                        .add_enabled(
                            enabled,
                            egui::SelectableLabel::new(self.tab == tab, format!("  {label}")),
                        )
                        .clicked()
                    {
                        self.tab = tab;
                        if tab == Tab::Files {
                            self.refresh_files();
                        }
                        if tab == Tab::Keys {
                            self.refresh_vault();
                        }
                    }
                    ui.add_space(2.0);
                }
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| match self.tab {
                Tab::Login => self.page_login(ui),
                Tab::Overview => self.page_overview(ui),
                Tab::Upload => self.page_upload(ui),
                Tab::Files => self.page_files(ui),
                Tab::Keys => self.page_keys(ui),
                Tab::Diag => self.page_diag(ui),
            });
        });

        // 提示条
        if let Some((msg, ok, until)) = self.toast.clone() {
            if now() < until {
                egui::TopBottomPanel::bottom("toast").show(ctx, |ui| {
                    ui.add_space(4.0);
                    let color = if ok {
                        egui::Color32::from_rgb(23, 120, 74)
                    } else {
                        egui::Color32::from_rgb(168, 35, 42)
                    };
                    ui.colored_label(color, msg);
                    ui.add_space(4.0);
                });
            } else {
                self.toast = None;
            }
        }
    }
}

/// 后台静默启动外部进程（不弹控制台）。
#[cfg(windows)]
fn hidden(cmd: &str, args: &[&str]) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new(cmd)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

#[cfg(not(windows))]
fn hidden(cmd: &str, args: &[&str]) {
    let _ = std::process::Command::new(cmd).args(args).spawn();
}

fn kv(ui: &mut egui::Ui, key: &str, value: &str) {
    ui.label(key);
    ui.monospace(if value.is_empty() { "—" } else { value });
    ui.end_row();
}

fn human(bytes: i64) -> String {
    let n = bytes as f64;
    if n < 1024.0 {
        format!("{bytes} B")
    } else if n < 1024.0 * 1024.0 {
        format!("{:.1} KB", n / 1024.0)
    } else {
        format!("{:.2} MB", n / 1024.0 / 1024.0)
    }
}

fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn describe_health(v: &serde_json::Value) -> String {
    let deps = v.get("dependencies");
    let mut bad = Vec::new();
    if let Some(map) = deps.and_then(|d| d.as_object()) {
        for (k, val) in map {
            if val.as_str().map(|s| s.eq_ignore_ascii_case("UP")) != Some(true) {
                bad.push(k.clone());
            }
        }
    }
    if bad.is_empty() {
        "全部正常（数据库 / Redis / MinIO / OpenBao）".into()
    } else {
        format!("异常：{}", bad.join("、"))
    }
}

/// 载入系统中文字体，避免界面显示成方块。
fn install_cjk_font(ctx: &egui::Context) {
    let candidates = [
        "C:/Windows/Fonts/simhei.ttf",
        "C:/Windows/Fonts/msyh.ttc",
        "C:/Windows/Fonts/simsun.ttc",
        "C:/Windows/Fonts/Deng.ttf",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts
                .font_data
                .insert("cjk".to_owned(), egui::FontData::from_owned(bytes));
            for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                fonts
                    .families
                    .entry(family)
                    .or_default()
                    .insert(0, "cjk".to_owned());
            }
            ctx.set_fonts(fonts);
            return;
        }
    }
}

/// 是否指向本机（只有本机地址才允许自动启动本地服务）
fn is_local(url: &str) -> bool {
    let u = url.to_ascii_lowercase();
    u.contains("localhost") || u.contains("127.0.0.1") || u.contains("[::1]") || u.contains("0.0.0.0")
}

fn fetch_health(base: &str) -> Option<serde_json::Value> {
    plmsec_client::api::Api::new(base).ok()?.health().ok()
}

fn probe_health(base: &str) -> bool {
    fetch_health(base).is_some()
}

fn default_jar_path() -> String {
    let candidates = [
        "D:/javaProjectBack/plm-security-server/target/plm-security-server.jar",
        "./target/plm-security-server.jar",
        "../target/plm-security-server.jar",
    ];
    for c in candidates {
        if PathBuf::from(c).is_file() {
            return c.replace('/', "\\");
        }
    }
    candidates[0].replace('/', "\\")
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1040.0, 700.0])
            .with_min_inner_size([880.0, 600.0])
            .with_title("PLM 文件安全客户端"),
        ..Default::default()
    };
    eframe::run_native(
        "PLM 文件安全客户端",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}
