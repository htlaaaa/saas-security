# Security Platform V1 · 部署与运维

## 1. 前置条件

- Docker Desktop（含 compose v2）
- JDK 17 + Maven（构建 jar；也可用 `Dockerfile.build` 全容器构建）

## 2. 一键启动

```bash
cp .env.example .env
mvn -DskipTests package
docker compose up -d --build
```

打开 http://localhost:18090/ ，用 `.env` 的 `SEC_CONSOLE_ADMIN_USER` / `SEC_CONSOLE_ADMIN_PASSWORD` 登录
（示例默认 `admin` / `admin12345`，**生产必须修改**）。

## 3. 服务与端口

| 服务 | 容器 | 端口（宿主 → 容器） | 说明 |
|---|---|---|---|
| Security Server | `fsp-server` | 18090 → 18090 | prod profile |
| PostgreSQL 17 | `fsp-postgres` | 15433 → 5432 | 元数据 |
| Redis 8 | `fsp-redis` | 16380 → 6379 | 会话/缓存 |
| OpenBao 2.7.3 | `fsp-openbao` | 18210 → 8200 | Transit KEK |
| OpenBao 初始化 | `fsp-openbao-init` | — | 一次性 init/unseal/策略/AppRole |
| MinIO | `fsp-minio` | 19000 → 9000 / 19001 → 9001 | 密文对象存储 |

## 4. 默认账号（本地演示，生产必须修改）

| 组件 | 地址 | 账号 | 密码 | 覆盖变量 |
|---|---|---|---|---|
| 控制台 | http://localhost:18090 | `admin` | `admin12345` | `SEC_CONSOLE_ADMIN_USER/PASSWORD` |
| PostgreSQL | `localhost:15433`，库 `plm_security` | `plmsec` | `plmsec_dev_pwd` | `SEC_DB_USER/PASSWORD` |
| Redis | `localhost:16380` | （无用户名） | `plmsec_redis_dev` | `SEC_REDIS_PASSWORD` |
| MinIO Console | http://localhost:19001 | `plmsec_svc` | `plmsec_svc_pwd_2026` | `SEC_MINIO_AK/SK` |
| OpenBao UI | http://localhost:18210/ui | `admin` | `openbao_admin_2026` | `SEC_OPENBAO_UI_USER/PASSWORD` |
| OpenBao Root Token | — | — | 无密码，卷内文件 | `SEC_BAO_REVOKE_ROOT` |

- OpenBao UI：认证方式选 **Username**，账号 `admin`；策略 `plmsec-viewer` 只允许查看与列出 KEK 元数据，
  不能加解密、创建、轮换或删除密钥。
- Root Token / Unseal Key 只能从共享卷读取，命令见第 5 节。
- 连接示例：

```powershell
docker exec -it fsp-postgres psql -U plmsec -d plm_security
docker exec -it fsp-redis redis-cli -a plmsec_redis_dev
docker exec -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=<root-token> fsp-openbao bao status
```

> 以上均为本地演示默认值。对外部署前请修改 `.env` 中全部密码，并设置 `SEC_BAO_REVOKE_ROOT=1`。

## 5. 环境变量（`.env`）

| 变量 | 默认 | 说明 |
|---|---|---|
| `SEC_DB_NAME/USER/PASSWORD` | `plm_security` / `plmsec` / `plmsec_dev_pwd` | 数据库 |
| `SEC_REDIS_PASSWORD` | `plmsec_redis_dev` | Redis |
| `SEC_BAO_REVOKE_ROOT` | `0` | `1` = 初始化后吊销 Root Token |
| `SEC_OPENBAO_UI_USER/PASSWORD` | `admin` / `openbao_admin_2026` | OpenBao UI 只读账号 |
| `SEC_MINIO_AK/SK` | `plmsec_svc` / `plmsec_svc_pwd_2026` | MinIO 凭证 |
| `SEC_MINIO_BUCKET` | `file-security-cipher` | 密文 bucket（自动创建） |
| `SEC_MINIO_IMAGE` | `soldevelo/minio:latest` | 可替换为 `minio/minio` 或 `quay.io/minio/minio` |
| `SEC_STORAGE_TYPE` | `s3` | `local` 仅建议开发 |
| `SEC_CONSOLE_ADMIN_USER/PASSWORD` | `admin` / `admin12345` | 控制台管理员 |
| `SEC_AUTH_DEV_MODE` | `false` | 客户端自动建用户，仅测试临时打开 |

敏感值只通过环境变量注入；接口不返回这些值。

## 6. OpenBao 初始化与解封

`openbao-init` 自动完成：init → unseal → 启用 `transit` → 写最小权限策略 → 创建 AppRole。

凭证保存在共享卷 `file-security-platform_bao-bootstrap`（600）：

```powershell
docker run --rm -v file-security-platform_bao-bootstrap:/bootstrap alpine cat /bootstrap/root.token
docker run --rm -v file-security-platform_bao-bootstrap:/bootstrap alpine cat /bootstrap/unseal.key
docker run --rm -v file-security-platform_bao-bootstrap:/bootstrap alpine cat /bootstrap/approle.env
```

OpenBao 重启后若处于 Seal 状态：

```powershell
docker compose run --rm openbao-init
```

服务端只读取 AppRole `role_id/secret_id`，Root Token 不进入容器环境变量。

OpenBao UI：http://localhost:18210/ui ，认证方式选择 **Username**，使用第 4 节的默认账号登录；
如需 Root 权限操作，可改用 **Token** 方式粘贴 `/bootstrap/root.token`。

> 生产建议：设置 `SEC_BAO_REVOKE_ROOT=1`，用外部 KMS/自动解封替代 unseal key 落盘；
> 定期轮换 AppRole Secret ID。

## 7. MinIO

- bucket 由服务端首次连接时自动创建；MinIO 未就绪不会阻塞服务启动。
- 状态页与 `POST /console/system/test/minio` 会真实探测并统计对象数。
- 若当前网络无法拉取官方镜像，保持默认 `soldevelo/minio` 即可；切换镜像：
  `SEC_MINIO_IMAGE=quay.io/minio/minio:latest docker compose up -d minio`。
- MinIO 停止时：状态 DOWN，上传返回 503 且不写元数据；恢复后自动继续。

## 8. 数据持久化与备份

| 卷 | 内容 |
|---|---|
| `file-security-platform_pgdata` | 元数据 |
| `file-security-platform_baodata` | OpenBao raft 数据（KEK） |
| `file-security-platform_bao-bootstrap` | Root Token / Unseal Key / AppRole |
| `file-security-platform_miniodata` | 密文对象 |
| `file-security-platform_cipher` | 本地存储模式密文（s3 模式不使用） |

**必须一起备份** PostgreSQL、OpenBao、MinIO 三份数据；只恢复数据库会丢失密文或无法解包 DEK。

## 9. 常见操作

```powershell
docker compose ps
docker compose logs -f security-server
docker compose restart security-server
docker compose down
docker compose down -v          # 清空全部数据（不可恢复）
```

清理旧版本容器（不删除数据卷）：

```powershell
docker ps -a --filter "name=plmsec-" --format "{{.Names}}" | ForEach-Object { docker rm -f $_ }
```

## 10. 故障处理

| 现象 | 处理 |
|---|---|
| 登录 401 | 检查 `SEC_CONSOLE_ADMIN_PASSWORD` 与 `.env` 是否一致，修改后需重启 server |
| 上传 503 | 查看状态页 MinIO / OpenBao；MinIO 恢复会自动重试 |
| OpenBao sealed | `docker compose run --rm openbao-init` |
| 轮换后历史文件无法解密 | 确认未删除旧版本 KEK；必要时 Rewrap 前先备份 `baodata` |
| 文件详情显示 DOWN | 查看 `/system/info` 的 `lastError`，检查网络与凭证 |

## 11. 验收

```powershell
powershell -ExecutionPolicy Bypass -File scripts\verify-platform.ps1
powershell -ExecutionPolicy Bypass -File scripts\verify-demo.ps1
```

## 12. 客户端构建与发布

### 12.1 开发编译

```powershell
# 1) 前端产物（Tauri 从这里内嵌）
cd client/ui
npm install
npm run build

# 2) 桌面端（必须带 custom-protocol，否则界面不会内嵌，出现 localhost:1420 拒绝连接）
cd ../src-tauri
cargo build --release --features custom-protocol

# 3) 产物与启动
client/src-tauri/target/release/plm-security-client.exe
```

- 重新构建前先结束正在运行的实例：`taskkill /F /IM plm-security-client.exe`。
- 客户端数据目录：`%APPDATA%\PLMSecurity`（可用 `PLMSEC_HOME` 覆盖），
  含 `device.key`、`agent.key`、`session.bin`、`client.db`、`cache/`。
- 换机器/换 Windows 用户后 DPAPI 无法解开旧文件，需要重新登录并重新生成 KEK。
- 本机 KEK 不随账号漫游，**客户端自管文件只在创建它的设备上可解密**；跨机器共享请走平台托管通道。
- 端到端自测：`PLMSEC_E2E_BASE=http://localhost:18090 cargo test -p plmsec-client --test e2e_modes -- --test-threads=1`。

### 12.2 安装包（NSIS）

两种安装包，差异只在 WebView2 Runtime 的获取方式：

| 产物 | 配置 | 体积 | 适用 |
|---|---|---|---|
| `PLM-Security-Client-Standard-Setup.exe` | `webviewInstallMode: downloadBootstrapper` | ~3 MB | 目标机能访问 `go.microsoft.com` |
| `PLM-Security-Client-Offline-Setup.exe` | `webviewInstallMode: offlineInstaller` | ~289 MB | 内网/无外网，内嵌微软官方离线安装器 |

构建命令（在 `client/src-tauri` 下）：

```powershell
# 先改 tauri.conf.json 的 bundle.windows.webviewInstallMode.type
../ui/node_modules/.bin/tauri build --bundles nsis
```

产物在 `client/src-tauri/target/release/bundle/nsis/`，复制到 `release/` 并按上表命名（`release/` 已加入 .gitignore）。

安装器行为（Tauri NSIS 模板内置，无需自己写）：

1. 读注册表 GUID `{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}` 检测 WebView2 Runtime
2. 已安装 → 跳过
3. 未安装 → 静默执行 Runtime 安装器（在线版联网下载，离线版用包内文件）
4. 校验退出码（`0` / `3010` 视为成功）
5. 失败 → 弹错误并中止，不会继续安装客户端（不会出现「装成功但打不开」）

依赖与缓存：

- NSIS 工具链缓存在 `%LOCALAPPDATA%\tauri\NSIS`，插件在 `%LOCALAPPDATA%\tauri\NSIS-plugins`；缺失时 bundler 会尝试从 GitHub 下载，网络差会报 `io: unexpected end of file`。可用 `NSIS_PATH` 指定本地目录绕过下载。
- 离线版所需的 WebView2 离线安装器缓存在 `%LOCALAPPDATA%\tauri\x64\<guid>\MicrosoftEdgeWebView2RuntimeInstallerX64.exe`（约 281 MB，可断点续传）。下载完成后应校验数字签名主体为 `CN=Microsoft Corporation` 且大小与官方 `Content-Length` 一致。
- 不要裁剪 Fixed Runtime 目录来减小体积，行为不稳定且不受支持。
