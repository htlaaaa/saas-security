# Security Platform V1 · 部署与运维

**[文件交换说明 · 本地另存密文、手动上传 PLM 和一次授权](PLM.md)**

下文中的平台上传与托管流程适用于原平台文件。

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

### 12.1 免安装版

在已配置 Rust、Tauri Windows 编译环境和 Node.js 的电脑上，从仓库根目录运行以下命令。第一次构建或前端依赖变动时先执行 `npm --prefix client/ui ci`。

```powershell
.\client\scripts\publish-portable.ps1
```

脚本构建并内嵌前端，校验发布文件。默认关闭安装包构建。分发 `release/1.3.0/plm-security-client-portable.zip`，解压后保持 EXE 和 `WebView2Loader.dll` 在同一目录。目标电脑需要 Microsoft Edge WebView2 Runtime。

### 12.2 使用与升级

- 退出旧版后直接双击 EXE。更新时退出程序并覆盖 EXE 和同目录的加载器。
- 数据仍保存在当前 Windows 用户的 `%APPDATA%\PLMSecurity`（可由 `PLMSEC_HOME` 指定）。保留原目录，避免丢失设备身份和历史密钥。删除 EXE 不会清空这些数据。
- 只向同事发送程序文件。换电脑或更换 Windows 用户后重新登录。企业自管设备由管理员或本人旧设备确认，详见[首次使用与换机说明](QUICKSTART.md)。
