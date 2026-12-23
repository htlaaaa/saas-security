# File Security Platform（Security Platform V1）

**[安全助手 1.3.0 · 首次使用、设备确认与本地加解密](docs/QUICKSTART.md)**

下文中的平台上传与托管流程适用于原平台文件。

独立的企业文件加密与密钥管理平台：AES-256-GCM 文件加密、租户独立 KEK、DEK Rewrap、租户隔离与操作审计。
支持三种文件级加密模式：**平台托管**（OpenBao KEK，服务端可解密）、**客户自管**（单机 KEK，服务端取明文须客户端授权）与**企业共享**（模式二：共享 KEK + 每成员密钥包，服务端不提供明文解密，换电脑可恢复）。

## 一键启动

```bash
cp .env.example .env      # 首次使用，按需修改密码
mvn -DskipTests package    # 构建 jar
docker compose up -d --build
```

打开 http://localhost:18090/ ，使用 `.env` 中的 `SEC_CONSOLE_ADMIN_USER` / `SEC_CONSOLE_ADMIN_PASSWORD`
（默认 `admin` / `admin12345`，**生产必须修改**）。

| 服务 | 端口 | 说明 |
|---|---|---|
| 控制台 / API | 18090 | Spring Boot（prod profile） |
| PostgreSQL | 15433 | 元数据 |
| Redis | 16380 | 会话/缓存 |
| OpenBao | 18210 | KEK / Transit（UI: `/ui`） |
| MinIO API / Console | 19000 / 19001 | 密文对象存储 |

### 默认账号（本地演示，生产必须修改）

| 组件 | 地址 | 账号 | 密码 |
|---|---|---|---|
| 控制台 | http://localhost:18090 | `admin` | `admin12345` |
| PostgreSQL | `localhost:15433`，库 `plm_security` | `plmsec` | `plmsec_dev_pwd` |
| Redis | `localhost:16380` | （无用户名） | `plmsec_redis_dev` |
| MinIO Console | http://localhost:19001 | `plmsec_svc` | `plmsec_svc_pwd_2026` |
| OpenBao UI | http://localhost:18210/ui | `admin` | `openbao_admin_2026` |

OpenBao UI 使用 **Username / Password** 登录（userpass，只读策略 `plmsec-viewer`，可查看 KEK 元数据，不能加解密）。
Root Token 不使用密码，读取方式：

```powershell
docker run --rm -v file-security-platform_bao-bootstrap:/bootstrap alpine cat /bootstrap/root.token
```

连接示例：

```powershell
docker exec -it fsp-postgres psql -U plmsec -d plm_security
docker exec -it fsp-redis redis-cli -a plmsec_redis_dev
```

所有默认值都在 `.env` 中覆盖：`SEC_CONSOLE_ADMIN_PASSWORD`、`SEC_DB_PASSWORD`、`SEC_REDIS_PASSWORD`、
`SEC_MINIO_SK`、`SEC_OPENBAO_UI_PASSWORD`。

停止：`docker compose down`；连同数据清空：`docker compose down -v`。

## 六模块

总览 · 文件管理 · 密钥管理 · 租户管理 · 操作审计 · 系统设置。

- **文件**：上传加密、密文下载、解密测试、详情抽屉（文件 → DEK → KEK → OpenBao 链路）。
- **密钥**：KEK 版本历史、关联文件数、轮换、DEK Rewrap（逐文件校验、失败即停）。
- **租户**：创建即生成 OpenBao KEK、启用/停用、详情与统计。
- **审计**：登录、上传/加密、下载/解密、轮换、Rewrap、设置、依赖测试；含来源 IP。
- **设置**：平台参数真实生效；OpenBao / MinIO / PostgreSQL 状态与连接测试。

## 核心安全约束

1. 控制台必须管理员登录；未登录接口返回 401，登录失败写入审计。
2. 所有文件/密钥查询带 `tenant_id`，前端传入的 tenantId 不作为授权依据。
3. 数据库只保存 `wrapped_dek`（`vault:vN:`），任何接口和日志都不返回明文 DEK/KEK。
4. OpenBao 不可用时上传返回 503，绝不降级为明文；MinIO 不可用时同样安全失败。
5. 轮换 KEK 不删除旧版本；Rewrap 只重包装 DEK，不重新加密文件。
6. Root Token 不进入源码、前端、compose；服务端只使用 AppRole。

## 验收脚本

```powershell
# 加密内核 + 多租户隔离 + 篡改/错误密钥等（83 项）
powershell -ExecutionPolicy Bypass -File scripts\verify-demo.ps1

# 平台功能：认证、工作台、文件查询、租户停用、轮换、Rewrap、审计、设置、依赖测试（53 项）
powershell -ExecutionPolicy Bypass -File scripts\verify-platform.ps1
```

本机开发模式（不使用 Docker 运行服务）：

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start-demo.ps1 -Build
```

## 文档（核心 5 份）

| 文档 | 内容 |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 架构、两种加密模式、密钥体系、TRD1、数据模型、安全边界 |
| [docs/API.md](docs/API.md) | 控制台与客户端 API、双模式分流、错误码 |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Compose、环境变量、OpenBao 初始化/解封、MinIO、故障处理 |
| [docs/TEST-REPORT.md](docs/TEST-REPORT.md) | 验收项、端到端结果、故障恢复 |
| [client/docs/CLIENT.md](client/docs/CLIENT.md) | 客户端架构、KEK 与本机存储、反向授权、打包 |

## 客户端

`client/` 是 Windows 桌面客户端（Tauri + Rust 核心库 + React UI）：

[首次使用与换机说明](docs/QUICKSTART.md) · [加解密流程图](docs/ENCRYPTION-FLOWS.md)

- 桌面端首页只在本机加解密。用户自行将 .plmenc 文件上传 PLM。
- 企业自管在「企业与设备」启用。成员新电脑由管理员或本人旧电脑确认一次，日常解密无需上传人在线。
- Windows 免安装版位于 `release/1.3.0/plm-security-client.exe`，两种模式共用一个客户端。转发请用 `release/1.3.0/plm-security-client-portable.zip`，解压后保留同目录的 DLL。目标电脑需要 WebView2 Runtime。
- 从仓库根目录运行 `.\client\scripts\publish-portable.ps1`，详见[构建与升级](docs/DEPLOYMENT.md)。
- 撤销无法收回已取得的密钥和文件。管理台取得自管明文需要管理员逐次批准，批准后平台中转明文。
