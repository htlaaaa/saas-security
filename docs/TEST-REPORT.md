# 验收与测试报告

## 1. 验收方式

| 层次 | 命令 | 结果 |
|---|---|---|
| 加密内核 + 多租户隔离 + 篡改/错误密钥 | `powershell -ExecutionPolicy Bypass -File scripts\verify-demo.ps1` | 83 项通过 |
| 平台功能（认证/文件/租户/轮换/Rewrap/审计/设置/依赖） | `powershell -ExecutionPolicy Bypass -File scripts\verify-platform.ps1` | 53 项通过 |
| 双模式端到端（真实服务端） | `PLMSEC_E2E_BASE=http://localhost:18090 cargo test -p plmsec-client --test e2e_modes -- --test-threads=1` | 2 passed |

## 2. 双模式端到端（最新）

同一租户内两条通道并行验证：平台托管走明文通道上传，客户自管走客户端加密通道上传。

| 场景 | 结果 |
|---|---|
| 平台托管上传（`/files/upload`） | 通过：`key_mode=SERVER_MANAGED`，内容与 SHA-256 一致 |
| 托管文件服务端解密 | 通过：`/files/{id}/decrypt` 直出明文，无需客户端 |
| 托管文件客户端下载 | 通过：服务端解密后下载并校验 SHA-256 |
| 托管文件密文下载权限 | 通过：普通用户 403，仅 ADMIN 可取 |
| 客户自管加密上传 | 通过：`upload-cipher` + `X-Key-Mode: CLIENT_MANAGED`，服务端只存密文与 Wrapped DEK |
| 客户自管本地解密 | 通过：本机 KEK 解包，SHA-256 一致 |
| 服务端无法获取客户端 KEK | 通过：`/client-keks` 拒绝任何密钥字段（400） |
| 自动批准（PLM + 在线预览） | 通过：本地记录 `AUTO_APPROVED`，解密成功 |
| 人工批准（下载/导出） | 通过：待审批 → 批准 → 解密成功；重复决策 409 |
| 人工拒绝 | 通过：服务端 403 |
| 客户端离线 | 通过：立即 409 `CLIENT_OFFLINE`，不排队 |
| 未知来源 | 通过：策略直接拒绝，服务端 403 |
| KEK 轮换 | 通过：新文件用 v2，旧文件仍用 v1 解密 |
| 控制台解密自管文件 | 通过：控制台发起 → 客户端“授权中心”出现待审批 → 批准 → HTTP 200、`X-Decrypt-Ok: true`、内容一致 |

## 3. 安全失败与故障恢复

| 场景 | 期望 | 结果 |
|---|---|---|
| OpenBao 不可用 | 上传 503，不写记录，不降级明文 | 通过 |
| MinIO 不可用 | 状态 DOWN，上传 503 且事务回滚，恢复后重试成功 | 通过 |
| 篡改密文/头部 | 解密失败且不输出明文 | 通过 |
| 错误 DEK/KEK | 解密失败，无部分明文 | 通过 |
| 设备吊销 | 客户端 401/403，不静默降级 | 通过 |
| 跨租户访问 | 404/403，不泄漏存在性 | 通过 |
| 审计脱敏 | 无 DEK/KEK/Token/明文 | 通过 |

## 4. 安装包安装测试

在 Windows 上以静默方式（`/S`）实测，记录安装器退出码与安装目录内容：

| 场景 | 结果 |
|---|---|
| 已有 WebView2 → 离线包静默安装 | 退出码 0，装入 `%LOCALAPPDATA%\PLM Security Client` |
| 安装内容完整性 | `plm-security-client.exe`、`uninstall.exe`、`WebView2Loader.dll` 齐全，版本 1.0.0 |
| 标准版（在线）覆盖安装 | 退出码 0 |
| 卸载 | 退出码 0，安装目录完全移除 |
| 卸载后重装离线包 | 退出码 0，文件齐全 |
| 离线安装器来源校验 | 数字签名 Valid，主体 `CN=Microsoft Corporation`，大小与官方 `Content-Length` 一致 |

尚未覆盖（需无 WebView2 的干净 Win10 虚拟机）：

- 无 WebView2 时的离线安装（预期先装 Runtime 再装客户端）
- 无 WebView2 且无外网时的在线安装（预期失败并中止，不安装客户端）
- WebView2 安装失败时的中止行为（模板逻辑为失败即 Abort，未构造真实失败场景）

## 5. 未纳入自动化

- 授权超时（PENDING→EXPIRED、408）：需短 TTL 环境，逻辑已实现。
- 重复授权请求：决策 CAS 已实现（409），需并发注入环境。
- 大文件（>1 GB）流式解密压力：按 64KB 分块设计，未做基准测试。

## 6. 复现环境

- 服务端：`docker compose up -d --build security-server`，`http://localhost:18090/api/v1/health`。
- 测试租户：`tenant-A / alice / alice-pass-123`；控制台 `admin / admin12345`。
- 客户端：开发版 `client/src-tauri/target/release/plm-security-client.exe`
  （构建必须带 `--features custom-protocol`，否则界面不内嵌）；
  分发版为 `release/PLM-Security-Client-Standard-Setup.exe` 与 `release/PLM-Security-Client-Offline-Setup.exe`。
