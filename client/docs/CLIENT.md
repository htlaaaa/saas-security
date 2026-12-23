# PLM Security Client · 设计与实现

## 1. 定位

桌面端根据登录时取得的企业配置自动上传。平台托管企业的新文件默认同企业共享。详见[上手说明](../../docs/QUICKSTART.md)与[流程图](../../docs/ENCRYPTION-FLOWS.md)。

```
┌──────────────────────── Windows 桌面 ────────────────────────┐
│ React + TS + Vite（UI）                                       │
│   pages: Login / Dashboard / Encrypt / Files / Keys /         │
│          AuthCenter / Devices / Settings                      │
│         │ Tauri invoke（唯一后端入口）▲ task-progress 事件    │
├─────────▼──────────────────────────────┴─────────────────────┤
│ src-tauri/main.rs（命令层，Mutex<Client>，参数转换与事件上报）  │
├───────────────────────────────────────────────────────────────┤
│ plmsec-client（核心库，Tauri 与 CLI 共用）                    │
│   client.rs       登录/上传/下载/授权业务                     │
│   keyprovider.rs  ClientManagedKeyProvider（本机 KEK 包装 DEK）│
│   api.rs          HTTP：文件、KEK 元数据、授权决策、WS 地址    │
│   channel.rs      WebSocket 长连接、心跳、策略引擎、审批队列   │
│   store.rs        SQLite：operations / file_meta / settings   │
│   config.rs       配置、设备身份、会话令牌（DPAPI）            │
│   keys.rs         KeyAgent（本机 KEK 版本链，DPAPI）           │
│   shared_key.rs   用户密钥对 / 密钥包 / 共享 KEK / 私钥备份   │
├───────────────────────────────────────────────────────────────┤
│ plmsec-crypto（TRD1 引擎，唯一加密实现）                       │
│   AES-256-GCM、64KB 分块、头部 AAD、明文 SHA-256               │
└───────────────────────────────────────────────────────────────┘
```

设计约束：

1. 加密核心与 UI 分离：前端不接触 DEK、私钥、KEK。
2. 协议单一来源：TRD1 只由 `plmsec-crypto` 实现。
3. 服务端权威：文件列表、设备、授权状态以服务端为准。
4. 失败即清理：完整性校验失败不产出明文，缓存密文任务结束即删。

## 2. 文件模式与访问范围

| 操作 | 平台托管 | 本机审批 | 团队密钥（客户自管企业） |
| --- | --- | --- | --- |
| 上传 | 平台收到原文件并加密 | 历史文件，界面已不再提供 | 本机生成 DEK，共享 KEK 包装后上传密文 |
| 本机下载 | 平台解密 | 原设备取回密文在本机解密 | 解封密钥包得到 KEK，本机解密 |
| 其他设备下载 | 有权账号直接下载 | 申请本次明文下载 | 恢复原私钥后直接解密 |
| 企业共享 | 上传人可开启或关闭 | 上传人可开启或关闭，仍需审批 | 默认企业共享，仍需匹配版本的密钥包 |

## 3. 解密申请

企业自管的管理台下载由已授权管理员在「明文申请」批准一次，本机解密并校验后提交明文。详见 [V10 接口](../../docs/API.md)。

### 历史本机审批文件

成员与控制台申请历史单机文件明文时，原电脑需要登录、在线并接收申请。授权中心显示待办。拒绝、超时或离线都会阻止本次下载。批准后平台会重新检查申请人权限，并可接触本次文件密钥和明文。客户端不上传本机主密钥。

## 4. 密钥与本地存储

```
%APPDATA%\PLMSecurity（可用 PLMSEC_HOME 覆盖）
├── config.json   服务端地址 / 租户 / 用户名 / deviceId —— 非敏感
├── device-<账号范围>.key    RSA-2048 设备私钥（DPAPI）
├── clientkek-<设备摘要>.bin     本机 KEK（DPAPI，多版本链，历史自管）
├── userkey-<账号范围>   用户身份私钥（DPAPI，模式二）
├── session.bin   会话令牌（DPAPI）
├── vault/*.json  本机 KEK 包装的 DEK 备份（轮换用）
├── cache/*.trd1  临时密文（任务结束删除）
└── client.db     operations / file_meta / settings
```

| 密钥 | 生成 | 存储 | 生命周期 |
|---|---|---|---|
| 设备私钥 | 首次登录（CSPRNG） | `device-<账号范围>.key`（DPAPI） | 重新注册时更换 |
| 本机 KEK | 本机审批上传 | `clientkek-<设备摘要>.bin`（DPAPI） | 轮换生成新版本，旧版本保留 |
| 用户身份私钥 | 首次启动（CSPRNG） | `userkey-<账号范围>`（DPAPI） | 换机用口令备份恢复 |
| 企业共享 KEK | 首次启用企业加密 | 仅内存（每次由密钥包解封，缓存 5 分钟） | 轮换生成新版本 |
| 私钥备份 | 用户设置口令时 | 服务端只存 PBKDF2+AES-GCM 密文 | 口令独立于登录密码 |
| 临时授权私钥 | 每次回传 DEK | 仅内存 | 回传后立即释放 |
| DEK 32B | 每文件（CSPRNG） | 仅内存（`SecretDek`） | `Drop` 时 `zeroize` |
| 会话令牌 | 服务端签发 | `session.bin`（DPAPI） | 退出登录即删除 |

- 注册时只上报 KEK **元数据**（kekId、版本、设备），任何密钥字段都会被服务端拒绝（400）。
- SQLite 不存 Token、密钥、密码；错误信息截断并脱敏。
- `vault` 只是本机备份，不能替代服务端授权。

## 5. 关键流程

### 5.1 登录

```
connect(server, tenant, user, password, deviceName)
  ├─ 无 device-<账号范围>.key → 生成 RSA-2048，DPAPI 落盘
  ├─ POST /devices/register（SPKI 公钥）
  ├─ 保存 session（DPAPI）与 profile
  └─ 建立 WS 长连接（Bearer + X-Device-Id）+ 注册 KEK 元数据
```

会话有效时直接恢复；失效则用设备私钥签名登录；设备被吊销返回 401 并提示重新注册。

### 5.2 团队密钥上传

```
首次登记账号公钥 → 新设备申请加入 → 管理员或本人旧设备核对后分发独立密钥包，保留账号原身份
选择文件 → hash_file → generate_dek → encrypt_file_with_progress（TRD1）
  → 从 /keys/me 取自己的密钥包 → 本机私钥 RSA-OAEP 解封得到 KEY-A
  → KEY-A 包装 DEK（sk1 信封，AAD 绑定 kekId + 版本）
  → POST /files/upload-cipher（X-Key-Mode: SHARED_KEK + X-Shared-Kek-Id/Version）
  → operations 记 OK → 删除缓存密文
失败 → 保留密文与 Wrapped DEK（内存），可 retry_upload（不重新生成 DEK）
```

### 5.3 下载

```
file_key_mode
 ├─ SERVER_MANAGED：POST /files/{id}/decrypt → 明文 → SHA-256 校验 → 落盘
 ├─ SHARED_KEK：GET /files/{id}/wrapped-dek → 解封密钥包得到 KEY-A
 │              → 解包 DEK → 本地解密 + SHA-256 校验 → 落盘
 ├─ CLIENT_MANAGED 其他设备：POST /files/{id}/decrypt → 等待审批 → 校验后保存
 └─ CLIENT_MANAGED 原设备：GET /files/{id}/download（密文）→ 本机 KEK 解包 DEK
                    → 本地解密 + SHA-256 校验 → 落盘
校验失败：删除输出，不产出明文
```

## 6. 命令层与前端

- 命令：`state_info`、`connect`、`logout`、`reregister`、`health`、`list_files`、`file_detail`、
  `upload_files`、`retry_upload`、`download_file`、`download_cipher`、`list_devices`、`disable_device`、
  `client_kek_*`、`shared_key_*`（状态/启用/成员/授权/撤销/轮换）、`identity_*`（备份/恢复/同步）、
  `auth_*`（待审批/决策）、`policy_*`、`operations`、`stats`、`cache_info`、`settings`。
- 长任务通过 `task-progress {taskId, file, stage, done, total}` 上报，前端按 `taskId` 过滤。
- `services/api.ts` 是唯一 `invoke` 入口，统一错误文案；页面状态由 `App.tsx` 下发。
- 侧边栏左下角提供“退出登录 / 切换账号”，登录页可改服务端地址、租户、设备名、账号。

## 7. 安全控制与残余风险

| 风险 | 控制 |
|---|---|
| 拿到服务端库 + 对象存储 | 共享文件服务端无 KEK、无私钥；平台 KEK 在 OpenBao 不可导出；历史自管文件服务端也无 KEK |
| 拿到本机文件系统 | 私钥/KEK/令牌均 DPAPI（当前用户）；DEK 不落盘 |
| 篡改密文 | 每块 GCM + 头部 AAD + 全文 SHA-256 |
| 盗用其他设备身份 | 设备私钥绑定 deviceId；密钥包与用户公钥指纹绑定；吊销后 401/40302 |
| 抓包重放授权 | 回传 DEK 使用一次性 RSA 会话密钥，申请带 nonce/ts |
| 同权限恶意进程 | 无法防御调试器；企业可启用 Credential Guard / 评估 TPM 封装 |
| 换机或换 Windows 用户 | 已备份私钥 → 口令恢复；未备份需管理员重新授权 |
| 撤销成员 | 只阻止后续获取密钥包，已获得的旧 KEK 与旧密文无法远程收回 |
| 服务端替换公钥 | 当前信任服务端下发的公钥；高安全场景建议增加公钥指纹带外校验/签名 |
| 未做代码签名 | 发布前建议对 exe 做企业代码签名 |

## 8. 与服务端的接口约定

| 接口 | 用途 |
|---|---|
| `POST /devices/register`、`POST /auth/login` | 设备注册与签名登录 |
| `GET /files`、`GET /files/{id}` | 文件列表与详情（含 `keyMode`） |
| `POST /files/{id}/sharing` | 上传人设置企业共享 |
| `POST /files/upload-cipher` | 加密上传（模式二 `SHARED_KEK`，兼容历史 `CLIENT_MANAGED`） |
| `GET /files/{id}/download` | 下载密文（共享/自管） |
| `POST /files/{id}/decrypt` | 下载明文（托管直解，自管触发授权，共享拒绝） |
| `GET /files/{id}/wrapped-dek` | 取 Wrapped DEK（共享看密钥包，自管看设备归属） |
| `GET/POST /keys/me`、`GET /keys/members` | 用户公钥、成员公钥与密钥包状态 |
| `POST /keys/shared`、`POST /keys/shared/envelopes`、`POST .../revoke` | 共享 KEK 版本、密钥包分发与撤销 |
| `GET/POST /keys/me/backup` | 私钥口令备份与恢复 |
| `POST/GET /client-keks`、`POST /client-keks/{id}/disable` | KEK 元数据 |
| `GET /client/status`、`GET /client/auth-requests` | 在线状态、待审批申请 |
| `GET /client/ws` | WebSocket：授权请求/决策、心跳 |
| `POST /client-events` | 解密结果审计上报 |

文件名为中文/特殊字符时使用 `X-File-Name: utf8:<percent-encoded>`。
