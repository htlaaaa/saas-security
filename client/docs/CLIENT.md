# PLM Security Client · 设计与实现

## 1. 定位

客户端是 Security Server 的**加密端与授权端**：文件在本机加密后才离开设备，本机 KEK 永不上传；
服务端要读取自管文件明文时，必须由客户端在线授权。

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

## 2. 加密模式与路由

| 动作 | 行为 |
|---|---|
| 上传 | **恒为本机 KEK 加密**（客户自管），只上传密文 + Wrapped DEK 元数据 |
| 下载 | 按文件 `key_mode`：`SERVER_MANAGED` 走服务端解密拿明文；`CLIENT_MANAGED` 取密文本地解密 |
| 导出密文 | 仅自管文件提供 `.trd1` 导出，不解密、不碰 DEK |
| 租户模式 | 不再参与通道分派；客户端不读取、不缓存租户模式 |

- 客户端不提供“明文直传”入口；平台托管文件由服务端/PLM 通道产生。
- 无法识别的模式字符串直接拒绝，不猜测、不回退。

## 3. 反向授权（服务端取明文）

```text
服务端 /files/{id}/decrypt（或控制台“解密文件”）
  → 找到 KEK 归属设备 → WS 推送 auth.request
  → 客户端策略引擎：自动批准 / 人工审批 / 直接拒绝
  → 批准：用一次性 RSA 会话公钥加密 DEK 回传 → 服务端解密
  → 拒绝 / 超时：服务端 403 / 408
  → 设备离线：服务端立即 409，不排队
```

策略（客户端“授权中心”可改）：

- 允许来源白名单（默认仅 `PLM`），不在列表直接拒绝且不接受人工放行；
- 自动批准操作：在线预览；
- 人工审批操作：下载、导出；
- 未命中规则默认动作：人工审批。

批准只对**本次申请**有效，不授予长期解密权限；决策带 CAS，重复决策返回 409。
离线期间不会有“待办积压”：服务端不会缓存请求。

## 4. 密钥与本地存储

```
%APPDATA%\PLMSecurity（可用 PLMSEC_HOME 覆盖）
├── config.json   服务端地址 / 租户 / 用户名 / deviceId —— 非敏感
├── device.key    RSA-2048 设备私钥（DPAPI）
├── agent.key     本机 KEK（DPAPI，多版本链）
├── session.bin   会话令牌（DPAPI）
├── vault/*.json  本机 KEK 包装的 DEK 备份（轮换用）
├── cache/*.trd1  临时密文（任务结束删除）
└── client.db     operations / file_meta / settings
```

| 密钥 | 生成 | 存储 | 生命周期 |
|---|---|---|---|
| 设备私钥 | 首次登录（CSPRNG） | `device.key`（DPAPI） | 重新注册时更换 |
| 本机 KEK | 首次加密上传 | `agent.key`（DPAPI） | 轮换生成新版本，旧版本保留 |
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
  ├─ 无 device.key → 生成 RSA-2048，DPAPI 落盘
  ├─ POST /devices/register（SPKI 公钥）
  ├─ 保存 session（DPAPI）与 profile
  └─ 建立 WS 长连接（Bearer + X-Device-Id）+ 注册 KEK 元数据
```

会话有效时直接恢复；失效则用设备私钥签名登录；设备被吊销返回 401 并提示重新注册。

### 5.2 加密上传

```
选择文件 → hash_file → generate_dek → encrypt_file_with_progress（TRD1）
  → 本机 KEK 包装 DEK → POST /files/upload-cipher（流式，X-Key-Mode: CLIENT_MANAGED）
  → vault 备份 + file_meta 记录 key_mode + operations 记 OK → 删除缓存密文
失败 → 保留密文与 Wrapped DEK（内存），可 retry_upload（不重新生成 DEK）
```

### 5.3 下载

```
file_key_mode
 ├─ SERVER_MANAGED：POST /files/{id}/decrypt → 明文 → SHA-256 校验 → 落盘
 └─ CLIENT_MANAGED：GET /files/{id}/download（密文）→ 本机 KEK 解包 DEK
                    → 本地解密 + SHA-256 校验 → 落盘
校验失败：删除输出，不产出明文
```

## 6. 命令层与前端

- 命令：`state_info`、`connect`、`logout`、`reregister`、`health`、`list_files`、`file_detail`、
  `upload_files`、`retry_upload`、`download_file`、`download_cipher`、`list_devices`、`disable_device`、
  `client_kek_*`、`auth_*`（待审批/决策）、`policy_*`、`operations`、`stats`、`cache_info`、`settings`。
- 长任务通过 `task-progress {taskId, file, stage, done, total}` 上报，前端按 `taskId` 过滤。
- `services/api.ts` 是唯一 `invoke` 入口，统一错误文案；页面状态由 `App.tsx` 下发。
- 侧边栏左下角提供“退出登录 / 切换账号”，登录页可改服务端地址、租户、设备名、账号。

## 7. 安全控制与残余风险

| 风险 | 控制 |
|---|---|
| 拿到服务端库 + 对象存储 | 密文与 Wrapped DEK 分离；平台 KEK 在 OpenBao 不可导出；自管文件服务端根本无 KEK |
| 拿到本机文件系统 | 私钥/KEK/令牌均 DPAPI（当前用户）；DEK 不落盘 |
| 篡改密文 | 每块 GCM + 头部 AAD + 全文 SHA-256 |
| 盗用其他设备身份 | 设备私钥绑定 deviceId；KEK 元数据与设备绑定；吊销后 401/403 |
| 抓包重放授权 | 回传 DEK 使用一次性 RSA 会话密钥，申请带 nonce/ts |
| 同权限恶意进程 | 无法防御调试器；企业可启用 Credential Guard / 评估 TPM 封装 |
| 换机或换 Windows 用户 | 本机 KEK 不随账号漫游，旧自管文件在新设备上无法解密（报 `Wrapped DEK 属于其他设备的 KEK`）；跨机器共享须走平台托管通道 |
| 未做代码签名 | 发布前建议对 exe 做企业代码签名 |

## 8. 与服务端的接口约定

| 接口 | 用途 |
|---|---|
| `POST /devices/register`、`POST /auth/login` | 设备注册与签名登录 |
| `GET /files`、`GET /files/{id}` | 文件列表与详情（含 `keyMode`） |
| `POST /files/upload-cipher` | 加密上传（自管） |
| `GET /files/{id}/download` | 下载密文（自管） |
| `POST /files/{id}/decrypt` | 下载明文（托管直解，自管触发授权） |
| `GET /files/{id}/wrapped-dek` | 自管文件取 Wrapped DEK（仅 KEK 归属设备） |
| `POST/GET /client-keks`、`POST /client-keks/{id}/disable` | KEK 元数据 |
| `GET /client/status`、`GET /client/auth-requests` | 在线状态、待审批申请 |
| `GET /client/ws` | WebSocket：授权请求/决策、心跳 |
| `POST /client-events` | 解密结果审计上报 |

文件名为中文/特殊字符时使用 `X-File-Name: utf8:<percent-encoded>`。
