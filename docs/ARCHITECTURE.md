# Security Platform · 架构与密钥模式

## 1. 定位

独立的企业文件加密与密钥管理平台：为业务系统提供文件加解密、KEK/DEK 管理、租户隔离与审计。

| 角色 | 入口 | 权限 |
|---|---|---|
| 平台管理员 | 浏览器控制台（`/api/v1/console/**`） | 全部租户、文件、密钥、审计、客户端在线状态 |
| 租户用户 | Security Client / 业务系统（`/api/v1/**`） | 仅本租户文件，需授权才能下载/解密 |

控制台的“全部租户”只是查询范围，不构成授权依据；租户隔离始终由服务端强制。

## 2. 总体结构

```text
浏览器（控制台）                     Security Client（Windows）
      │ /api/v1/console/**                  │ /api/v1/** + /client/ws
      ▼                                    ▼
┌────────────────────────────────────────────────────────────┐
│ Security Server（Spring Boot 3 / WebFlux）                  │
│  console  控制台聚合与会话      web       客户端 API/设备/授权 │
│  file     元数据、授权、读写     crypto    TRD1 / AES-256-GCM │
│  kms      OpenBao Transit       storage   MinIO 或本地磁盘   │
│  audit    只追加审计            system    设置、依赖、清理     │
│  client   客户端 KEK 元数据、WS 通道、反向授权                 │
└───────┬──────────────────┬──────────────────┬───────────────┘
        │ JDBC             │ HTTPS(AppRole)   │ WebSocket
        ▼                  ▼                  ▼
   PostgreSQL          OpenBao Transit    在线 Security Client
        │
        ▼
   MinIO（bucket: file-security-cipher，只存 TRD1 密文）
```

## 3. 两种加密模式（按 KEK 归属，文件级）

> **决定加密模式的是文件使用哪一套 KEK，不是租户开关，也不是接入端。**
> 用平台 KEK（OpenBao）加密 = 平台托管；用客户端 KEK 加密 = 客户自管。
> 客户端持有本机 KEK，因此**客户端上传恒为客户自管**；服务端/PLM 明文通道恒为平台托管。

| 业务接口 | 平台托管 `SERVER_MANAGED` | 客户自管 `CLIENT_MANAGED` |
|---|---|---|
| 上传文件 | `POST /files/upload`（服务端加密） | `POST /files/upload-cipher`（客户端先加密） |
| 下载密文 | `GET /files/{id}/download`，仅 ADMIN | 客户端可用（本地解密，也可导出 `.trd1`） |
| 下载明文 | `POST /files/{id}/decrypt`，服务端直接解密 | 同一接口，但必须经客户端反向授权 |
| KEK 管理 | Server / OpenBao | Security Client（本机 DPAPI） |
| 解密授权 | 无需客户端审批 | 自动规则或人工审批 |
| 客户端 | 不需要参与 | 必须在线参与授权 |

同一租户可同时存在两类文件，解密路径一律以 `sec_file.key_mode` 为准。

### 3.1 平台托管流程

```text
PLM / 服务端 → POST /files/upload（明文，TLS 内）
  → 服务端生成 DEK → TRD1 加密 → MinIO
  → OpenBao Transit 包装 DEK → sec_file.wrapped_dek（vault:vN:...）
解密：/files/{id}/decrypt 或控制台 → OpenBao 解包 → 解密 → SHA-256 校验 → 明文
```

### 3.2 客户自管流程

```text
客户端上传：hash → 生成 DEK → 本机 TRD1 加密 → 客户端 KEK 包装 DEK
  → POST /files/upload-cipher（只传密文 + wrapped DEK 元数据）→ MinIO
客户端下载：GET /files/{id}/download（密文）→ 本机 KEK 解包 DEK → 本地解密 + SHA-256
服务端取明文：/files/{id}/decrypt（或控制台“解密文件”）
  → 找 KEK 归属设备 → WS 推送授权申请 → 客户端自动规则或人工审批
  → 客户端回传本次 DEK（一次性 RSA 会话密钥）→ 服务端解密 → DEK 立即清零
```

服务端**只存 KEK 元数据**（`sec_client_kek`），不存 KEK 明文；离线时立即返回 409，不排队、不绕过。

### 3.3 模式边界

- `sec_tenant.key_mode` 字段保留但**不参与任何通道校验**，仅历史兼容。
- 客户端界面不提供“按托管模式明文上传”的入口；该能力只保留在服务端/PLM 通道。
- 托管文件不需要客户端参与；自管文件在客户端“授权中心”审批，服务端无权跳过。

## 4. 密钥体系

```text
平台侧：OpenBao Transit
  └── KEK plm-kek-<tenantCode>（多版本）
        └── 包装文件 DEK（每文件独立 256 bit）

客户侧：Security Client
  └── 本机 KEK（DPAPI 保护，多版本链）
        └── 包装该客户端上传文件的 DEK
```

- DEK 仅内存存在，`Drop` 时 `zeroize`；数据库只保存 `wrapped_dek`。
- 轮换：平台 KEK `transit/keys/<kek>/rotate`；客户端 KEK 生成新版本，旧文件仍用旧版本解密。
- Rewrap：`transit/rewrap` 后校验再更新 `wrapped_dek/key_version`。
- KEK 明文永不离开 OpenBao / 客户端本机。

## 5. TRD1 容器

```text
magic "TRD1" | 版本 | 分块大小 | 明文长度 | 明文 SHA-256 | 元数据长度 | 元数据
| chunk0 (4B 长度 + 12B nonce + 密文 + 16B GCM tag) | chunk1 | ...
```

- 64KB 分块、每块独立 nonce、头部作为 AAD，GCM 认证 + 全文 SHA-256 双重校验。
- 解密“全有或全无”：任一块失败即整体失败，不输出部分明文。

## 6. 数据模型（PostgreSQL）

| 表 | 作用 |
|---|---|
| `sec_tenant` | 租户（编码、名称、状态；`key_mode` 仅历史兼容） |
| `sec_kek` | 平台 KEK 引用（key_name、mount、版本、轮换时间、状态） |
| `sec_file` | 元数据、TRD1 参数、`wrapped_dek`、`key_mode`、`client_kek_id/version`、SHA-256、版本 |
| `sec_file_authorization` | 用户对文件的下载/解密授权 |
| `sec_client_kek` | 客户端 KEK 元数据（kekId、版本、设备、状态），**不含密钥材料** |
| `sec_client_session` | 客户端 WS 在线会话与心跳 |
| `sec_client_auth_request` | 反向授权申请（PENDING/APPROVED/REJECTED/EXPIRED） |
| `sec_user` / `sec_device` / `sec_session` | 客户端身份、设备公钥、会话 |
| `sec_grant` / `sec_decrypt_request` | 授权与解密申请（PLM/业务侧） |
| `sec_audit_log` | 审计（平台级事件 `tenant_id` 可为空） |
| `sec_setting` | 平台设置键值 |

迁移：V1 初始 12 表；V2 会话更新时间；V3 平台设置；V4 `file_version`；V5 平台级审计；
V6 密钥模式与客户端通道（`key_mode`、`sec_client_*`）；V7 `sec_tenant.key_mode`（兼容保留）。

## 7. 认证与隔离

- **控制台**：`POST /console/session`，常量时间比较管理员口令，会话在服务端内存；失败写审计并 401。
- **客户端**：设备注册 → 私钥签名登录 → 会话令牌；解密走文件授权，自管文件走反向授权。
- **租户隔离**：所有文件/密钥/审计查询强制带 `tenant_id`。
- **管理接口**：未认证的 `/api/v1/admin/tenants`、`/admin/keys` 已下线，管理统一走控制台。

## 8. 失败策略

| 依赖 | 不可用时行为 |
|---|---|
| OpenBao | 平台托管上传/下载/轮换/Rewrap 返回 503，不写记录，不降级明文 |
| 客户端离线 | 自管文件解密立即 409 `CLIENT_OFFLINE`，不排队 |
| MinIO | 启动不阻塞；状态 DOWN；上传 503 且事务回滚 |
| PostgreSQL | 服务不可用；接口返回错误，不返回缓存假数据 |

审计写入失败只记服务端日志，不改变业务结果；审计内容自动脱敏 `vault:vN:`、私钥块与令牌。

## 9. 部署拓扑

`docker compose`：PostgreSQL、Redis、OpenBao、MinIO、`openbao-init`（一次性）、Security Server。
数据卷：`pgdata`、`baodata`、`bao-bootstrap`、`miniodata`、`cipher`、`workspace`。详见 [DEPLOYMENT.md](DEPLOYMENT.md)。

## 10. 明确边界

- 平台管理员可看全部密文与元数据，但无法读取 KEK 明文；自管文件明文必须经客户端授权。
- 控制台“解密测试/解密文件”会在服务端内存产生明文，仅管理员可用并留审计。
- 客户端本地解密时明文只存在于客户端设备。
- 未实现租户用户的管理端登录；租户用户通过客户端访问。
- V1 不含 DLP、TEE、动态水印、审批流、客户自建 KMS、策略引擎。
