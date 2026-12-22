# Security Platform V1 · API

统一响应：

```json
{ "code": 0, "message": "OK", "data": { } }
```

错误码：`400` 参数错误、`401` 未登录、`403` 无权限/租户停用、`404` 不存在、
`409` 冲突、`413` 超过大小限制、`503` 依赖不可用、`500` 内部错误。

## 1. 控制台（`/api/v1/console`）

除 `POST /session` 外全部需要：

```http
Authorization: Bearer <token>
X-Tenant-Id: <tenantCode>   // 文件相关接口；为空表示全部租户（平台视角）
```

### 1.1 会话

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/session` | 管理员登录。Body: `{"username":"admin","password":"..."}`；失败 401 并记审计 |
| POST | `/logout` | 注销当前会话 |

登录响应 `data`：`token`、`expiresAt`、`user{userId,username,role}`、`scope=PLATFORM_ADMIN`、`tenantCodes`、`platformName`。

### 1.2 总览

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/dashboard?tenantId=` | 统计、依赖状态、最近文件/操作/异常 |
| GET | `/dependencies` | 数据库 / OpenBao / 存储状态 |
| GET | `/system/info` | 服务、数据库（含连接池）、OpenBao、存储、限制、计数 |
| POST | `/system/test/{target}` | `openbao` / `minio` / `database` 连接测试 |

### 1.3 租户

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/tenants` | 租户列表（含 KEK、文件数、密文占用） |
| POST | `/tenants` | Body: `tenantCode,name,remark`；创建租户并生成 KEK（幂等） |
| GET | `/tenants/{code}` | 详情：基本信息、KEK、文件统计、最近操作 |
| POST | `/tenants/{code}/status` | Body: `{"status":"ACTIVE"\|"DISABLED"}` |
| POST | `/tenants/{code}/rotate` | KEK 轮换，返回 `newVersion`、版本历史 |
| POST | `/tenants/{code}/rewrap` | 历史 DEK 重包装（逐文件校验，失败即停） |
| GET | `/tenants/{code}/files` | 该租户文件（分页） |
| GET | `/tenants/{code}/users` | 租户用户列表 |
| POST | `/tenants/{code}/users` | Body: `username,displayName?,email?,role?`；创建租户用户 |
| POST | `/tenants/{code}/users/{userId}/status` | Body: `{"status":"ACTIVE"\|"DISABLED"}` |
| GET | `/users?tenantId=&q=` | 平台级用户列表（跨租户，关键字匹配用户名/显示名） |

`rewrap` 响应：

```json
{ "tenantCode": "tenant-A", "targetVersion": 3, "total": 7,
  "rewrapped": 7, "skipped": 0, "failed": 0, "failures": [],
  "costMs": 128, "verified": true }
```

### 1.4 文件

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/files?tenantId=&q=&status=&from=&to=&page=&size=` | 平台级查询（分页 ≤200） |
| POST | `/files?fileName=` | 服务端加密上传（Body 为原始字节） |
| GET | `/files/{fileId}?tenantId=` | 详情（含 `chain`、`wrappedDek`、时间线） |
| GET | `/files/{fileId}/cipher?tenantId=` | 下载密文（`X-Cipher-Magic: TRD1`） |
| GET | `/files/{fileId}/download?tenantId=` | 解密并下载；响应头 `X-Integrity-Ok`、`X-Key-Version`、`X-Plain-Sha256` |
| DELETE | `/files/{fileId}?tenantId=` | 删除密文与元数据 |
| POST | `/files/batch-delete` | Body: `{"fileIds":[]}`；逐个删除，返回 `deleted/failed/failures` |

上传响应 `data.checks` 为真实检查项：文件校验、DEK、AES-256-GCM、Wrapped DEK、密文落盘。

### 1.5 密钥

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/keys` | KEK 列表 + OpenBao 状态 |
| GET | `/keys/{tenantCode}` | 详情：版本历史、各版本文件数、最近使用 |

### 1.6 审计

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/audit?tenantId=&operation=&result=&operator=&from=&to=&page=&size=` | 查询 |
| GET | `/audit/{id}` | 详情 |

操作类型：`ENCRYPT`、`DECRYPT`、`FILE_DELETE`、`TENANT_CREATE`、`TENANT_ENABLE/DISABLE`、
`KEY_ROTATE`、`DEK_REWRAP`、`SETTINGS_UPDATE`、`TEMP_CLEANUP`、`LOGIN`、`LOGOUT`、`DEPENDENCY_TEST`。

### 1.7 设置

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/settings` | 平台名称、上传大小、允许类型、临时目录、清理周期 |
| PUT | `/settings` | 更新并立即生效 |
| POST | `/settings/cleanup` | 立即清理临时明文文件 |

## 2. 客户端 / 业务系统（`/api/v1`）

### 2.1 设备与文件

> 前置条件：`tenantCode + username` 必须已在 `sec_user` 中存在（生产模式下不存在直接返回
> `40301 用户未同步`）。租户在控制台「租户管理」创建，用户在该租户详情页「新增用户」创建，
> 或由 PLM 同步写入。

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/devices/register` | 设备注册（公钥），响应含 `keyMode`（兼容字段） |
| POST | `/auth/login` | 设备签名登录，返回 `sessionToken` |
| GET | `/auth/logout` | 注销会话 |
| POST | `/files/upload` | **平台托管通道**：明文上传，服务端生成 DEK 并加密 |
| POST | `/files/upload-cipher` | **客户自管通道**：客户端加密后上传密文 + Wrapped DEK |
| GET | `/files` / `/files/{id}` | 文件列表 / 详情（本租户，含 `keyMode`） |
| GET | `/files/{id}/download` | 下载密文：托管文件仅 ADMIN，自管文件需会话 |
| POST | `/files/{id}/decrypt` | 下载明文：托管直接解密；自管触发客户端反向授权 |
| GET | `/files/{id}/wrapped-dek` | 取 Wrapped DEK（仅自管且为 KEK 归属设备） |
| GET | `/crypto/transport-key` | 临时 RSA 传输公钥 |
| POST | `/grants/request`、`/grants/exchange` | PLM/业务侧授权申请与换取 DEK |

`upload-cipher` 必要头：`Authorization`、`X-Tenant-Id`、`X-File-Id`、`X-File-Name`、
`X-Dek-Wrapped`、`X-Key-Mode: CLIENT_MANAGED`、`X-Client-Kek-Id`、`X-Client-Kek-Version`。
服务端只保存密文与元数据，**不解包、不持有客户端 KEK**。

### 2.2 客户端通道

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/client-keks` | 上报 KEK 元数据（含密钥字段直接 400） |
| GET | `/client-keks` | 列出本租户 KEK 元数据 |
| POST | `/client-keks/{id}/disable` | 停用某 KEK |
| GET | `/client/status` | 通道在线状态、待审批数量 |
| GET | `/client/auth-requests` | 待审批申请列表 |
| GET | `/client/ws` | WebSocket（Bearer + `X-Device-Id`）：授权请求/决策、心跳 |
| POST | `/client-events` | 解密结果审计上报 |

### 2.3 分流规则

| 动作 | 平台托管 | 客户自管 |
|---|---|---|
| 上传 | `/files/upload` | `/files/upload-cipher` |
| 下载密文 | 仅 ADMIN | 客户端 |
| 下载明文 | 服务端直接解密 | 客户端在线授权后解密 |
| 客户端离线 | 不影响 | 409 `CLIENT_OFFLINE` |

模式以文件 `key_mode` 为准，不按租户或接入端强制；`sec_tenant.key_mode` 仅历史兼容。

### 2.4 控制台客户端接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/console/clients` | 在线客户端、KEK 元数据、待审批申请 |
| GET | `/console/files/{id}/download` | 下载明文：托管直解，自管触发客户端授权 |
| GET | `/console/files/{id}/cipher` | 下载密文（运维） |

## 3. 健康检查

`GET /api/v1/health`（无需认证）返回 `{code:0, data:{status:"UP", dependencies:{database, storage, openbao}}}`。
