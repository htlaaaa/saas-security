-- V6：两种 KEK 托管模式 + 客户端通信与反向授权
--
-- 1) sec_file 增加密钥模式标识（历史数据一律 SERVER_MANAGED，行为不变）
-- 2) 客户端 KEK 元数据（只存元数据，绝不存 KEK 材料）
-- 3) 客户端 WebSocket 在线会话
-- 4) 服务端 → 客户端 的反向解密授权申请

ALTER TABLE sec_file ADD COLUMN key_mode varchar(20) NOT NULL DEFAULT 'SERVER_MANAGED';
ALTER TABLE sec_file ADD COLUMN client_kek_id varchar(64);
ALTER TABLE sec_file ADD COLUMN client_kek_version int;
ALTER TABLE sec_file ADD COLUMN encryption_version int NOT NULL DEFAULT 1;

CREATE INDEX idx_sec_file_key_mode ON sec_file(tenant_id, key_mode);
CREATE INDEX idx_sec_file_client_kek ON sec_file(client_kek_id, client_kek_version);

COMMENT ON COLUMN sec_file.key_mode IS 'SERVER_MANAGED / CLIENT_MANAGED';
COMMENT ON COLUMN sec_file.wrapped_dek IS
  'SERVER_MANAGED: OpenBao KEK 包装；CLIENT_MANAGED: 客户端 KEK 包装（服务端无法解包）';

-- 客户端 KEK 元数据：服务端只保存描述信息，任何情况下都不接收密钥材料
CREATE TABLE sec_client_kek (
  id                varchar(50)  PRIMARY KEY,
  tenant_id         varchar(50)  NOT NULL,
  device_id         varchar(50)  NOT NULL,
  kek_id            varchar(64)  NOT NULL,
  kek_version       int          NOT NULL DEFAULT 1,
  algorithm         varchar(32)  NOT NULL DEFAULT 'AES-256-GCM',
  status            varchar(16)  NOT NULL DEFAULT 'ACTIVE',
  rotated_from_version int,
  last_used_time    timestamp(6),
  remark            text,
  del_flag          int2         NOT NULL DEFAULT 0,
  create_time       timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_time       timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_client_kek ON sec_client_kek(tenant_id, kek_id, kek_version) WHERE del_flag = 0;
CREATE INDEX idx_sec_client_kek_device ON sec_client_kek(tenant_id, device_id, status);

-- 客户端在线会话（WebSocket 长连接）
CREATE TABLE sec_client_session (
  id                   varchar(50) PRIMARY KEY,
  tenant_id            varchar(50) NOT NULL,
  device_id            varchar(50) NOT NULL,
  session_id           varchar(64) NOT NULL,
  client_version       varchar(32),
  client_ip            varchar(64),
  kek_id               varchar(64),
  kek_version          int,
  status               varchar(16) NOT NULL DEFAULT 'ONLINE',
  connected_time       timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_heartbeat_time  timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  disconnected_time    timestamp(6),
  create_time          timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_time          timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_client_session ON sec_client_session(device_id, session_id);
CREATE INDEX idx_sec_client_session_status ON sec_client_session(tenant_id, status);

-- 服务端反向授权申请：一次解密请求一条记录
-- server_pub_key 为本次请求一次性 RSA 公钥（公钥可存，私钥只在服务端内存）
-- dek_cipher 为客户端用该公钥包裹的「本次授权 DEK」，解密完成后立即清空
CREATE TABLE sec_client_auth_request (
  id              varchar(50)  PRIMARY KEY,
  tenant_id       varchar(50)  NOT NULL,
  request_id      varchar(64)  NOT NULL,
  file_id         varchar(64)  NOT NULL,
  device_id       varchar(50)  NOT NULL,
  kek_id          varchar(64),
  kek_version     int,
  op_type         varchar(16)  NOT NULL DEFAULT 'PREVIEW',
  requester       varchar(128),
  reason          varchar(500),
  status          varchar(16)  NOT NULL DEFAULT 'PENDING',
  server_pub_key  text,
  dek_cipher      text,
  auto_approved   bool         NOT NULL DEFAULT false,
  decided_by      varchar(64),
  decided_time    timestamp(6),
  expire_time     timestamp(6) NOT NULL,
  error_code      varchar(64),
  error_message   varchar(500),
  create_time     timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_time     timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_client_auth_req ON sec_client_auth_request(request_id);
CREATE INDEX idx_sec_client_auth_req_status ON sec_client_auth_request(tenant_id, status, create_time DESC);
CREATE INDEX idx_sec_client_auth_req_device ON sec_client_auth_request(device_id, status);
