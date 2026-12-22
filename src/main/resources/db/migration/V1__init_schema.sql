-- PLM Security Server 初始 schema
-- 10 张表：企业、用户、设备、KEK、文件、授权、申请、授权凭证、审计、会话

CREATE TABLE sec_tenant (
  id              varchar(50)  PRIMARY KEY,
  tenant_code     varchar(64)  NOT NULL,
  name            varchar(255) NOT NULL,
  plm_tenant_id   varchar(50),
  status          varchar(16)  NOT NULL DEFAULT 'ACTIVE',
  grant_mode      varchar(16)  NOT NULL DEFAULT 'AUTO',
  max_devices     int          NOT NULL DEFAULT 100,
  contact_email   varchar(255),
  remark          text,
  del_flag        int2         NOT NULL DEFAULT 0,
  create_by       varchar(50),
  create_time     timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_by       varchar(50),
  update_time     timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_tenant_code ON sec_tenant(tenant_code) WHERE del_flag = 0;
CREATE INDEX idx_sec_tenant_plm ON sec_tenant(plm_tenant_id);

CREATE TABLE sec_user (
  id              varchar(50)  PRIMARY KEY,
  tenant_id       varchar(50)  NOT NULL,
  plm_user_id     varchar(50)  NOT NULL,
  username        varchar(128) NOT NULL,
  display_name    varchar(255),
  email           varchar(255),
  role            varchar(16)  NOT NULL DEFAULT 'USER',
  status          varchar(16)  NOT NULL DEFAULT 'ACTIVE',
  last_login_time timestamp(6),
  del_flag        int2         NOT NULL DEFAULT 0,
  create_by       varchar(50),
  create_time     timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_by       varchar(50),
  update_time     timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_user ON sec_user(tenant_id, plm_user_id) WHERE del_flag = 0;
CREATE INDEX idx_sec_user_tenant ON sec_user(tenant_id, status);

CREATE TABLE sec_device (
  id               varchar(50)  PRIMARY KEY,
  tenant_id        varchar(50)  NOT NULL,
  user_id          varchar(50)  NOT NULL,
  fingerprint      varchar(64)  NOT NULL,
  public_key       text         NOT NULL,
  device_name      varchar(255),
  os_info          varchar(128),
  app_version      varchar(32),
  status           varchar(16)  NOT NULL DEFAULT 'PENDING',
  approved_by      varchar(50),
  approved_time    timestamp(6),
  disabled_reason  varchar(255),
  last_seen_time   timestamp(6),
  last_ip          varchar(64),
  del_flag         int2         NOT NULL DEFAULT 0,
  create_time      timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_time      timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_device ON sec_device(tenant_id, fingerprint) WHERE del_flag = 0;
CREATE UNIQUE INDEX uk_sec_device_id ON sec_device(id);
CREATE INDEX idx_sec_device_user ON sec_device(tenant_id, user_id, status);
CREATE INDEX idx_sec_device_status ON sec_device(tenant_id, status);

CREATE TABLE sec_kek (
  id               varchar(50)  PRIMARY KEY,
  tenant_id        varchar(50)  NOT NULL,
  key_name         varchar(128) NOT NULL,
  mount            varchar(64)  NOT NULL DEFAULT 'transit',
  algorithm        varchar(32)  NOT NULL DEFAULT 'aes256-gcm96',
  key_version      int          NOT NULL DEFAULT 1,
  status           varchar(16)  NOT NULL DEFAULT 'ACTIVE',
  last_rotate_time timestamp(6),
  rotate_count     int          NOT NULL DEFAULT 0,
  del_flag         int2         NOT NULL DEFAULT 0,
  create_time      timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_time      timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_kek ON sec_kek(tenant_id, key_name) WHERE del_flag = 0;

CREATE TABLE sec_file (
  id                varchar(50)  PRIMARY KEY,
  tenant_id         varchar(50)  NOT NULL,
  file_id           varchar(64)  NOT NULL,
  plm_file_id       varchar(50),
  plm_instance_id   varchar(50),
  file_name         text         NOT NULL,
  mime_type         varchar(128),
  plain_size        bigint       NOT NULL,
  plain_sha256      varchar(64)  NOT NULL,
  cipher_size       bigint       NOT NULL,
  object_key        varchar(512) NOT NULL,
  bucket            varchar(128) NOT NULL DEFAULT 'plm-security-test',
  format_version    int          NOT NULL DEFAULT 1,
  algorithm         varchar(32)  NOT NULL DEFAULT 'AES-256-GCM',
  chunk_size        int          NOT NULL DEFAULT 65536,
  chunk_count       int          NOT NULL,
  kek_id            varchar(50)  NOT NULL,
  key_name          varchar(128) NOT NULL,
  key_version       int          NOT NULL,
  wrapped_dek       text         NOT NULL,
  project_id        varchar(64),
  uploader_id       varchar(50)  NOT NULL,
  security_level    varchar(16)  NOT NULL DEFAULT 'NORMAL',
  status            varchar(16)  NOT NULL DEFAULT 'ACTIVE',
  del_flag          int2         NOT NULL DEFAULT 0,
  create_time       timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_time       timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_file ON sec_file(tenant_id, file_id) WHERE del_flag = 0;
CREATE INDEX idx_sec_file_tenant_time ON sec_file(tenant_id, create_time DESC);
CREATE INDEX idx_sec_file_uploader ON sec_file(tenant_id, uploader_id);
CREATE INDEX idx_sec_file_plm ON sec_file(tenant_id, plm_file_id);
CREATE INDEX idx_sec_file_kek ON sec_file(kek_id, key_version);

CREATE TABLE sec_file_authorization (
  id              varchar(50)  PRIMARY KEY,
  tenant_id       varchar(50)  NOT NULL,
  file_id         varchar(64)  NOT NULL,
  user_id         varchar(50)  NOT NULL,
  can_download    bool         NOT NULL DEFAULT true,
  can_decrypt     bool         NOT NULL DEFAULT true,
  status          varchar(16)  NOT NULL DEFAULT 'ACTIVE',
  grant_mode      varchar(16)  NOT NULL DEFAULT 'AUTO',
  effective_from  timestamp(6),
  effective_to    timestamp(6),
  revoked_by      varchar(50),
  revoked_time    timestamp(6),
  revoke_reason   varchar(255),
  source          varchar(32)  NOT NULL DEFAULT 'PLM',
  del_flag        int2         NOT NULL DEFAULT 0,
  create_by       varchar(50),
  create_time     timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_time     timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_auth ON sec_file_authorization(tenant_id, file_id, user_id) WHERE del_flag = 0;
CREATE INDEX idx_sec_auth_user ON sec_file_authorization(tenant_id, user_id, status);
CREATE INDEX idx_sec_auth_file ON sec_file_authorization(tenant_id, file_id, status);

CREATE TABLE sec_decrypt_request (
  id              varchar(50)  PRIMARY KEY,
  tenant_id       varchar(50)  NOT NULL,
  request_no      varchar(64)  NOT NULL,
  file_id         varchar(64)  NOT NULL,
  user_id         varchar(50)  NOT NULL,
  device_id       varchar(50)  NOT NULL,
  grant_mode      varchar(16)  NOT NULL,
  status          varchar(16)  NOT NULL DEFAULT 'PENDING',
  reason          varchar(500),
  approver_id     varchar(50),
  approve_time    timestamp(6),
  approve_comment varchar(500),
  reject_reason   varchar(500),
  expire_time     timestamp(6),
  del_flag        int2         NOT NULL DEFAULT 0,
  create_time     timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_time     timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_req_no ON sec_decrypt_request(request_no);
CREATE INDEX idx_sec_req_tenant_status ON sec_decrypt_request(tenant_id, status, create_time DESC);
CREATE INDEX idx_sec_req_user ON sec_decrypt_request(tenant_id, user_id, create_time DESC);

CREATE TABLE sec_grant (
  id            varchar(50)  PRIMARY KEY,
  tenant_id     varchar(50)  NOT NULL,
  grant_id      varchar(64)  NOT NULL,
  request_id    varchar(50),
  file_id       varchar(64)  NOT NULL,
  user_id       varchar(50)  NOT NULL,
  device_id     varchar(50)  NOT NULL,
  session_id    varchar(64)  NOT NULL,
  client_pubkey text         NOT NULL,
  nonce         varchar(64)  NOT NULL,
  req_ts        bigint       NOT NULL,
  status        varchar(16)  NOT NULL DEFAULT 'ISSUED',
  expire_time   timestamp(6) NOT NULL,
  used_time     timestamp(6),
  create_time   timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX uk_sec_grant_id ON sec_grant(grant_id);
CREATE UNIQUE INDEX uk_sec_grant_nonce ON sec_grant(tenant_id, nonce);
CREATE INDEX idx_sec_grant_expire ON sec_grant(expire_time) WHERE status = 'ISSUED';
CREATE INDEX idx_sec_grant_user ON sec_grant(tenant_id, user_id, create_time DESC);

CREATE TABLE sec_audit_log (
  id             varchar(50)  PRIMARY KEY,
  tenant_id      varchar(50)  NOT NULL,
  operation      varchar(32)  NOT NULL,
  result         varchar(16)  NOT NULL,
  user_id        varchar(50),
  username       varchar(128),
  device_id      varchar(50),
  device_name    varchar(255),
  file_id        varchar(64),
  file_name      text,
  project_id     varchar(64),
  request_id     varchar(128),
  grant_id       varchar(64),
  client_ip      varchar(64),
  user_agent     varchar(255),
  app_version    varchar(32),
  error_code     varchar(64),
  error_message  varchar(500),
  detail         text,
  create_time    timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_audit_tenant_time ON sec_audit_log(tenant_id, create_time DESC);
CREATE INDEX idx_audit_user ON sec_audit_log(tenant_id, user_id, create_time DESC);
CREATE INDEX idx_audit_file ON sec_audit_log(tenant_id, file_id, create_time DESC);
CREATE INDEX idx_audit_op ON sec_audit_log(tenant_id, operation, result, create_time DESC);
CREATE INDEX idx_audit_device ON sec_audit_log(tenant_id, device_id, create_time DESC);

CREATE TABLE sec_session (
  id                varchar(50)  PRIMARY KEY,
  tenant_id         varchar(50)  NOT NULL,
  session_id        varchar(64)  NOT NULL,
  token_hash        varchar(64)  NOT NULL,
  user_id           varchar(50)  NOT NULL,
  device_id         varchar(50)  NOT NULL,
  client_ip         varchar(64),
  user_agent        varchar(255),
  status            varchar(16)  NOT NULL DEFAULT 'ACTIVE',
  expire_time       timestamp(6) NOT NULL,
  last_active_time  timestamp(6),
  create_time       timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX uk_sec_session_id ON sec_session(session_id);
CREATE UNIQUE INDEX uk_sec_session_token ON sec_session(token_hash);
CREATE INDEX idx_sec_session_user ON sec_session(tenant_id, user_id, status);
CREATE INDEX idx_sec_session_device ON sec_session(device_id, status);
CREATE INDEX idx_sec_session_expire ON sec_session(expire_time) WHERE status = 'ACTIVE';

-- 审计表只读权限控制（应用账号拥有 INSERT/SELECT，不授予 UPDATE/DELETE）
REVOKE UPDATE, DELETE ON sec_audit_log FROM plmsec;
