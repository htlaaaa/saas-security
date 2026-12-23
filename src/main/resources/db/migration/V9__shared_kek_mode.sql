-- V9：模式二（企业共享 KEK + 每用户密钥包）
--
-- 设计要点：
--   1) KEK 只在客户端生成，服务端永不接收 KEK 明文；
--   2) 每个成员一份「用户公钥加密的 KEK 密钥包」，服务端只保存密文；
--   3) 用户私钥只在本机（DPAPI），跨设备通过口令加密的私钥备份恢复；
--   4) 文件自身的 key_mode = 'SHARED_KEK' 时，服务端在密码学上无法解密。

-- 用户长期身份公钥（用于给该用户分发 KEK 密钥包）
CREATE TABLE sec_user_key (
  id            varchar(50)  PRIMARY KEY,
  tenant_id     varchar(50)  NOT NULL,
  user_id       varchar(50)  NOT NULL,
  algorithm     varchar(32)  NOT NULL DEFAULT 'RSA-OAEP-SHA256',
  public_key    text         NOT NULL,
  fingerprint   varchar(128) NOT NULL,
  key_version   int          NOT NULL DEFAULT 1,
  status        varchar(16)  NOT NULL DEFAULT 'ACTIVE',
  del_flag      int2         NOT NULL DEFAULT 0,
  create_time   timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_time   timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_user_key ON sec_user_key(tenant_id, user_id, key_version) WHERE del_flag = 0;
CREATE INDEX idx_sec_user_key_user ON sec_user_key(tenant_id, user_id, status);

-- 企业共享 KEK 元数据：只有编号/版本/状态，没有任何密钥材料
CREATE TABLE sec_shared_kek (
  id                   varchar(50) PRIMARY KEY,
  tenant_id            varchar(50) NOT NULL,
  kek_id               varchar(64) NOT NULL,
  kek_version          int         NOT NULL DEFAULT 1,
  algorithm            varchar(32) NOT NULL DEFAULT 'AES-256-GCM',
  status               varchar(16) NOT NULL DEFAULT 'ACTIVE',
  created_by           varchar(64),
  rotated_from_version int,
  remark               text,
  del_flag             int2        NOT NULL DEFAULT 0,
  create_time          timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_time          timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_shared_kek ON sec_shared_kek(tenant_id, kek_id, kek_version) WHERE del_flag = 0;
CREATE INDEX idx_sec_shared_kek_tenant ON sec_shared_kek(tenant_id, status);

-- 用户密钥包：同一把共享 KEK 用每个成员公钥 RSA-OAEP 加密后的密文
CREATE TABLE sec_kek_envelope (
  id              varchar(50)  PRIMARY KEY,
  tenant_id       varchar(50)  NOT NULL,
  kek_id          varchar(64)  NOT NULL,
  kek_version     int          NOT NULL,
  user_id         varchar(50)  NOT NULL,
  algorithm       varchar(32)  NOT NULL DEFAULT 'RSA-OAEP-SHA256',
  envelope        text         NOT NULL,
  key_fingerprint varchar(128),
  status          varchar(16)  NOT NULL DEFAULT 'ACTIVE',
  granted_by      varchar(64),
  revoked_by      varchar(64),
  revoked_time    timestamp(6),
  del_flag        int2         NOT NULL DEFAULT 0,
  create_time     timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_time     timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_kek_envelope
  ON sec_kek_envelope(tenant_id, kek_id, kek_version, user_id) WHERE del_flag = 0;
CREATE INDEX idx_sec_kek_envelope_user ON sec_kek_envelope(tenant_id, user_id, status);
CREATE INDEX idx_sec_kek_envelope_kek ON sec_kek_envelope(tenant_id, kek_id, kek_version, status);

-- 用户私钥备份：口令派生的对称密钥加密后的密文，服务端无法解开
CREATE TABLE sec_user_key_backup (
  id            varchar(50)  PRIMARY KEY,
  tenant_id     varchar(50)  NOT NULL,
  user_id       varchar(50)  NOT NULL,
  key_version   int          NOT NULL DEFAULT 1,
  kdf           varchar(32)  NOT NULL DEFAULT 'PBKDF2-HMAC-SHA256',
  iterations    int          NOT NULL DEFAULT 200000,
  salt          varchar(64),
  blob          text         NOT NULL,
  status        varchar(16)  NOT NULL DEFAULT 'ACTIVE',
  del_flag      int2         NOT NULL DEFAULT 0,
  create_time   timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_time   timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_user_key_backup ON sec_user_key_backup(tenant_id, user_id) WHERE del_flag = 0;

-- 文件侧：共享 KEK 归属（key_mode = 'SHARED_KEK'）
ALTER TABLE sec_file ADD COLUMN shared_kek_id varchar(64);
ALTER TABLE sec_file ADD COLUMN shared_kek_version int;
CREATE INDEX idx_sec_file_shared_kek ON sec_file(shared_kek_id, shared_kek_version);

COMMENT ON COLUMN sec_file.key_mode IS 'SERVER_MANAGED / CLIENT_MANAGED / SHARED_KEK';
COMMENT ON TABLE sec_kek_envelope IS '每个成员一份，内容是用其用户公钥加密的共享 KEK；服务端无法解开';
COMMENT ON TABLE sec_user_key_backup IS '用户私钥的口令加密备份，服务端无法解开';
