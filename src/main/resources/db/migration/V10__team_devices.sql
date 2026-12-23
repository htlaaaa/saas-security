-- 原有成员密钥包按原指纹保留，同一账号的其他电脑使用独立密钥包。
CREATE TABLE sec_team_device (
    tenant_id varchar(50) NOT NULL,
    user_id varchar(50) NOT NULL,
    device_id varchar(50) NOT NULL,
    request_id varchar(64) NOT NULL UNIQUE,
    public_key text NOT NULL,
    fingerprint varchar(128) NOT NULL,
    status varchar(16) NOT NULL CHECK (status IN ('PENDING','APPROVED','REJECTED','REVOKED')),
    requested_at timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
    decided_by varchar(50),
    decided_at timestamp,
    PRIMARY KEY (tenant_id, device_id)
);
CREATE INDEX idx_team_pending ON sec_team_device(tenant_id,status,user_id);
CREATE UNIQUE INDEX uk_team_active_key ON sec_shared_kek(tenant_id)
    WHERE del_flag=0 AND status='ACTIVE';
CREATE UNIQUE INDEX uk_member_device_envelope
    ON sec_kek_envelope(tenant_id,kek_id,kek_version,user_id,key_fingerprint)
    WHERE del_flag=0;
DROP INDEX uk_sec_kek_envelope;
