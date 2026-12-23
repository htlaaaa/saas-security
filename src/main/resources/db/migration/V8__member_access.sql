-- 存量文件继续按原授权访问。旧账号由管理员设置密码后才能登录。
ALTER TABLE sec_user ADD COLUMN password_hash varchar(255);
ALTER TABLE sec_file ADD COLUMN tenant_shared boolean NOT NULL DEFAULT false;
CREATE INDEX idx_sec_file_shared ON sec_file(tenant_id, create_time DESC)
    WHERE tenant_shared AND del_flag = 0;
