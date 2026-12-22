-- V7：密钥托管模式上移到租户级
--
-- 原则：租户决定模式，模式决定执行端，执行端决定密钥使用权限。
-- 文件只记录实际加密模式，普通用户单次上传不得切换。
--
-- SERVER_MANAGED：平台托管 KEK（OpenBao），服务端加密/解密，客户端不参与
-- CLIENT_MANAGED：客户自管 KEK（Security Client），客户端加密上传，服务端明文访问需客户端授权

ALTER TABLE sec_tenant ADD COLUMN key_mode varchar(20) NOT NULL DEFAULT 'SERVER_MANAGED';

COMMENT ON COLUMN sec_tenant.key_mode IS
  'SERVER_MANAGED / CLIENT_MANAGED；租户级唯一密钥托管模式，文件继承实际加密模式';

CREATE INDEX idx_sec_tenant_key_mode ON sec_tenant(key_mode);
