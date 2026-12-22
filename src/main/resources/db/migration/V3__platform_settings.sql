-- 平台级运行设置（键值表）
-- 只保存可公开的运行参数，不保存任何密钥材料或凭据。
CREATE TABLE sec_setting (
  id          varchar(50)  PRIMARY KEY,
  s_key       varchar(64)  NOT NULL,
  s_value     text,
  create_by   varchar(50),
  create_time timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  update_by   varchar(50),
  update_time timestamp(6)
);
CREATE UNIQUE INDEX uk_sec_setting_key ON sec_setting(s_key);
