-- V4：文件业务版本字段（V1 产品化）
-- 只为文件增加可展示的业务版本，不改变 TRD1 容器与任何密钥字段；
-- 已有数据默认版本 1，历史文件无需迁移。
ALTER TABLE sec_file ADD COLUMN IF NOT EXISTS file_version int NOT NULL DEFAULT 1;

COMMENT ON COLUMN sec_file.file_version IS '文件业务版本，上传时的版本号，默认 1';
