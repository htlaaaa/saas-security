-- V5：审计支持平台级事件（登录、设置、依赖测试等没有租户归属）
-- 只放宽 tenant_id 约束，不修改任何历史记录；查询仍按 tenant_id 过滤。
ALTER TABLE sec_audit_log ALTER COLUMN tenant_id DROP NOT NULL;
