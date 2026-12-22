-- sec_session 增加 update_time（会话状态变更时间）
ALTER TABLE sec_session ADD COLUMN IF NOT EXISTS update_time timestamp(6);
