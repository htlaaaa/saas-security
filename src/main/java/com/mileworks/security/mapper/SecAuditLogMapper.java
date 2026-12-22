package com.mileworks.security.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.mileworks.security.entity.SecAuditLog;
import org.apache.ibatis.annotations.Mapper;

@Mapper
public interface SecAuditLogMapper extends BaseMapper<SecAuditLog> {
}
