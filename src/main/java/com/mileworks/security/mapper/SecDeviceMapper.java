package com.mileworks.security.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.mileworks.security.entity.SecDevice;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.List;
import java.util.Map;

@Mapper
public interface SecDeviceMapper extends BaseMapper<SecDevice> {

    /** 仅返回管理台展示字段。设备已注册不代表它持有当前版本的企业密钥包。 */
    @Select("""
            SELECT d.id AS "deviceId", d.tenant_id AS "tenantCode", d.user_id AS "userId",
                   d.device_name AS "deviceName", d.app_version AS "appVersion", d.os_info AS "osInfo",
                   d.status, d.fingerprint, d.create_time AS "createTime", d.last_seen_time AS "lastSeenTime",
                   COALESCE(t.name, d.tenant_id) AS "tenantName", u.username,
                   CASE WHEN d.status <> 'ACTIVE' OR u.status IS DISTINCT FROM 'ACTIVE'
                              OR t.status IS DISTINCT FROM 'ACTIVE' THEN 'UNAVAILABLE'
                        WHEN k.id IS NULL THEN 'NOT_CONFIGURED'
                        WHEN q.status = 'APPROVED' AND e.id IS NULL THEN 'MISSING_PACKAGE'
                        ELSE COALESCE(q.status, 'NEW') END AS "teamStatus"
              FROM sec_device d
              LEFT JOIN sec_tenant t ON t.tenant_code=d.tenant_id AND t.del_flag=0
              LEFT JOIN sec_user u ON u.tenant_id=d.tenant_id AND u.id=d.user_id AND u.del_flag=0
              LEFT JOIN sec_team_device q ON q.tenant_id=d.tenant_id AND q.device_id=d.id AND q.user_id=d.user_id
              LEFT JOIN sec_shared_kek k ON k.tenant_id=d.tenant_id AND k.status='ACTIVE' AND k.del_flag=0
              LEFT JOIN sec_kek_envelope e ON e.tenant_id=d.tenant_id AND e.user_id=d.user_id
                    AND e.key_fingerprint=q.fingerprint AND e.kek_id=k.kek_id AND e.kek_version=k.kek_version
                    AND e.status='ACTIVE' AND e.del_flag=0
             WHERE d.del_flag=0 AND (#{tenant}='' OR d.tenant_id=#{tenant})
             ORDER BY (q.status='PENDING') DESC NULLS LAST, d.create_time DESC, d.id
             LIMIT 500
            """)
    List<Map<String, Object>> consoleDevices(@Param("tenant") String tenant);
}
