package com.mileworks.security.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.mileworks.security.entity.SecSession;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

@Mapper
public interface SecSessionMapper extends BaseMapper<SecSession> {
    String ACTIVE = """
            FROM sec_session s
            JOIN sec_tenant t ON t.tenant_code=s.tenant_id AND t.status='ACTIVE' AND t.del_flag=0
            JOIN sec_user u ON u.id=s.user_id AND u.tenant_id=s.tenant_id AND u.status='ACTIVE' AND u.del_flag=0
            JOIN sec_device d ON d.id=s.device_id AND d.tenant_id=s.tenant_id AND d.user_id=s.user_id
                AND d.status='ACTIVE' AND d.del_flag=0
            WHERE s.status='ACTIVE' AND s.expire_time > CURRENT_TIMESTAMP
            """;

    @Select("SELECT s.* " + ACTIVE + " AND s.token_hash=#{hash}")
    SecSession activeSession(@Param("hash") String hash);

    @Select("SELECT EXISTS (SELECT 1 " + ACTIVE
            + " AND s.tenant_id=#{tenant} AND s.device_id=#{device} AND s.session_id=#{session})")
    boolean activeChannel(@Param("tenant") String tenant, @Param("device") String device, @Param("session") String session);

    @Update("""
            UPDATE sec_session SET status='REVOKED', update_time=CURRENT_TIMESTAMP
            WHERE tenant_id=#{tenant} AND user_id=#{user} AND status='ACTIVE'
            """)
    int revokeMember(@Param("tenant") String tenant, @Param("user") String user);
}
