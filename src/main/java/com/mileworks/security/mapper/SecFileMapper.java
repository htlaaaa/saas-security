package com.mileworks.security.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.mileworks.security.entity.SecFile;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;
import java.util.List;

@Mapper
public interface SecFileMapper extends BaseMapper<SecFile> {
    // 有个人授权时以个人记录为准，包括已撤销、已过期和显式禁止。
    String VISIBLE = """
            FROM sec_file f
            JOIN sec_user u ON u.id=#{user} AND u.tenant_id=f.tenant_id AND u.del_flag=0 AND u.status='ACTIVE'
            LEFT JOIN sec_file_authorization a ON a.tenant_id=f.tenant_id AND a.file_id=f.file_id
                AND a.user_id=u.id AND a.del_flag=0
            WHERE f.tenant_id=#{tenant} AND f.status='ACTIVE' AND f.del_flag=0
              AND (CAST(#{project} AS varchar) IS NULL OR f.project_id=#{project})
              AND ((a.id IS NULL AND f.tenant_shared AND u.password_hash IS NOT NULL)
                OR (a.status='ACTIVE' AND (a.can_download OR a.can_decrypt)
                  AND (a.effective_from IS NULL OR a.effective_from<=CURRENT_TIMESTAMP)
                  AND (a.effective_to IS NULL OR a.effective_to>CURRENT_TIMESTAMP)))
            """;

    @Select("SELECT f.* " + VISIBLE + " ORDER BY f.create_time DESC, f.id DESC LIMIT #{limit} OFFSET #{offset}")
    List<SecFile> visibleFiles(@Param("tenant") String tenant, @Param("user") String user,
                               @Param("project") String project, @Param("limit") long limit, @Param("offset") long offset);

    @Select("SELECT count(*) " + VISIBLE)
    long visibleCount(@Param("tenant") String tenant, @Param("user") String user, @Param("project") String project);

    @Select("""
            SELECT EXISTS (SELECT 1 FROM sec_user WHERE id=#{user} AND tenant_id=#{tenant}
                    AND status='ACTIVE' AND del_flag=0 AND password_hash IS NOT NULL)
            """)
    boolean verifiedMember(@Param("tenant") String tenant, @Param("user") String user);

    @Update("""
            UPDATE sec_file SET tenant_shared=#{shared}, update_time=CURRENT_TIMESTAMP
            WHERE tenant_id=#{tenant} AND file_id=#{file} AND uploader_id=#{user} AND status='ACTIVE' AND del_flag=0
            """)
    int setShared(@Param("tenant") String tenant, @Param("file") String file,
                  @Param("user") String user, @Param("shared") boolean shared);

}
