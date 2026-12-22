package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@TableName("sec_user")
public class SecUser {
    private String id;
    private String tenantId;
    private String plmUserId;
    private String username;
    private String displayName;
    private String email;
    private String role;
    private String status;
    private LocalDateTime lastLoginTime;
    private Integer delFlag;
    private String createBy;
    private LocalDateTime createTime;
    private String updateBy;
    private LocalDateTime updateTime;
}
