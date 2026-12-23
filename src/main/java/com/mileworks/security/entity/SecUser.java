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
    @com.fasterxml.jackson.annotation.JsonIgnore
    @lombok.ToString.Exclude
    private String passwordHash;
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
