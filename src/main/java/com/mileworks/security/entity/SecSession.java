package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@TableName("sec_session")
public class SecSession {
    private String id;
    private String tenantId;
    private String sessionId;
    private String tokenHash;
    private String userId;
    private String deviceId;
    private String clientIp;
    private String userAgent;
    private String status;
    private LocalDateTime expireTime;
    private LocalDateTime lastActiveTime;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
