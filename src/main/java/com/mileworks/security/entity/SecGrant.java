package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@TableName("sec_grant")
public class SecGrant {
    private String id;
    private String tenantId;
    private String grantId;
    private String requestId;
    private String fileId;
    private String userId;
    private String deviceId;
    private String sessionId;
    private String clientPubkey;
    private String nonce;
    private Long reqTs;
    private String status;
    private LocalDateTime expireTime;
    private LocalDateTime usedTime;
    private LocalDateTime createTime;
}
