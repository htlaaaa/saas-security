package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@TableName("sec_audit_log")
public class SecAuditLog {
    private String id;
    private String tenantId;
    private String operation;
    private String result;
    private String userId;
    private String username;
    private String deviceId;
    private String deviceName;
    private String fileId;
    private String fileName;
    private String projectId;
    private String requestId;
    private String grantId;
    private String clientIp;
    private String userAgent;
    private String appVersion;
    private String errorCode;
    private String errorMessage;
    private String detail;
    private LocalDateTime createTime;
}
