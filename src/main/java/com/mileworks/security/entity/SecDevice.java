package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@TableName("sec_device")
public class SecDevice {
    private String id;
    private String tenantId;
    private String userId;
    private String fingerprint;
    private String publicKey;
    private String deviceName;
    private String osInfo;
    private String appVersion;
    private String status;
    private String approvedBy;
    private LocalDateTime approvedTime;
    private String disabledReason;
    private LocalDateTime lastSeenTime;
    private String lastIp;
    private Integer delFlag;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
