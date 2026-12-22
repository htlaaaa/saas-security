package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@TableName("sec_decrypt_request")
public class SecDecryptRequest {
    private String id;
    private String tenantId;
    private String requestNo;
    private String fileId;
    private String userId;
    private String deviceId;
    private String grantMode;
    private String status;
    private String reason;
    private String approverId;
    private LocalDateTime approveTime;
    private String approveComment;
    private String rejectReason;
    private LocalDateTime expireTime;
    private Integer delFlag;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
