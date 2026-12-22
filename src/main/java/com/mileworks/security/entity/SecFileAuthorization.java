package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@TableName("sec_file_authorization")
public class SecFileAuthorization {
    private String id;
    private String tenantId;
    private String fileId;
    private String userId;
    private Boolean canDownload;
    private Boolean canDecrypt;
    private String status;
    private String grantMode;
    private LocalDateTime effectiveFrom;
    private LocalDateTime effectiveTo;
    private String revokedBy;
    private LocalDateTime revokedTime;
    private String revokeReason;
    private String source;
    private Integer delFlag;
    private String createBy;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
