package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@TableName("sec_tenant")
public class SecTenant {
    private String id;
    private String tenantCode;
    private String name;
    private String plmTenantId;
    private String status;
    private String grantMode;
    /** 租户级密钥托管模式：SERVER_MANAGED / CLIENT_MANAGED */
    private String keyMode;
    private Integer maxDevices;
    private String contactEmail;
    private String remark;
    private Integer delFlag;
    private String createBy;
    private LocalDateTime createTime;
    private String updateBy;
    private LocalDateTime updateTime;
}
