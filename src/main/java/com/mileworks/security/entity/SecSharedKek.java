package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

/**
 * 企业共享 KEK 元数据（模式二）。
 *
 * <p>KEK 只在客户端生成与使用，服务端只记录编号、版本、状态等描述信息。</p>
 */
@Data
@TableName("sec_shared_kek")
public class SecSharedKek {
    private String id;
    private String tenantId;
    private String kekId;
    private Integer kekVersion;
    private String algorithm;
    /** ACTIVE / RETIRED */
    private String status;
    private String createdBy;
    private Integer rotatedFromVersion;
    private String remark;
    private Integer delFlag;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
