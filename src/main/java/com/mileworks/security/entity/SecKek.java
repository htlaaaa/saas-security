package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@TableName("sec_kek")
public class SecKek {
    private String id;
    private String tenantId;
    private String keyName;
    private String mount;
    private String algorithm;
    private Integer keyVersion;
    private String status;
    private LocalDateTime lastRotateTime;
    private Integer rotateCount;
    private Integer delFlag;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
