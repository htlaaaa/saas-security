package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

/**
 * 客户端 KEK 元数据。
 *
 * <p>只记录客户端密钥的描述信息，**任何字段都不允许存放 KEK 材料**。
 * KEK 本体只存在于客户端本地安全存储（DPAPI）。</p>
 */
@Data
@TableName("sec_client_kek")
public class SecClientKek {
    private String id;
    private String tenantId;
    private String deviceId;
    private String kekId;
    private Integer kekVersion;
    private String algorithm;
    /** ACTIVE / DISABLED / RETIRED */
    private String status;
    private Integer rotatedFromVersion;
    private LocalDateTime lastUsedTime;
    private String remark;
    private Integer delFlag;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
