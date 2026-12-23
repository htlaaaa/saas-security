package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

/**
 * 用户长期身份公钥（模式二）。
 *
 * <p>只保存公钥与指纹；私钥只在客户端本地，以 DPAPI 密文落盘，永不上传。</p>
 */
@Data
@TableName("sec_user_key")
public class SecUserKey {
    private String id;
    private String tenantId;
    private String userId;
    private String algorithm;
    private String publicKey;
    private String fingerprint;
    private Integer keyVersion;
    /** ACTIVE / ROTATED */
    private String status;
    private Integer delFlag;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
