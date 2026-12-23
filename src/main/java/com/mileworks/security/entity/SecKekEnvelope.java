package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

/**
 * 用户密钥包：用该用户公钥加密后的共享 KEK。
 *
 * <p>同一版本 KEK 会为每个获授权成员各存一份密文，服务端没有任何私钥，
 * 因此无法从密钥包还原 KEK。</p>
 */
@Data
@TableName("sec_kek_envelope")
public class SecKekEnvelope {
    private String id;
    private String tenantId;
    private String kekId;
    private Integer kekVersion;
    private String userId;
    private String algorithm;
    private String envelope;
    private String keyFingerprint;
    /** ACTIVE / REVOKED */
    private String status;
    private String grantedBy;
    private String revokedBy;
    private LocalDateTime revokedTime;
    private Integer delFlag;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
