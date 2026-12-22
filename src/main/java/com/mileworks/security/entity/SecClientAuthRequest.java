package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

/**
 * 服务端 → 客户端 的反向解密授权申请。
 *
 * <p>{@code serverPubKey} 是本次请求一次性 RSA 公钥（可持久化）；
 * 私钥只存在于服务端内存，请求结束即丢弃。
 * {@code dekCipher} 是客户端用该公钥包裹的「本次授权 DEK」，解密完成后立即清空。</p>
 */
@Data
@TableName("sec_client_auth_request")
public class SecClientAuthRequest {
    private String id;
    private String tenantId;
    private String requestId;
    private String fileId;
    private String deviceId;
    private String kekId;
    private Integer kekVersion;
    /** PREVIEW / DOWNLOAD / EXPORT */
    private String opType;
    private String requester;
    private String reason;
    /** PENDING / APPROVED / REJECTED / EXPIRED / FAILED */
    private String status;
    private String serverPubKey;
    private String dekCipher;
    private Boolean autoApproved;
    private String decidedBy;
    private LocalDateTime decidedTime;
    private LocalDateTime expireTime;
    private String errorCode;
    private String errorMessage;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
