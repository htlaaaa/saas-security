package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

/**
 * 用户私钥备份（口令加密），用于换电脑后恢复解密能力。
 *
 * <p>blob 由 PBKDF2 派生密钥 + AES-256-GCM 加密，服务端无法解开；
 * 解锁口令不得使用平台可重置的登录密码。</p>
 */
@Data
@TableName("sec_user_key_backup")
public class SecUserKeyBackup {
    private String id;
    private String tenantId;
    private String userId;
    private Integer keyVersion;
    private String kdf;
    private Integer iterations;
    private String salt;
    private String blob;
    /** ACTIVE / DELETED */
    private String status;
    private Integer delFlag;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
