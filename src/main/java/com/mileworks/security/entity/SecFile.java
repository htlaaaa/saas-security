package com.mileworks.security.entity;

import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@TableName("sec_file")
public class SecFile {
    private String id;
    private String tenantId;
    private String fileId;
    private String plmFileId;
    private String plmInstanceId;
    private String fileName;
    private Integer fileVersion;
    private String mimeType;
    private Long plainSize;
    private String plainSha256;
    private Long cipherSize;
    private String objectKey;
    private String bucket;
    private Integer formatVersion;
    private String algorithm;
    private Integer chunkSize;
    private Integer chunkCount;
    private String kekId;
    private String keyName;
    private Integer keyVersion;
    private String wrappedDek;
    /** SERVER_MANAGED / CLIENT_MANAGED / SHARED_KEK：文件创建时确定，解密路径必须与之一致 */
    private String keyMode;
    private Boolean tenantShared;
    private String clientKekId;
    private Integer clientKekVersion;
    /** 模式二：企业共享 KEK 归属（wrappedDek 由该版本 KEK 包装） */
    private String sharedKekId;
    private Integer sharedKekVersion;
    private Integer encryptionVersion;
    private String projectId;
    private String uploaderId;
    private String securityLevel;
    private String status;
    private Integer delFlag;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
}
