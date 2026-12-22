package com.mileworks.security.kms;

/** 密钥服务接口：语义复用自 plm-crypt，扩展租户 KEK */
public interface KeyService {

    /** 为指定租户生成一把新 DEK，返回明文 DEK 与包装后的 wrapped DEK */
    Wrapped newDek(String tenantId);

    /** 解包 DEK（明文仅在内存返回，调用方负责清零） */
    byte[] unwrap(String tenantId, String wrappedDek);

    /** 重包装 DEK（密钥轮换用） */
    String rewrap(String tenantId, String wrappedDek);

    /**
     * 用租户 KEK 包装调用方提供的 DEK（客户端本地加密上传时使用）。
     * DEK 只在内存中出现，返回值为 KMS 密文。
     */
    String wrap(String tenantId, byte[] dek);

    /** 确保租户 KEK 存在 */
    void ensureTenantKey(String tenantId);

    /** 轮换租户 KEK，返回新版本 */
    int rotate(String tenantId);

    /** 当前 KEK 版本 */
    int currentVersion(String tenantId);

    /** 后端标识（仅用于健康检查展示，不含凭证） */
    String backend();

    /** 健康检查 */
    boolean healthy();

    /** DEK 包装结果 */
    record Wrapped(byte[] dek, String wrappedDek) {}
}
