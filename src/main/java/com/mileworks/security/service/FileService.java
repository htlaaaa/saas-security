package com.mileworks.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.Ids;
import com.mileworks.security.crypto.CryptoService;
import com.mileworks.security.entity.*;
import com.mileworks.security.mapper.*;
import com.mileworks.security.storage.ObjectStore;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.InputStream;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

@Slf4j
@Service
public class FileService {

    private final SecFileMapper fileMapper;
    private final SecFileAuthorizationMapper authzMapper;
    private final com.mileworks.security.mapper.SecKekMapper kekMapper;
    private final CryptoService crypto;
    private final ObjectStore store;
    private final com.mileworks.security.config.SecurityProperties props;

    public FileService(SecFileMapper fileMapper, SecFileAuthorizationMapper authzMapper,
                       CryptoService crypto, ObjectStore store,
                       com.mileworks.security.mapper.SecKekMapper kekMapper,
                       com.mileworks.security.config.SecurityProperties props) {
        this.fileMapper = fileMapper;
        this.authzMapper = authzMapper;
        this.kekMapper = kekMapper;
        this.crypto = crypto;
        this.store = store;
        this.props = props;
    }

    /** 上传并加密：明文流经服务端，正式对象一定是 TRD1 */
    @Transactional
    public SecFile upload(String tenantId, String fileId, String fileName, String plmFileId,
                          String plmInstanceId, String projectId, String uploaderId,
                          String securityLevel, InputStream plainIn, long declaredSize) {
        SecFile existing = fileMapper.selectOne(new LambdaQueryWrapper<SecFile>()
                .eq(SecFile::getTenantId, tenantId).eq(SecFile::getFileId, fileId)
                .eq(SecFile::getDelFlag, 0));
        if (existing != null) throw Errors.biz(Errors.CONFLICT, "文件 ID 已存在");

        CryptoService.EncryptResult r = crypto.encryptAndStore(
                tenantId, fileId, fileName, projectId, uploaderId,
                plainIn, declaredSize, securityLevel);

        SecFile f = insertRecord(tenantId, fileId, fileName, plmFileId, plmInstanceId,
                projectId, uploaderId, securityLevel, r);


        // 上传者默认获得完整授权
        grant(uploaderId, tenantId, fileId, true, true, "AUTO", "UPLOAD");

        log.info("文件已加密入库: fileId={}, tenant={}, cipher={}B, chunks={}",
                fileId, tenantId, r.cipherSize(), r.chunkCount());
        return f;
    }

    /**
     * 接收客户端本地加密的 TRD1 容器（第三阶段通道）。
     *
     * <p>明文从未到达服务端；DEK 由客户端生成，经传输密钥加密后送交（不是明文），
     * 服务端解出后立即用租户 KEK 重新包装，只保存 KMS 密文。</p>
     */
    @Transactional
    public SecFile uploadCipher(String tenantId, String fileId, String fileName, String plmFileId,
                                String plmInstanceId, String projectId, String uploaderId,
                                String securityLevel, byte[] dek, java.nio.file.Path cipherPath) {
        SecFile existing = fileMapper.selectOne(new LambdaQueryWrapper<SecFile>()
                .eq(SecFile::getTenantId, tenantId).eq(SecFile::getFileId, fileId)
                .eq(SecFile::getDelFlag, 0));
        if (existing != null) throw Errors.biz(Errors.CONFLICT, "文件 ID 已存在");

        CryptoService.EncryptResult r = crypto.storeCipher(
                tenantId, fileId, fileName, projectId, uploaderId, dek, cipherPath);
        SecFile f = insertRecord(tenantId, fileId, fileName, plmFileId, plmInstanceId,
                projectId, uploaderId, securityLevel, r);
        grant(uploaderId, tenantId, fileId, true, true, "AUTO", "UPLOAD");
        log.info("客户端密文已入库: fileId={}, tenant={}, cipher={}B", fileId, tenantId, r.cipherSize());
        return f;
    }

    /**
     * 客户端托管模式上传：客户端用自己的 KEK 包装 DEK，服务端只保存 Wrapped DEK。
     *
     * <p>服务端全程不接触 DEK，也不使用 OpenBao；{@code wrappedDek} 对服务端不可解。</p>
     */
    @Transactional
    public SecFile uploadClientManagedCipher(String tenantId, String fileId, String fileName,
                                             String plmFileId, String plmInstanceId, String projectId,
                                             String uploaderId, String securityLevel,
                                             String clientKekId, int clientKekVersion,
                                             String wrappedDek, java.nio.file.Path cipherPath) {
        SecFile existing = fileMapper.selectOne(new LambdaQueryWrapper<SecFile>()
                .eq(SecFile::getTenantId, tenantId).eq(SecFile::getFileId, fileId)
                .eq(SecFile::getDelFlag, 0));
        if (existing != null) throw Errors.biz(Errors.CONFLICT, "文件 ID 已存在");

        CryptoService.EncryptResult r = crypto.storeClientManagedCipher(
                tenantId, fileId, fileName, clientKekId, clientKekVersion, wrappedDek, cipherPath);
        SecFile f = insertRecord(tenantId, fileId, fileName, plmFileId, plmInstanceId,
                projectId, uploaderId, securityLevel, r, "CLIENT_MANAGED",
                clientKekId, clientKekVersion);
        grant(uploaderId, tenantId, fileId, true, true, "AUTO", "UPLOAD");
        log.info("客户端托管文件已入库: fileId={}, tenant={}, kek={}v{}", fileId, tenantId,
                clientKekId, clientKekVersion);
        return f;
    }

    /**
     * 模式二上传：客户端用企业共享 KEK 包装 DEK，服务端只保存 Wrapped DEK。
     *
     * <p>共享 KEK 由成员的密钥包在本地解封，服务端既无 KEK 也无任何成员私钥。</p>
     */
    @Transactional
    public SecFile uploadSharedKekCipher(String tenantId, String fileId, String fileName,
                                         String plmFileId, String plmInstanceId, String projectId,
                                         String uploaderId, String securityLevel,
                                         String sharedKekId, int sharedKekVersion,
                                         String wrappedDek, java.nio.file.Path cipherPath) {
        SecFile existing = fileMapper.selectOne(new LambdaQueryWrapper<SecFile>()
                .eq(SecFile::getTenantId, tenantId).eq(SecFile::getFileId, fileId)
                .eq(SecFile::getDelFlag, 0));
        if (existing != null) throw Errors.biz(Errors.CONFLICT, "文件 ID 已存在");

        CryptoService.EncryptResult r = crypto.storeSharedKekCipher(
                tenantId, fileId, fileName, sharedKekId, sharedKekVersion, wrappedDek, cipherPath);
        SecFile f = insertRecord(tenantId, fileId, fileName, plmFileId, plmInstanceId,
                projectId, uploaderId, securityLevel, r, "SHARED_KEK", null, null,
                sharedKekId, sharedKekVersion);
        grant(uploaderId, tenantId, fileId, true, true, "AUTO", "UPLOAD");
        log.info("企业共享密钥文件已入库: fileId={}, tenant={}, kek={}v{}", fileId, tenantId,
                sharedKekId, sharedKekVersion);
        return f;
    }

    /** 统一入库：服务端加密上传与客户端密文上传共用 */
    private SecFile insertRecord(String tenantId, String fileId, String fileName,
                                 String plmFileId, String plmInstanceId, String projectId,
                                 String uploaderId, String securityLevel,
                                 CryptoService.EncryptResult r) {
        return insertRecord(tenantId, fileId, fileName, plmFileId, plmInstanceId, projectId,
                uploaderId, securityLevel, r, "SERVER_MANAGED", null, null, null, null);
    }

    private SecFile insertRecord(String tenantId, String fileId, String fileName,
                                 String plmFileId, String plmInstanceId, String projectId,
                                 String uploaderId, String securityLevel,
                                 CryptoService.EncryptResult r, String keyMode,
                                 String clientKekId, Integer clientKekVersion) {
        return insertRecord(tenantId, fileId, fileName, plmFileId, plmInstanceId, projectId,
                uploaderId, securityLevel, r, keyMode, clientKekId, clientKekVersion, null, null);
    }

    private SecFile insertRecord(String tenantId, String fileId, String fileName,
                                 String plmFileId, String plmInstanceId, String projectId,
                                 String uploaderId, String securityLevel,
                                 CryptoService.EncryptResult r, String keyMode,
                                 String clientKekId, Integer clientKekVersion,
                                 String sharedKekId, Integer sharedKekVersion) {
        SecFile f = new SecFile();
        f.setId(Ids.next("f"));
        f.setTenantId(tenantId);
        f.setFileId(fileId);
        f.setPlmFileId(plmFileId);
        f.setPlmInstanceId(plmInstanceId);
        f.setFileName(fileName);
        f.setFileVersion(1);
        f.setPlainSize(r.plainSize());
        f.setPlainSha256(r.plainSha256());
        f.setCipherSize(r.cipherSize());
        f.setObjectKey(r.objectKey());
        f.setBucket(props.getStorage().getBucket() == null ? "local" : props.getStorage().getBucket());
        f.setFormatVersion(1);
        f.setAlgorithm("AES-256-GCM");
        f.setChunkSize(r.chunkSize());
        f.setChunkCount(r.chunkCount());
        SecKek kek = null;
        if ("SERVER_MANAGED".equals(keyMode)) {
            kek = kekMapper.selectOne(new LambdaQueryWrapper<SecKek>()
                    .eq(SecKek::getTenantId, tenantId).eq(SecKek::getDelFlag, 0));
        }
        f.setKekId(kek == null ? "" : kek.getId());
        f.setKeyName(r.keyName());
        f.setKeyVersion(r.keyVersion());
        f.setWrappedDek(r.wrappedDek());
        f.setKeyMode(keyMode);
        // 仅对新建的企业文件设置默认范围，保留历史文件、业务系统关联文件的原有授权。
        boolean standalone = plmFileId == null && plmInstanceId == null;
        f.setTenantShared(standalone && (TenantService.SERVER_MANAGED.equals(keyMode)
                || TenantService.SHARED_KEK.equals(keyMode)));
        f.setClientKekId(clientKekId);
        f.setClientKekVersion(clientKekVersion);
        f.setSharedKekId(sharedKekId);
        f.setSharedKekVersion(sharedKekVersion);
        f.setEncryptionVersion(1);
        f.setProjectId(projectId);
        f.setUploaderId(uploaderId);
        f.setSecurityLevel(securityLevel == null ? "NORMAL" : securityLevel);
        f.setStatus("ACTIVE");
        f.setDelFlag(0);
        f.setCreateTime(LocalDateTime.now());
        fileMapper.insert(f);
        return f;
    }

    /** 授予权限 */
    public void grant(String userId, String tenantId, String fileId,
                      boolean canDownload, boolean canDecrypt, String grantMode, String source) {
        SecFileAuthorization a = authzMapper.selectOne(new LambdaQueryWrapper<SecFileAuthorization>()
                .eq(SecFileAuthorization::getTenantId, tenantId)
                .eq(SecFileAuthorization::getFileId, fileId)
                .eq(SecFileAuthorization::getUserId, userId)
                .eq(SecFileAuthorization::getDelFlag, 0));
        boolean isNew = (a == null);
        if (isNew) {
            a = new SecFileAuthorization();
            a.setId(Ids.next("authz"));
            a.setTenantId(tenantId);
            a.setFileId(fileId);
            a.setUserId(userId);
            a.setSource(source == null ? "MANUAL" : source);
            a.setCreateTime(LocalDateTime.now());
        }
        a.setCanDownload(canDownload);
        a.setCanDecrypt(canDecrypt);
        a.setGrantMode(grantMode == null ? "AUTO" : grantMode);
        a.setStatus("ACTIVE");
        a.setRevokedBy(null);
        a.setRevokedTime(null);
        a.setRevokeReason(null);
        a.setUpdateTime(LocalDateTime.now());
        if (isNew) authzMapper.insert(a);
        else authzMapper.updateById(a);
    }

    public SecFile require(String tenantId, String fileId) {
        SecFile f = fileMapper.selectOne(new LambdaQueryWrapper<SecFile>()
                .eq(SecFile::getTenantId, tenantId).eq(SecFile::getFileId, fileId)
                .eq(SecFile::getDelFlag, 0).eq(SecFile::getStatus, "ACTIVE"));
        if (f == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "文件不存在");
        return f;
    }

    /** 校验下载/解密权限（租户 + 用户 + 授权记录） */
    public SecFileAuthorization requireAuthz(String tenantId, String fileId, String userId, boolean decrypt) {
        return checkAccess(require(tenantId, fileId), userId, decrypt, false);
    }

    /** 只有团队密钥模式允许按企业共享读取密文及包装后的文件密钥。调用方还须核验版本密钥包。 */
    public SecFile requireClientRead(String tenant, String fileId, String user, boolean decrypt) {
        SecFile file = require(tenant, fileId);
        checkAccess(file, user, decrypt, "SHARED_KEK".equals(file.getKeyMode()));
        return file;
    }

    /** 校验成员查看文件或请求明文的权限。 */
    public SecFile requireMemberRead(String tenant, String fileId, String user, boolean decrypt) {
        SecFile f = require(tenant, fileId);
        checkAccess(f, user, decrypt, true);
        return f;
    }

    public void share(String tenant, String fileId, String user, boolean shared) {
        SecFile file = require(tenant, fileId);
        if (!user.equals(file.getUploaderId()) || !fileMapper.verifiedMember(tenant, user)) {
            throw Errors.biz(Errors.NO_PERMISSION, "仅已验证的上传者可管理企业共享");
        }
        if (shared) checkAccess(file, user, true, false);
        if (fileMapper.setShared(tenant, fileId, user, shared) != 1) {
            throw Errors.biz(Errors.CONFLICT, "文件状态已变化，请刷新列表");
        }
    }

    public Map<String, Object> listForMember(String tenant, String user, long page, long size, String project) {
        long limit = Math.max(1, Math.min(200, size));
        String filter = project == null || project.isBlank() ? null : project;
        long total = fileMapper.visibleCount(tenant, user, filter);
        long offset = Math.max(0, Math.min(page, total + 1) - 1) * limit;
        return Map.of("total", total, "records", fileMapper.visibleFiles(tenant, user, filter, limit, offset));
    }

    private SecFileAuthorization checkAccess(SecFile f, String userId, boolean decrypt, boolean memberRead) {
        String tenantId = f.getTenantId();
        String fileId = f.getFileId();
        SecFileAuthorization a = authzMapper.selectOne(new LambdaQueryWrapper<SecFileAuthorization>()
                .eq(SecFileAuthorization::getTenantId, tenantId)
                .eq(SecFileAuthorization::getFileId, fileId)
                .eq(SecFileAuthorization::getUserId, userId)
                .eq(SecFileAuthorization::getDelFlag, 0));
        if (a == null && memberRead && Boolean.TRUE.equals(f.getTenantShared())
                && fileMapper.verifiedMember(tenantId, userId)) return null;
        if (a == null || !"ACTIVE".equals(a.getStatus())) {
            throw Errors.biz(Errors.AUTHZ_REVOKED, "无文件授权或授权已撤销");
        }
        LocalDateTime now = LocalDateTime.now();
        if (a.getEffectiveFrom() != null && a.getEffectiveFrom().isAfter(now)) {
            throw Errors.biz(Errors.NO_PERMISSION, "文件授权尚未生效");
        }
        if (a.getEffectiveTo() != null && !a.getEffectiveTo().isAfter(now)) {
            throw Errors.biz(Errors.AUTHZ_REVOKED, "授权已过期");
        }
        if (decrypt ? !Boolean.TRUE.equals(a.getCanDecrypt()) : !Boolean.TRUE.equals(a.getCanDownload())) {
            throw Errors.biz(Errors.NO_PERMISSION, decrypt ? "无解密权限" : "无下载权限");
        }
        return a;
    }

    /** 撤销授权：同时作废已签发未使用的 grant */
    public int revoke(String tenantId, String fileId, String userId, String revokedBy, String reason,
                      com.mileworks.security.mapper.SecGrantMapper grantMapper) {
        SecFileAuthorization a = authzMapper.selectOne(new LambdaQueryWrapper<SecFileAuthorization>()
                .eq(SecFileAuthorization::getTenantId, tenantId)
                .eq(SecFileAuthorization::getFileId, fileId)
                .eq(SecFileAuthorization::getUserId, userId)
                .eq(SecFileAuthorization::getDelFlag, 0));
        boolean firstDenial = a == null;
        if (firstDenial) {
            if (!Boolean.TRUE.equals(require(tenantId, fileId).getTenantShared())) return 0;
            a = new SecFileAuthorization();
            a.setId(Ids.next("authz"));
            a.setTenantId(tenantId);
            a.setFileId(fileId);
            a.setUserId(userId);
            a.setCanDownload(false);
            a.setCanDecrypt(false);
            a.setSource("TENANT");
            a.setCreateTime(LocalDateTime.now());
            a.setDelFlag(0);
        }
        a.setStatus("REVOKED");
        a.setRevokedBy(revokedBy);
        a.setRevokedTime(LocalDateTime.now());
        a.setRevokeReason(reason);
        if (firstDenial) {
            a.setUpdateTime(LocalDateTime.now());
            authzMapper.insert(a);
        } else {
            authzMapper.updateById(a);
        }

        var grants = grantMapper.selectList(new LambdaQueryWrapper<SecGrant>()
                .eq(SecGrant::getTenantId, tenantId).eq(SecGrant::getFileId, fileId)
                .eq(SecGrant::getUserId, userId).eq(SecGrant::getStatus, "ISSUED"));
        for (SecGrant g : grants) {
            g.setStatus("REVOKED");
            grantMapper.updateById(g);
        }
        return grants.size();
    }

    public InputStream openCipher(SecFile f) {
        return store.get(f.getObjectKey());
    }

    /**
     * 服务端托管模式下由服务端解包 DEK 并解密（面向 PLM 的明文返回）。
     *
     * <p>仅允许 {@code key_mode=SERVER_MANAGED}：客户端托管文件的 wrappedDek
     * 由客户 KEK 包装，服务端在密码学上无法解包，必须走反向授权。</p>
     *
     * <p>DEK 在 {@link CryptoService#decryptBytes} 内部使用后立即清零；明文只在内存中，
     * 由调用方直接写入响应流，不落盘。</p>
     */
    public byte[] decryptServerManaged(String tenantId, SecFile f) {
        if (!"SERVER_MANAGED".equals(f.getKeyMode())) {
            if ("SHARED_KEK".equals(f.getKeyMode())) {
                throw Errors.biz(Errors.CONFLICT,
                        "该文件由企业共享密钥加密，服务端没有任何成员私钥与 KEK，只能在已授权的客户端解密");
            }
            throw Errors.biz(Errors.CONFLICT,
                    "该文件为客户托管密钥，服务端不能直接解密，需向客户端申请授权");
        }
        try (InputStream in = store.get(f.getObjectKey())) {
            return crypto.decryptBytes(tenantId, f.getWrappedDek(), in);
        } catch (Errors.BizException e) {
            throw e;
        } catch (Exception e) {
            log.error("服务端解密失败: tenant={}, file={}, err={}", tenantId, f.getFileId(),
                    e.getClass().getSimpleName());
            throw Errors.biz(Errors.INTERNAL, "解密失败");
        }
    }

    /** 删除文件：仅限该租户；软删元数据并删除密文对象 */
    @Transactional
    public SecFile delete(String tenantId, String fileId) {
        SecFile f = require(tenantId, fileId);
        f.setStatus("DELETED");
        f.setDelFlag(1);
        f.setUpdateTime(LocalDateTime.now());
        fileMapper.updateById(f);
        store.delete(f.getObjectKey());
        log.info("文件已删除: fileId={}, tenant={}", fileId, tenantId);
        return f;
    }

    /** 租户有效文件数量 */
    public long countByTenant(String tenantId) {
        return fileMapper.selectCount(new LambdaQueryWrapper<SecFile>()
                .eq(SecFile::getTenantId, tenantId).eq(SecFile::getDelFlag, 0)
                .eq(SecFile::getStatus, "ACTIVE"));
    }

    /** 手工分页：先查全部再截取，避免依赖分页插件（本阶段数据量小） */
    public Map<String, Object> list(String tenantId, long page, long size, String projectId) {
        LambdaQueryWrapper<SecFile> q = new LambdaQueryWrapper<SecFile>()
                .eq(SecFile::getTenantId, tenantId).eq(SecFile::getDelFlag, 0)
                .eq(SecFile::getStatus, "ACTIVE");
        if (projectId != null && !projectId.isBlank()) q.eq(SecFile::getProjectId, projectId);
        q.orderByDesc(SecFile::getCreateTime);
        List<SecFile> all = fileMapper.selectList(q);
        long total = all.size();
        long from = Math.min((page - 1) * size, total);
        long to = Math.min(from + size, total);
        Map<String, Object> out = new java.util.LinkedHashMap<>();
        out.put("total", total);
        out.put("records", all.subList((int) from, (int) to));
        return out;
    }
}
