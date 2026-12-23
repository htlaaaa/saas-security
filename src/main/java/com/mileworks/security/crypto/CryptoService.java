package com.mileworks.security.crypto;

import com.mileworks.security.common.Errors;
import com.mileworks.security.config.SecurityProperties;
import com.mileworks.security.kms.KeyService;
import com.mileworks.security.storage.ObjectStore;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.LocalDate;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * 文件加密服务：直接调用已实测的 Trd1，不改算法、不改格式。
 *
 * 明文临时文件生命周期（必须明确）：
 *   上传流 → 临时文件（仅内存不足时落盘，权限 600）→ 算摘要/长度 → TRD1 加密 → 上传密文 → 立即删除
 * 明文临时文件在处理完成后立即删除，异常路径在 finally 中兜底删除；绝不进入对象存储。
 * DEK 仅在内存中，用完立即清零。
 */
@Slf4j
@Service
public class CryptoService {

    private final KeyService keyService;
    private final ObjectStore store;
    private final SecurityProperties props;
    private final com.mileworks.security.system.SettingsService settings;

    public CryptoService(KeyService keyService, ObjectStore store, SecurityProperties props,
                         com.mileworks.security.system.SettingsService settings) {
        this.keyService = keyService;
        this.store = store;
        this.props = props;
        this.settings = settings;
    }

    /** 加密结果 */
    public record EncryptResult(String objectKey, long plainSize, String plainSha256,
                                long cipherSize, int chunkSize, int chunkCount,
                                String keyName, int keyVersion, String wrappedDek) {}

    /**
     * 流式接收明文并加密写入对象存储。
     * 明文临时文件仅在加密期间存在，完成后立即删除。
     */
    public EncryptResult encryptAndStore(String tenantId, String fileId, String fileName,
                                         String projectId, String uploaderId,
                                         InputStream plainIn, long declaredSize, String securityLevel) {
        keyService.ensureTenantKey(tenantId);
        long maxBytes = settings.maxUploadBytes();
        if (declaredSize > maxBytes) {
            throw Errors.biz(Errors.TOO_LARGE,
                    "文件超过上传大小限制（" + settings.maxUploadMb() + " MB）");
        }
        if (!settings.extensionAllowed(fileName)) {
            throw Errors.biz(Errors.BAD_REQUEST,
                    "当前平台不允许上传该类型文件，允许：" + settings.allowedExtensionsText());
        }

        Path plainTmp = null;
        Path cipherTmp = null;
        byte[] dek = null;
        String objectKey = tenantId + "/" + LocalDate.now().toString().replace('-', '/')
                + "/" + fileId + ".trd1";

        try {
            // 1) 明文暂存（受控临时目录，处理完即删）
            plainTmp = Files.createTempFile(settings.effectiveTempDir(), "plmsec-plain-", ".bin");
            long realSize;
            byte[] sha;
            try (OutputStream out = Files.newOutputStream(plainTmp)) {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] buf = new byte[64 * 1024];
                long total = 0;
                int n;
                while ((n = plainIn.read(buf)) > 0) {
                    out.write(buf, 0, n);
                    md.update(buf, 0, n);
                    total += n;
                    if (total > maxBytes) {
                        throw Errors.biz(Errors.TOO_LARGE,
                                "文件超过上传大小限制（" + settings.maxUploadMb() + " MB）");
                    }
                }
                realSize = total;
                sha = md.digest();
            }
            if (declaredSize > 0 && declaredSize != realSize) {
                throw Errors.biz(Errors.BAD_REQUEST, "文件大小与声明不一致");
            }

            // 2) 生成 DEK（OpenBao datakey）
            KeyService.Wrapped wk = keyService.newDek(tenantId);
            dek = wk.dek();

            // 3) TRD1 加密到临时密文文件
            String meta = buildMeta(fileId, fileName, tenantId, projectId, uploaderId);
            cipherTmp = Files.createTempFile(settings.effectiveTempDir(), "plmsec-cipher-", ".trd1");
            try (InputStream in = Files.newInputStream(plainTmp);
                 OutputStream out = Files.newOutputStream(cipherTmp)) {
                Trd1.encrypt(in, out, dek, realSize, sha, meta);
            }
            long cipherSize = Files.size(cipherTmp);
            int chunkSize = 1 << Trd1.DEFAULT_CHUNK_SHIFT;
            int chunkCount = (int) Math.max(0, (realSize + chunkSize - 1) / chunkSize);

            // 4) 密文写入对象存储（正式对象此刻才出现，且一定是 TRD1）
            try (InputStream cipherIn = Files.newInputStream(cipherTmp)) {
                store.put(objectKey, cipherIn, cipherSize);
            }

            return new EncryptResult(objectKey, realSize, HexFormat.of().formatHex(sha),
                    cipherSize, chunkSize, chunkCount, keyName(tenantId),
                    keyService.currentVersion(tenantId), wk.wrappedDek());

        } catch (Errors.BizException e) {
            store.delete(objectKey);
            throw e;
        } catch (Exception e) {
            store.delete(objectKey);
            log.error("加密存储失败: tenant={}, file={}, err={}", tenantId, fileId, e.getClass().getSimpleName());
            throw Errors.biz(Errors.INTERNAL, "加密存储失败");
        } finally {
            if (dek != null) Arrays.fill(dek, (byte) 0);
            deleteQuietly(plainTmp);
            deleteQuietly(cipherTmp);
        }
    }

    private String keyName(String tenantId) {
        return props.getKms().getKeyPrefix() + "-" + tenantId;
    }

    private String buildMeta(String fileId, String fileName, String tenantId,
                             String projectId, String uploaderId) {
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"fileId\":\"").append(esc(fileId)).append("\"");
        sb.append(",\"fileName\":\"").append(esc(fileName)).append("\"");
        sb.append(",\"tenantId\":\"").append(esc(tenantId)).append("\"");
        if (projectId != null) sb.append(",\"projectId\":\"").append(esc(projectId)).append("\"");
        if (uploaderId != null) sb.append(",\"uploaderId\":\"").append(esc(uploaderId)).append("\"");
        sb.append(",\"uploadedAt\":").append(System.currentTimeMillis());
        return sb.append("}").toString();
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    /**
     * 解密到输出流：先解密到内存缓冲，全部块校验通过后一次性输出。
     * 关键：GCM 失败时不输出任何部分明文（避免残留未认证内容）。
     * 大文件场景由 OnlyOffice 工作区走 decryptToWorkspace（先写临时文件，失败即删）。
     */
    public void decryptTo(String tenantId, String wrappedDek, InputStream cipherIn,
                          OutputStream plainOut) {
        byte[] dek = keyService.unwrap(tenantId, wrappedDek);
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try {
            Trd1.Header h = Trd1.readHeader(cipherIn);
            Trd1.decryptBody(cipherIn, buffer, dek, h);
            // 全部校验通过后才输出
            buffer.writeTo(plainOut);
        } catch (Exception e) {
            buffer.reset();
            throw Errors.biz(Errors.BAD_REQUEST, "密文完整性校验失败");
        } finally {
            Arrays.fill(dek, (byte) 0);
        }
    }

    /**
     * 接收**客户端本地加密**好的 TRD1 容器（第三阶段通道）。
     *
     * <p>服务端不做加密，只做四件事：结构校验、用 DEK 全量试解验证完整性、
     * 写入对象存储、用租户 KEK 重新包装 DEK（只保存 KMS 密文）。</p>
     */
    public EncryptResult storeCipher(String tenantId, String fileId, String fileName,
                                     String projectId, String uploaderId,
                                     byte[] dek, Path cipherPath) {
        keyService.ensureTenantKey(tenantId);
        String objectKey = objectKey(tenantId, fileId);
        Path plainTmp = null;
        try {
            HeaderInfo hi = inspect(cipherPath, fileName);

            // 用 DEK 全量试解：GCM tag 全部通过、长度一致、明文摘要一致才入库
            plainTmp = Files.createTempFile("plmsec-verify-", ".bin");
            long written;
            try (InputStream ci = Files.newInputStream(cipherPath);
                 OutputStream po = Files.newOutputStream(plainTmp)) {
                written = Trd1.decrypt(ci, po, dek);
            }
            if (written != hi.header.plainLength) {
                throw Errors.biz(Errors.BAD_REQUEST, "明文长度校验失败");
            }
            byte[] sha;
            try (InputStream pi = Files.newInputStream(plainTmp)) {
                sha = Trd1.sha256(pi);
            }
            if (!Trd1.verifySha256(hi.header.plainSha256, sha)) {
                throw Errors.biz(Errors.BAD_REQUEST, "明文摘要校验失败");
            }

            // 正式对象此刻才出现在对象存储，且一定是 TRD1 密文
            try (InputStream ci = Files.newInputStream(cipherPath)) {
                store.put(objectKey, ci, hi.cipherSize);
            }
            String wrapped = keyService.wrap(tenantId, dek);
            int version = keyService.currentVersion(tenantId);

            log.info("客户端密文入库: fileId={}, tenant={}, cipher={}B, chunks={}",
                    fileId, tenantId, hi.cipherSize, hi.chunks);
            return new EncryptResult(objectKey, hi.header.plainLength,
                    HexFormat.of().formatHex(sha), hi.cipherSize, hi.chunkSize, (int) hi.chunks,
                    keyName(tenantId), version, wrapped);
        } catch (Errors.BizException e) {
            store.delete(objectKey);
            throw e;
        } catch (Exception e) {
            store.delete(objectKey);
            log.error("客户端密文入库失败: tenant={}, file={}, err={}", tenantId, fileId,
                    e.getClass().getSimpleName());
            throw Errors.biz(Errors.INTERNAL, "密文入库失败");
        } finally {
            deleteQuietly(plainTmp);
        }
    }

    /**
     * 客户端托管模式：入库客户端加密的 TRD1 容器，**服务端不接触 DEK**。
     *
     * <p>由于服务端没有 DEK，只能做结构性校验（TRD1 头、长度自洽、明文摘要存在）；
     * 明文完整性由客户端在解密时通过 GCM 认证标签与 SHA-256 保证。
     * DEK 由客户端 KEK 包装，服务端保存的 wrappedDek 对它不可解。</p>
     */
    public EncryptResult storeClientManagedCipher(String tenantId, String fileId, String fileName,
                                                  String clientKekId, int clientKekVersion,
                                                  String wrappedDek, Path cipherPath) {
        if (wrappedDek == null || wrappedDek.isBlank()) {
            throw Errors.biz(Errors.BAD_REQUEST, "缺少客户端 KEK 包装的 Wrapped DEK");
        }
        String objectKey = objectKey(tenantId, fileId);
        try {
            HeaderInfo hi = inspect(cipherPath, fileName);
            try (InputStream ci = Files.newInputStream(cipherPath)) {
                store.put(objectKey, ci, hi.cipherSize);
            }
            log.info("客户端托管密文入库（服务端不接触 DEK）: fileId={}, tenant={}, kek={}v{}, cipher={}B",
                    fileId, tenantId, clientKekId, clientKekVersion, hi.cipherSize);
            return new EncryptResult(objectKey, hi.header.plainLength,
                    HexFormat.of().formatHex(hi.header.plainSha256), hi.cipherSize,
                    hi.chunkSize, (int) hi.chunks, "client:" + clientKekId,
                    clientKekVersion, wrappedDek);
        } catch (Errors.BizException e) {
            store.delete(objectKey);
            throw e;
        } catch (Exception e) {
            store.delete(objectKey);
            log.error("客户端托管密文入库失败: tenant={}, file={}, err={}", tenantId, fileId,
                    e.getClass().getSimpleName());
            throw Errors.biz(Errors.INTERNAL, "密文入库失败");
        }
    }

    /**
     * 模式二：入库用企业共享 KEK 包装的 TRD1 容器，**服务端不接触 DEK 与 KEK**。
     *
     * <p>DEK 由客户端用共享 KEK 包装（Wrapped DEK），共享 KEK 只存在于成员客户端；
     * 服务端唯一能做的是结构校验，解密与完整性校验都由持有密钥包的成员在本地完成。</p>
     */
    public EncryptResult storeSharedKekCipher(String tenantId, String fileId, String fileName,
                                              String sharedKekId, int sharedKekVersion,
                                              String wrappedDek, Path cipherPath) {
        if (wrappedDek == null || wrappedDek.isBlank()) {
            throw Errors.biz(Errors.BAD_REQUEST, "缺少共享 KEK 包装的 Wrapped DEK");
        }
        String objectKey = objectKey(tenantId, fileId);
        try {
            HeaderInfo hi = inspect(cipherPath, fileName);
            try (InputStream ci = Files.newInputStream(cipherPath)) {
                store.put(objectKey, ci, hi.cipherSize);
            }
            log.info("共享 KEK 密文入库（服务端不接触密钥）: fileId={}, tenant={}, kek={}v{}, cipher={}B",
                    fileId, tenantId, sharedKekId, sharedKekVersion, hi.cipherSize);
            return new EncryptResult(objectKey, hi.header.plainLength,
                    HexFormat.of().formatHex(hi.header.plainSha256), hi.cipherSize,
                    hi.chunkSize, (int) hi.chunks, "shared:" + sharedKekId,
                    sharedKekVersion, wrappedDek);
        } catch (Errors.BizException e) {
            store.delete(objectKey);
            throw e;
        } catch (Exception e) {
            store.delete(objectKey);
            log.error("共享 KEK 密文入库失败: tenant={}, file={}, err={}", tenantId, fileId,
                    e.getClass().getSimpleName());
            throw Errors.biz(Errors.INTERNAL, "密文入库失败");
        }
    }

    private record HeaderInfo(Trd1.Header header, long cipherSize, int chunkSize, long chunks) {}
    /** TRD1 结构性校验：头可读、长度自洽、明文摘要存在、大小与扩展名受限 */
    private HeaderInfo inspect(Path cipherPath, String fileName) throws Exception {
        long cipherSize = Files.size(cipherPath);
        if (cipherSize < Trd1.FIXED_HEADER) {
            throw Errors.biz(Errors.BAD_REQUEST, "密文长度不足，不是有效 TRD1 容器");
        }
        Trd1.Header h;
        try (InputStream in = Files.newInputStream(cipherPath)) {
            h = Trd1.readHeader(in);
        }
        if (h.plainLength > settings.maxUploadBytes()) {
            throw Errors.biz(Errors.TOO_LARGE,
                    "文件超过上传大小限制（" + settings.maxUploadMb() + " MB）");
        }
        if (!settings.extensionAllowed(fileName)) {
            throw Errors.biz(Errors.BAD_REQUEST,
                    "当前平台不允许上传该类型文件，允许：" + settings.allowedExtensionsText());
        }
        boolean hasSha = false;
        for (byte b : h.plainSha256) if (b != 0) { hasSha = true; break; }
        if (!hasSha) {
            throw Errors.biz(Errors.BAD_REQUEST, "容器头缺少明文摘要，拒绝入库");
        }
        int chunkSize = 1 << h.chunkShift;
        long chunks = h.plainLength == 0 ? 0 : (h.plainLength + chunkSize - 1) / chunkSize;
        long expected = Trd1.FIXED_HEADER + h.metaLen + h.plainLength
                + chunks * (4L + Trd1.NONCE_LEN + Trd1.TAG_LEN);
        if (expected != cipherSize) {
            throw Errors.biz(Errors.BAD_REQUEST,
                    "TRD1 容器长度与头部不一致（期望 " + expected + "，实际 " + cipherSize + "）");
        }
        return new HeaderInfo(h, cipherSize, chunkSize, chunks);
    }

    private String objectKey(String tenantId, String fileId) {
        return tenantId + "/" + LocalDate.now().toString().replace('-', '/')
                + "/" + fileId + ".trd1";
    }

    /**
     * 用调用方提供的 DEK 解密（客户端托管模式：DEK 由客户端反向授权临时送达）。
     *
     * <p>与 {@link #decryptTo} 相同：先全量校验再输出，GCM 失败不产生任何明文。
     * DEK 的清零由调用方负责。</p>
     */
    public void decryptWithDek(InputStream cipherIn, byte[] dek, OutputStream plainOut) {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try {
            Trd1.Header h = Trd1.readHeader(cipherIn);
            Trd1.decryptBody(cipherIn, buffer, dek, h);
            buffer.writeTo(plainOut);
        } catch (Exception e) {
            buffer.reset();
            throw Errors.biz(Errors.BAD_REQUEST, "密文完整性校验失败");
        }
    }

    /** 解密到字节（客户端托管路径） */
    public byte[] decryptBytesWithDek(InputStream cipherIn, byte[] dek) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        decryptWithDek(cipherIn, dek, out);
        return out.toByteArray();
    }

    /** 解密到字节（小文件/测试用） */
    public byte[] decryptBytes(String tenantId, String wrappedDek, InputStream cipherIn) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        decryptTo(tenantId, wrappedDek, cipherIn, out);
        return out.toByteArray();
    }

    /** 校验明文 SHA-256 */
    public boolean verifySha256(InputStream plainIn, String expectHex) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = plainIn.read(buf)) > 0) md.update(buf, 0, n);
            return HexFormat.of().formatHex(md.digest()).equalsIgnoreCase(expectHex);
        } catch (Exception e) {
            return false;
        }
    }

    /** 读取对象头 4 字节判断是否为 TRD1 */
    public boolean isTrd1(String objectKey) {
        try (InputStream in = store.get(objectKey)) {
            byte[] head = new byte[4];
            int n = in.read(head);
            return n == 4 && head[0] == 'T' && head[1] == 'R' && head[2] == 'D' && head[3] == '1';
        } catch (Exception e) {
            return false;
        }
    }

    private static void deleteQuietly(Path p) {
        if (p == null) return;
        try { Files.deleteIfExists(p); }
        catch (IOException e) { log.warn("临时文件清理失败: {}", p.getFileName()); }
    }
}
