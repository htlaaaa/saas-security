package com.mileworks.security.service;

import com.mileworks.security.audit.AuditService;
import com.mileworks.security.common.Errors;
import com.mileworks.security.config.SecurityProperties;
import com.mileworks.security.crypto.CryptoService;
import com.mileworks.security.entity.SecFile;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.io.*;
import java.nio.file.*;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * OnlyOffice 受控明文工作区。
 *
 * 安全边界（必须明确，不得对外宣称服务端无法接触明文）：
 *  - MinIO 正式文件始终是 TRD1 密文；
 *  - OnlyOffice 编辑期间必须读取明文，Document Server 及其运行环境具备接触明文的能力；
 *  - 临时明文有独立目录、权限（仅当前用户 session）、生命周期（TTL）和审计；
 *  - 保存回调后立即重新加密并删除明文；失败场景由定时清理兜底。
 */
@Slf4j
@Service
public class WorkspaceService {

    private final SecurityProperties props;
    private final CryptoService crypto;
    private final AuditService audit;
    private final Map<String, WorkItem> active = new ConcurrentHashMap<>();

    public WorkspaceService(SecurityProperties props, CryptoService crypto, AuditService audit) {
        this.props = props;
        this.crypto = crypto;
        this.audit = audit;
    }

    private record WorkItem(String tenantId, String fileId, String userId, String deviceId,
                            Path plainPath, LocalDateTime expireAt, String editToken) {}

    /** 申请在线编辑：解密到受控工作区 */
    public String open(String tenantId, String fileId, String userId, String deviceId,
                       SecFile file, InputStream cipherIn) {
        String editToken = UUID.randomUUID().toString().replace("-", "");
        try {
            Path root = Paths.get(props.getWorkspace().getRoot(), tenantId, editToken);
            Files.createDirectories(root);
            // 仅所有者可读写（POSIX），Windows 下尽力而为
            try {
                Files.setPosixFilePermissions(root,
                        java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));
            } catch (UnsupportedOperationException ignore) {
                // Windows 文件系统不支持 POSIX 权限
            }

            Path plain = root.resolve(safeName(file.getFileName()));
            try (OutputStream out = Files.newOutputStream(plain, StandardOpenOption.CREATE_NEW)) {
                crypto.decryptTo(tenantId, file.getWrappedDek(), cipherIn, out);
            }
            // 校验明文完整性
            try (InputStream in = Files.newInputStream(plain)) {
                if (!crypto.verifySha256(in, file.getPlainSha256())) {
                    Files.deleteIfExists(plain);
                    throw Errors.biz(Errors.BAD_REQUEST, "工作副本完整性校验失败");
                }
            }

            active.put(editToken, new WorkItem(tenantId, fileId, userId, deviceId, plain,
                    LocalDateTime.now().plusMinutes(props.getWorkspace().getTtlMinutes()), editToken));
            audit.record(tenantId, "EDIT_OPEN", "OK", userId, null, deviceId, null,
                    fileId, file.getFileName(), null, null, null, null, null, null, null, null);
            log.info("受控工作区已创建: tenant={}, file={}, ttl={}min",
                    tenantId, fileId, props.getWorkspace().getTtlMinutes());
            return editToken;
        } catch (IOException e) {
            throw Errors.biz(Errors.INTERNAL, "创建工作副本失败");
        }
    }

    /** OnlyOffice 通过受控 URL 读取明文 */
    public Path workingFile(String editToken, String tenantId) {
        WorkItem item = active.get(editToken);
        if (item == null || !item.tenantId().equals(tenantId)) {
            throw Errors.biz(Errors.NO_PERMISSION, "编辑会话无效");
        }
        if (item.expireAt().isBefore(LocalDateTime.now())) {
            close(editToken, tenantId, true);
            throw Errors.biz(Errors.PENDING_APPROVAL, "编辑会话已超时");
        }
        if (!Files.exists(item.plainPath())) {
            throw Errors.biz(Errors.FILE_NOT_FOUND, "工作副本不存在");
        }
        return item.plainPath();
    }

    /**
     * 保存回调：重新加密并原子替换正式密文，然后清理明文。
     * 失败时不替换正式文件（保留旧版本），明文临时文件在 finally 清理。
     */
    public void save(String editToken, String tenantId, String userId,
                     CryptoService.EncryptResult newCipher, String fileId) {
        WorkItem item = active.get(editToken);
        if (item == null || !item.tenantId().equals(tenantId)) {
            throw Errors.biz(Errors.NO_PERMISSION, "编辑会话无效");
        }
        try {
            audit.record(tenantId, "EDIT_SAVE", "OK", userId, null, item.deviceId(), null,
                    fileId, null, null, null, null, null, null, null, null, null);
            // newCipher 由 FileService 重新加密生成并已写入对象存储（正式对象始终密文）
        } finally {
            close(editToken, tenantId, false);
        }
    }

    /** 关闭编辑会话：删除明文副本与工作目录 */
    public void close(String editToken, String tenantId, boolean expired) {
        WorkItem item = active.remove(editToken);
        if (item == null) return;
        try {
            Path dir = item.plainPath().getParent();
            Files.deleteIfExists(item.plainPath());
            Files.deleteIfExists(dir);
            audit.record(tenantId, expired ? "EDIT_EXPIRED" : "EDIT_CLOSE", "OK",
                    item.userId(), null, item.deviceId(), null, item.fileId(),
                    null, null, null, null, null, null, null, null, null);
            log.info("工作副本已清理: tenant={}, file={}, expired={}",
                    tenantId, item.fileId(), expired);
        } catch (IOException e) {
            log.warn("工作副本清理失败: {}", item.plainPath());
        }
    }

    /** 定时清理过期会话（服务重启后 active 为空，磁盘残留由全目录扫描兜底） */
    public int sweepExpired() {
        int n = 0;
        for (WorkItem item : new ArrayList<>(active.values())) {
            if (item.expireAt().isBefore(LocalDateTime.now())) {
                close(item.editToken(), item.tenantId(), true);
                n++;
            }
        }
        // 兜底：扫描工作区根目录，删除超过 TTL 的目录（服务重启后的残留）
        Path root = Paths.get(props.getWorkspace().getRoot());
        if (Files.exists(root) && Files.isDirectory(root)) {
            try (var stream = Files.list(root)) {
                stream.filter(Files::isDirectory).forEach(tenantDir -> {
                    try (var sessions = Files.list(tenantDir)) {
                        sessions.filter(Files::isDirectory).forEach(sessionDir -> {
                            try {
                                var attrs = Files.getLastModifiedTime(sessionDir);
                                long ageMin = (System.currentTimeMillis() - attrs.toMillis()) / 60000;
                                if (ageMin > props.getWorkspace().getTtlMinutes()) {
                                    deleteRecursively(sessionDir);
                                    log.warn("已清理重启残留工作目录: {}", sessionDir);
                                }
                            } catch (IOException ignore) {}
                        });
                    } catch (IOException ignore) {}
                });
            } catch (IOException ignore) {}
        }
        return n;
    }

    private static void deleteRecursively(Path dir) throws IOException {
        if (!Files.exists(dir)) return;
        try (var s = Files.walk(dir)) {
            s.sorted(Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignore) {}
            });
        }
    }

    private static String safeName(String s) {
        if (s == null) return "workfile";
        return s.replaceAll("[\\\\/:*?\"<>|]", "_");
    }
}
