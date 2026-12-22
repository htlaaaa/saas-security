package com.mileworks.security.storage;

import com.mileworks.security.common.Errors;
import com.mileworks.security.config.SecurityProperties;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;

/**
 * 本地磁盘密文存储：只保存 TRD1 密文，不保存任何明文或密钥材料。
 *
 * <p>路径规则：{@code <root>/<objectKey>}，objectKey 形如
 * {@code tenant-A/2026/12/21/f-xxxx.trd1}。</p>
 */
@Slf4j
@Service
@ConditionalOnProperty(prefix = "security.storage", name = "type", havingValue = "local", matchIfMissing = true)
public class LocalFileObjectStore implements ObjectStore {

    private final Path root;

    public LocalFileObjectStore(SecurityProperties props) {
        this.root = Paths.get(props.getStorage().getRoot()).toAbsolutePath().normalize();
    }

    @PostConstruct
    public void init() {
        try {
            Files.createDirectories(root);
            log.info("本地密文存储已就绪: {}", root);
        } catch (IOException e) {
            throw Errors.biz(Errors.INTERNAL, "本地密文存储目录不可用: " + root);
        }
    }

    @Override
    public void put(String objectKey, InputStream in, long size) {
        Path target = resolve(objectKey);
        Path tmp = null;
        try {
            Files.createDirectories(target.getParent());
            tmp = Files.createTempFile(target.getParent(), ".upload-", ".tmp");
            try (OutputStream out = Files.newOutputStream(tmp)) {
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            }
            try {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException atomicUnsupported) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            throw Errors.biz(Errors.INTERNAL, "密文写入本地存储失败: " + e.getClass().getSimpleName());
        } finally {
            if (tmp != null) {
                try { Files.deleteIfExists(tmp); } catch (IOException ignore) { /* 已移动则不存在 */ }
            }
        }
    }

    @Override
    public InputStream get(String objectKey) {
        Path p = resolve(objectKey);
        if (!Files.isRegularFile(p)) throw Errors.biz(Errors.FILE_NOT_FOUND, "密文对象不存在");
        try {
            return Files.newInputStream(p);
        } catch (IOException e) {
            throw Errors.biz(Errors.FILE_NOT_FOUND, "密文对象不可读");
        }
    }

    @Override
    public void delete(String objectKey) {
        try {
            Files.deleteIfExists(resolve(objectKey));
        } catch (IOException e) {
            log.warn("删除本地密文失败: key={}, err={}", objectKey, e.getClass().getSimpleName());
        }
    }

    @Override
    public boolean exists(String objectKey) {
        return Files.isRegularFile(resolve(objectKey));
    }

    @Override
    public long size(String objectKey) {
        try {
            return Files.size(resolve(objectKey));
        } catch (IOException e) {
            return -1;
        }
    }

    @Override
    public String backend() {
        return "local:" + root;
    }

    /** 供控制台展示：密文在服务器上的绝对路径（不含任何密钥材料） */
    public String absolutePath(String objectKey) {
        return resolve(objectKey).toString();
    }

    /** 防止 objectKey 穿越到根目录之外 */
    private Path resolve(String objectKey) {
        if (objectKey == null || objectKey.isBlank()) {
            throw Errors.biz(Errors.BAD_REQUEST, "objectKey 不能为空");
        }
        Path p = root.resolve(objectKey).normalize();
        if (!p.startsWith(root)) {
            throw Errors.biz(Errors.BAD_REQUEST, "非法的对象路径");
        }
        return p;
    }
}
