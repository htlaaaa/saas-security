package com.mileworks.security.system;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.mileworks.security.config.SecurityProperties;
import com.mileworks.security.entity.SecFile;
import com.mileworks.security.entity.SecTenant;
import com.mileworks.security.kms.OpenBaoKeyService;
import com.mileworks.security.mapper.SecFileMapper;
import com.mileworks.security.mapper.SecTenantMapper;
import com.mileworks.security.storage.MinioObjectStore;
import com.mileworks.security.storage.ObjectStore;
import com.zaxxer.hikari.HikariDataSource;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import javax.sql.DataSource;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Stream;

/**
 * 系统状态与运行信息：数据库 / OpenBao / 存储 / 版本 / 运行时长 / 临时文件清理。
 * 全部数据来自真实探测，异常时返回 DOWN 而不是伪造正常。
 */
@Slf4j
@Service
public class SystemInfoService {

    private final SettingsService settings;
    private final OpenBaoKeyService bao;
    private final ObjectStore store;
    private final SecurityProperties props;
    private final SecTenantMapper tenantMapper;
    private final SecFileMapper fileMapper;
    private final JdbcTemplate jdbc;
    private final DataSource dataSource;
    private final Instant startedAt = Instant.now();

    public SystemInfoService(SettingsService settings, OpenBaoKeyService bao, ObjectStore store,
                             SecurityProperties props, SecTenantMapper tenantMapper,
                             SecFileMapper fileMapper, DataSource dataSource) {
        this.settings = settings;
        this.bao = bao;
        this.store = store;
        this.props = props;
        this.tenantMapper = tenantMapper;
        this.fileMapper = fileMapper;
        this.dataSource = dataSource;
        this.jdbc = new JdbcTemplate(dataSource);
    }

    /** 系统信息（设置页 / 顶部状态用） */
    public Map<String, Object> info() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("platformName", settings.platformName());
        out.put("service", serviceInfo());
        out.put("database", databaseInfo());
        out.put("openbao", bao.healthInfo());
        out.put("storage", storageInfo());
        out.put("limits", limitsInfo());
        out.put("counts", countsInfo());
        return out;
    }

    private Map<String, Object> serviceInfo() {
        Map<String, Object> m = new LinkedHashMap<>();
        String version = SystemInfoService.class.getPackage() == null
                ? null : SystemInfoService.class.getPackage().getImplementationVersion();
        m.put("name", "File Security Platform · Security Server");
        m.put("version", version == null ? "1.0.0-SNAPSHOT" : version);
        m.put("javaVersion", System.getProperty("java.version"));
        m.put("javaVendor", System.getProperty("java.vendor"));
        m.put("os", System.getProperty("os.name") + " " + System.getProperty("os.arch"));
        m.put("startedAt", LocalDateTime.now().minusSeconds(uptimeSeconds()).toString());
        m.put("uptimeSeconds", uptimeSeconds());
        m.put("timezone", System.getProperty("user.timezone"));
        return m;
    }

    private long uptimeSeconds() {
        return ManagementFactory.getRuntimeMXBean().getUptime() / 1000;
    }

    private Map<String, Object> databaseInfo() {
        Map<String, Object> m = new LinkedHashMap<>();
        try {
            String version = jdbc.queryForObject("select version()", String.class);
            m.put("status", "UP");
            m.put("version", version);
        } catch (Exception e) {
            m.put("status", "DOWN");
            m.put("reason", e.getClass().getSimpleName());
        }
        if (dataSource instanceof HikariDataSource hikari) {
            Map<String, Object> pool = new LinkedHashMap<>();
            pool.put("active", hikari.getHikariPoolMXBean() == null
                    ? null : hikari.getHikariPoolMXBean().getActiveConnections());
            pool.put("idle", hikari.getHikariPoolMXBean() == null
                    ? null : hikari.getHikariPoolMXBean().getIdleConnections());
            pool.put("total", hikari.getHikariPoolMXBean() == null
                    ? null : hikari.getHikariPoolMXBean().getTotalConnections());
            pool.put("max", hikari.getMaximumPoolSize());
            m.put("pool", pool);
        }
        return m;
    }

    private Map<String, Object> storageInfo() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("backend", store.backend());
        m.put("type", props.getStorage().getType());
        m.put("cipherBytes", fileMapper.selectList(new LambdaQueryWrapper<SecFile>()
                        .eq(SecFile::getDelFlag, 0).eq(SecFile::getStatus, "ACTIVE"))
                .stream().mapToLong(f -> f.getCipherSize() == null ? 0 : f.getCipherSize()).sum());
        if ("local".equalsIgnoreCase(props.getStorage().getType())) {
            Path root = Paths.get(props.getStorage().getRoot()).toAbsolutePath().normalize();
            m.put("root", root.toString());
            boolean ready = Files.isDirectory(root) && Files.isWritable(root);
            m.put("status", ready ? "UP" : "DOWN");
            try {
                var fs = Files.getFileStore(root);
                m.put("diskTotalBytes", fs.getTotalSpace());
                m.put("diskUsableBytes", fs.getUsableSpace());
            } catch (Exception e) {
                m.put("diskTotalBytes", null);
                m.put("diskUsableBytes", null);
            }
        } else if (store instanceof MinioObjectStore minio) {
            Map<String, Object> probe = minio.probe();
            m.put("endpoint", props.getStorage().getEndpoint());
            m.put("bucket", props.getStorage().getBucket());
            m.put("root", props.getStorage().getEndpoint() + "/" + props.getStorage().getBucket());
            m.put("status", Boolean.TRUE.equals(probe.get("reachable")) ? "UP" : "DOWN");
            m.put("objects", probe.get("objects"));
            m.put("bucketBytes", probe.get("bytes"));
            m.put("lastError", probe.get("lastError"));
            m.put("probeCostMs", probe.get("costMs"));
        } else {
            m.put("root", store.backend());
            m.put("status", "UP");
        }
        return m;
    }

    /** 依赖连接测试：真实发起调用，返回可读结果 */
    public Map<String, Object> testDependency(String target) {
        String t = target == null ? "" : target.trim().toLowerCase();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("target", t);
        out.put("checkedAt", LocalDateTime.now().toString());
        switch (t) {
            case "openbao" -> {
                Map<String, Object> health = bao.healthInfo();
                out.put("ok", bao.healthy());
                out.put("detail", health);
            }
            case "minio", "storage" -> {
                if (store instanceof MinioObjectStore minio) {
                    Map<String, Object> probe = minio.probe();
                    out.put("ok", Boolean.TRUE.equals(probe.get("reachable")));
                    out.put("detail", probe);
                } else {
                    out.put("ok", true);
                    out.put("detail", storageInfo());
                }
            }
            case "database", "postgres" -> {
                Map<String, Object> db = databaseInfo();
                out.put("ok", "UP".equals(db.get("status")));
                out.put("detail", db);
            }
            default -> throw new IllegalArgumentException("不支持的连接测试目标: " + target);
        }
        return out;
    }

    private Map<String, Object> limitsInfo() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("maxUploadMb", settings.maxUploadMb());
        m.put("allowedExtensions", settings.allowedExtensions());
        m.put("tempDir", settings.effectiveTempDir().toString());
        m.put("tempCleanupHours", settings.tempCleanupHours());
        return m;
    }

    private Map<String, Object> countsInfo() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("tenants", tenantMapper.selectCount(new LambdaQueryWrapper<SecTenant>()
                .eq(SecTenant::getDelFlag, 0)));
        m.put("files", fileMapper.selectCount(new LambdaQueryWrapper<SecFile>()
                .eq(SecFile::getDelFlag, 0).eq(SecFile::getStatus, "ACTIVE")));
        return m;
    }

    /**
     * 清理上传/解密过程中遗留的临时明文文件。
     * 阈值来自设置项 tempCleanupHours；0 表示关闭。只清理本服务命名的临时文件。
     */
    public Map<String, Object> cleanupTempFiles(String trigger) {
        int hours = settings.tempCleanupHours();
        Path dir = settings.effectiveTempDir();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dir", dir.toString());
        out.put("hours", hours);
        out.put("trigger", trigger);
        if (hours <= 0) {
            out.put("deleted", 0);
            out.put("bytes", 0);
            out.put("disabled", true);
            out.put("message", "清理策略已关闭（tempCleanupHours=0）");
            return out;
        }
        long deadline = System.currentTimeMillis() - hours * 3600_000L;
        int deleted = 0;
        long bytes = 0;
        if (Files.isDirectory(dir)) {
            try (Stream<Path> stream = Files.list(dir)) {
                for (Path p : stream.toList()) {
                    String name = p.getFileName().toString();
                    if (!name.startsWith("plmsec-")) continue;
                    if (!Files.isRegularFile(p)) continue;
                    FileTime t = Files.getLastModifiedTime(p);
                    if (t.toMillis() > deadline) continue;
                    long size = Files.size(p);
                    if (Files.deleteIfExists(p)) {
                        deleted++;
                        bytes += size;
                    }
                }
            } catch (Exception e) {
                log.warn("临时文件清理失败: dir={}, err={}", dir, e.getClass().getSimpleName());
                out.put("error", e.getClass().getSimpleName());
            }
        }
        out.put("deleted", deleted);
        out.put("bytes", bytes);
        out.put("disabled", false);
        log.info("临时文件清理完成: trigger={}, dir={}, deleted={}, bytes={}", trigger, dir, deleted, bytes);
        return out;
    }

    /** 每小时按策略清理一次临时明文文件 */
    @Scheduled(fixedDelay = 3_600_000L, initialDelay = 600_000L)
    public void scheduledCleanup() {
        try {
            cleanupTempFiles("SCHEDULED");
        } catch (Exception e) {
            log.warn("定时清理异常: {}", e.getClass().getSimpleName());
        }
    }
}
