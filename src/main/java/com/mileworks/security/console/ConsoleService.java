package com.mileworks.security.console;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.mileworks.security.audit.AuditService;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.Ids;
import com.mileworks.security.common.LimitedInputStream;
import com.mileworks.security.config.SecurityProperties;
import com.mileworks.security.crypto.CryptoService;
import com.mileworks.security.entity.SecAuditLog;
import com.mileworks.security.entity.SecFile;
import com.mileworks.security.entity.SecDevice;
import com.mileworks.security.entity.SecKek;
import com.mileworks.security.entity.SecTenant;
import com.mileworks.security.entity.SecUser;
import com.mileworks.security.auth.MemberPassword;
import com.mileworks.security.mapper.SecSessionMapper;
import org.springframework.transaction.annotation.Transactional;
import com.mileworks.security.kms.OpenBaoKeyService;
import com.mileworks.security.mapper.SecAuditLogMapper;
import com.mileworks.security.mapper.SecDeviceMapper;
import com.mileworks.security.mapper.SecFileMapper;
import com.mileworks.security.mapper.SecKekMapper;
import com.mileworks.security.mapper.SecTenantMapper;
import com.mileworks.security.mapper.SecUserMapper;
import com.mileworks.security.service.FileService;
import com.mileworks.security.service.TenantService;
import com.mileworks.security.storage.LocalFileObjectStore;
import com.mileworks.security.storage.MinioObjectStore;
import com.mileworks.security.storage.ObjectStore;
import com.mileworks.security.system.SettingsService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 平台业务聚合：所有展示数据均来自真实执行结果。
 *
 * <p>安全约束：</p>
 * <ul>
 *   <li>每个文件操作都以 {@code tenant_id + file_id} 为条件查询，前端传入的 tenantId 不做信任。</li>
 *   <li>页面只展示 Wrapped DEK，任何接口都不返回明文 DEK / KEK。</li>
 *   <li>OpenBao 不可用时上传直接失败，绝不降级为明文存储。</li>
 *   <li>平台管理员的"全部租户"只是查询与操作上下文，不是租户隔离的依据。</li>
 * </ul>
 */
@Slf4j
@Service
public class ConsoleService {

    private static final int AUDIT_DEFAULT_LIMIT = 100;

    private final TenantService tenants;
    private final FileService files;
    private final CryptoService crypto;
    private final ObjectStore store;
    private final OpenBaoKeyService bao;
    private final SecurityProperties props;
    private final SettingsService settings;
    private final SecTenantMapper tenantMapper;
    private final SecKekMapper kekMapper;
    private final SecFileMapper fileMapper;
    private final SecAuditLogMapper auditMapper;
    private final SecUserMapper userMapper;
    private final SecDeviceMapper deviceMapper;
    private final SecSessionMapper memberSessions;
    private final AuditService audit;
    /** 客户自管文件解密：必须走客户端反向授权，服务端不持有该 KEK */
    private final com.mileworks.security.service.ClientKekService clientKeks;
    private final com.mileworks.security.service.ClientChannelService channel;
    private final com.mileworks.security.service.TeamDeliveryService deliveries;

    public ConsoleService(TenantService tenants, FileService files, CryptoService crypto,
                          ObjectStore store, OpenBaoKeyService bao, SecurityProperties props,
                          SettingsService settings, SecTenantMapper tenantMapper,
                          SecKekMapper kekMapper, SecFileMapper fileMapper,
                          SecAuditLogMapper auditMapper, SecUserMapper userMapper,
                          SecDeviceMapper deviceMapper, SecSessionMapper memberSessions, AuditService audit,
                          com.mileworks.security.service.ClientKekService clientKeks,
                          com.mileworks.security.service.ClientChannelService channel,
                          com.mileworks.security.service.TeamDeliveryService deliveries) {
        this.deliveries = deliveries;
        this.tenants = tenants;
        this.files = files;
        this.crypto = crypto;
        this.store = store;
        this.bao = bao;
        this.props = props;
        this.settings = settings;
        this.tenantMapper = tenantMapper;
        this.kekMapper = kekMapper;
        this.fileMapper = fileMapper;
        this.auditMapper = auditMapper;
        this.userMapper = userMapper;
        this.deviceMapper = deviceMapper;
        this.memberSessions = memberSessions;
        this.audit = audit;
        this.clientKeks = clientKeks;
        this.channel = channel;
    }

    /** 解密结果（明文只在本次响应中存在，不落库、不落日志） */
    public record DecryptResult(byte[] data, String fileName, String sha256, boolean integrityOk,
                                String keyName, int keyVersion, long costMs, long cipherSize) {}

    /** 操作主体：审计需要用户与来源 IP */
    public record AuditActor(String userId, String ip) {}

    // ==================== 会话 ====================

    public ConsoleSessionService.ConsoleSession openSession(ConsoleSessionService sessions,
                                                           String username, String clientIp) {
        List<String> codes = tenantMapper.selectList(new LambdaQueryWrapper<SecTenant>()
                .eq(SecTenant::getDelFlag, 0).eq(SecTenant::getStatus, "ACTIVE"))
                .stream().map(SecTenant::getTenantCode).toList();
        return sessions.issue(username, clientIp, codes);
    }

    // ==================== 工作台 ====================

    public Map<String, Object> overview() {
        return dashboard(null);
    }

    /**
     * 工作台：统计 + 最近文件 + 最近操作 + 依赖状态。
     * tenantCode 为空表示"全部租户"（平台视角）。
     */
    public Map<String, Object> dashboard(String tenantCode) {
        String scoped = blankToNull(tenantCode);
        if (scoped != null) requireTenant(scoped);

        List<SecTenant> tenantRows = tenantMapper.selectList(new LambdaQueryWrapper<SecTenant>()
                .eq(SecTenant::getDelFlag, 0));
        LambdaQueryWrapper<SecFile> fw = new LambdaQueryWrapper<SecFile>()
                .eq(SecFile::getDelFlag, 0).eq(SecFile::getStatus, "ACTIVE");
        if (scoped != null) fw.eq(SecFile::getTenantId, scoped);
        fw.orderByDesc(SecFile::getCreateTime);
        List<SecFile> fileRows = fileMapper.selectList(fw);

        long encrypted = fileRows.stream().filter(this::isEncrypted).count();
        long cipherBytes = fileRows.stream()
                .mapToLong(f -> f.getCipherSize() == null ? 0 : f.getCipherSize()).sum();
        long plainBytes = fileRows.stream()
                .mapToLong(f -> f.getPlainSize() == null ? 0 : f.getPlainSize()).sum();

        Map<String, String> names = tenantNames();
        List<Map<String, Object>> recentFiles = new ArrayList<>();
        for (SecFile f : fileRows.subList(0, Math.min(5, fileRows.size()))) {
            recentFiles.add(listView(f, names));
        }

        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("tenantCount", scoped == null ? tenantRows.size() : 1);
        stats.put("fileCount", fileRows.size());
        stats.put("encryptedFileCount", encrypted);
        stats.put("clientManagedCount", fileRows.stream()
                .filter(f -> TenantService.CLIENT_MANAGED.equals(f.getKeyMode())).count());
        stats.put("sharedKekCount", fileRows.stream()
                .filter(f -> TenantService.SHARED_KEK.equals(f.getKeyMode())).count());
        stats.put("cipherBytes", cipherBytes);
        stats.put("plainBytes", plainBytes);
        stats.put("keyCount", scoped == null
                ? kekMapper.selectCount(new LambdaQueryWrapper<SecKek>().eq(SecKek::getDelFlag, 0))
                : kekMapper.selectCount(new LambdaQueryWrapper<SecKek>()
                        .eq(SecKek::getDelFlag, 0).eq(SecKek::getTenantId, scoped)));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scope", scoped == null ? "ALL" : "TENANT");
        out.put("tenantCode", scoped);
        out.put("stats", stats);
        out.put("recentFiles", recentFiles);
        out.put("recentAudit", auditSearch(scoped, null, null, null, null, null, null, 1, 10)
                .get("records"));
        out.put("recentFailures", auditSearch(scoped, null, "FAIL", null, null, null, null, 1, 5)
                .get("records"));
        out.put("dependencies", dependencies());
        String probe = scoped != null ? scoped
                : (tenantRows.isEmpty() ? null : tenantRows.get(0).getTenantCode());
        out.put("transit", safeTransit(probe));
        out.put("algorithm", "AES-256-GCM (TRD1 分块容器)");
        out.put("limits", Map.of(
                "maxUploadMb", settings.maxUploadMb(),
                "allowedExtensions", settings.allowedExtensions()));
        out.put("identity", Map.of(
                "scope", "PLATFORM_ADMIN",
                "note", "平台管理员视角；所有接口仍按租户校验归属"));
        return out;
    }

    public Map<String, Object> dependencies() {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("database", dbHealthy() ? "UP" : "DOWN");
        d.put("openbao", bao.healthy() ? "UP" : "DOWN");
        d.put("storageType", props.getStorage().getType());
        if (store instanceof LocalFileObjectStore local) {
            Path root = Paths.get(props.getStorage().getRoot()).toAbsolutePath().normalize();
            d.put("storage", Files.isDirectory(root) && Files.isWritable(root) ? "UP" : "DOWN");
            d.put("storageBackend", local.backend());
        } else if (store instanceof MinioObjectStore minio) {
            Map<String, Object> probe = minio.probe();
            d.put("storage", Boolean.TRUE.equals(probe.get("reachable")) ? "UP" : "DOWN");
            d.put("storageBackend", store.backend());
            d.put("bucket", props.getStorage().getBucket());
            d.put("bucketObjects", probe.get("objects"));
            d.put("storageError", probe.get("lastError"));
        } else {
            d.put("storage", "UP");
            d.put("storageBackend", store.backend());
        }
        d.put("keyService", bao.healthy() ? "UP" : "DOWN");
        return d;
    }

    // ==================== 租户 ====================

    /** 只接受服务端有效租户；前端传入的 tenantId 不做信任 */
    public SecTenant requireTenant(String tenantCode) {
        SecTenant t = findTenant(tenantCode);
        if (!"ACTIVE".equals(t.getStatus())) {
            throw Errors.biz(Errors.CROSS_TENANT, "租户不存在或已停用");
        }
        return t;
    }

    /** 任意状态的有效租户（租户管理页需要看到已停用租户） */
    public SecTenant findTenant(String tenantCode) {
        if (tenantCode == null || tenantCode.isBlank()) {
            throw Errors.biz(Errors.BAD_REQUEST, "缺少租户标识");
        }
        SecTenant t = tenantMapper.selectOne(new LambdaQueryWrapper<SecTenant>()
                .eq(SecTenant::getTenantCode, tenantCode).eq(SecTenant::getDelFlag, 0));
        if (t == null) {
            throw Errors.biz(Errors.CROSS_TENANT, "租户不存在或已停用");
        }
        return t;
    }

    public List<Map<String, Object>> tenantViews() {
        List<SecTenant> rows = tenantMapper.selectList(new LambdaQueryWrapper<SecTenant>()
                .eq(SecTenant::getDelFlag, 0).orderByAsc(SecTenant::getCreateTime));
        List<SecKek> keks = kekMapper.selectList(new LambdaQueryWrapper<SecKek>()
                .eq(SecKek::getDelFlag, 0));

        List<Map<String, Object>> out = new ArrayList<>();
        for (SecTenant t : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("tenantCode", t.getTenantCode());
            m.put("name", t.getName());
            m.put("status", t.getStatus());
            m.put("keyMode", TenantService.normalizeKeyMode(t.getKeyMode()));
            m.put("remark", t.getRemark());
            m.put("createdAt", t.getCreateTime() == null ? null : t.getCreateTime().toString());
            m.put("fileCount", files.countByTenant(t.getTenantCode()));
            m.put("cipherBytes", cipherBytesOf(t.getTenantCode()));

            SecKek kek = keks.stream()
                    .filter(k -> t.getTenantCode().equals(k.getTenantId()))
                    .findFirst().orElse(null);
            m.put("kek", kekView(t.getTenantCode(), kek));
            out.add(m);
        }
        return out;
    }

    public Map<String, Object> tenantDetail(String tenantCode) {
        SecTenant t = findTenant(tenantCode);
        SecKek kek = kekMapper.selectOne(new LambdaQueryWrapper<SecKek>()
                .eq(SecKek::getTenantId, tenantCode).eq(SecKek::getDelFlag, 0));

        List<SecFile> fileRows = fileMapper.selectList(new LambdaQueryWrapper<SecFile>()
                .eq(SecFile::getTenantId, tenantCode).eq(SecFile::getDelFlag, 0)
                .eq(SecFile::getStatus, "ACTIVE").orderByDesc(SecFile::getCreateTime));

        Map<String, Object> fileStats = new LinkedHashMap<>();
        fileStats.put("fileCount", fileRows.size());
        fileStats.put("plainBytes", fileRows.stream()
                .mapToLong(f -> f.getPlainSize() == null ? 0 : f.getPlainSize()).sum());
        fileStats.put("cipherBytes", fileRows.stream()
                .mapToLong(f -> f.getCipherSize() == null ? 0 : f.getCipherSize()).sum());

        Map<String, String> names = Map.of(tenantCode, t.getName());
        List<Map<String, Object>> recentFiles = new ArrayList<>();
        for (SecFile f : fileRows.subList(0, Math.min(5, fileRows.size()))) {
            recentFiles.add(listView(f, names));
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantCode", t.getTenantCode());
        out.put("name", t.getName());
        out.put("status", t.getStatus());
        out.put("keyMode", TenantService.normalizeKeyMode(t.getKeyMode()));
        out.put("remark", t.getRemark());
        out.put("tenantId", t.getId());
        out.put("createdAt", t.getCreateTime() == null ? null : t.getCreateTime().toString());
        out.put("kek", kekView(tenantCode, kek));
        out.put("fileStats", fileStats);
        out.put("recentFiles", recentFiles);
        out.put("recentAudit", auditSearch(tenantCode, null, null, null, null, null, null, 1, 5)
                .get("records"));
        return out;
    }

    // ==================== 租户用户 ====================

    /**
     * 租户下的用户列表。用户是客户端登录的唯一凭证主体：
     * 客户端必须使用「租户标识 + 用户名」登录，用户不存在时服务端直接拒绝。
     */
    public List<Map<String, Object>> userViews(String tenantCode) {
        findTenant(tenantCode);
        List<SecUser> rows = userMapper.selectList(new LambdaQueryWrapper<SecUser>()
                .eq(SecUser::getTenantId, tenantCode).eq(SecUser::getDelFlag, 0)
                .orderByAsc(SecUser::getCreateTime));
        List<Map<String, Object>> out = new ArrayList<>();
        for (SecUser u : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("userId", u.getId());
            m.put("passwordSet", u.getPasswordHash() != null);
            m.put("username", u.getUsername());
            m.put("displayName", u.getDisplayName());
            m.put("email", u.getEmail());
            m.put("role", u.getRole());
            m.put("status", u.getStatus());
            m.put("plmUserId", u.getPlmUserId());
            m.put("lastLoginTime", u.getLastLoginTime() == null ? null : u.getLastLoginTime().toString());
            m.put("createdAt", u.getCreateTime() == null ? null : u.getCreateTime().toString());
            out.add(m);
        }
        return out;
    }

    /** 平台级用户列表：不传租户表示全部，关键字匹配用户名 / 显示名 */
    public List<Map<String, Object>> platformUsers(String tenantCode, String keyword) {
        LambdaQueryWrapper<SecUser> w = new LambdaQueryWrapper<SecUser>()
                .eq(SecUser::getDelFlag, 0);
        if (tenantCode != null && !tenantCode.isBlank()) {
            w.eq(SecUser::getTenantId, tenantCode);
        }
        String kw = blankToNull(keyword);
        if (kw != null) {
            w.and(x -> x.like(SecUser::getUsername, kw).or().like(SecUser::getDisplayName, kw));
        }
        w.orderByAsc(SecUser::getTenantId).orderByAsc(SecUser::getUsername);
        Map<String, String> names = tenantNames();
        List<Map<String, Object>> out = new ArrayList<>();
        for (SecUser u : userMapper.selectList(w)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("userId", u.getId());
            m.put("passwordSet", u.getPasswordHash() != null);
            m.put("tenantCode", u.getTenantId());
            m.put("tenantName", names.getOrDefault(u.getTenantId(), u.getTenantId()));
            m.put("username", u.getUsername());
            m.put("displayName", u.getDisplayName());
            m.put("email", u.getEmail());
            m.put("role", u.getRole());
            m.put("status", u.getStatus());
            m.put("plmUserId", u.getPlmUserId());
            m.put("lastLoginTime", u.getLastLoginTime() == null ? null : u.getLastLoginTime().toString());
            m.put("createdAt", u.getCreateTime() == null ? null : u.getCreateTime().toString());
            out.add(m);
        }
        return out;
    }

    /** 平台管理员在控制台创建租户用户（等价于从 PLM 同步一条用户记录） */
    public Map<String, Object> createUser(String tenantCode, String username, String displayName,
                                         String email, String role, String password, AuditActor actor) {
        SecTenant t = findTenant(tenantCode);
        String name = username == null ? "" : username.trim();
        if (!name.matches("[A-Za-z0-9_.-]{2,64}")) {
            throw Errors.biz(Errors.BAD_REQUEST, "用户名只允许 2-64 位字母、数字、下划线、点或短横线");
        }
        String targetRole = (role == null || role.isBlank()) ? "USER" : role.trim().toUpperCase();
        if (!"USER".equals(targetRole) && !"ADMIN".equals(targetRole)) {
            throw Errors.biz(Errors.BAD_REQUEST, "角色只支持 USER / ADMIN");
        }
        SecUser exists = userMapper.selectOne(new LambdaQueryWrapper<SecUser>()
                .eq(SecUser::getTenantId, tenantCode).eq(SecUser::getUsername, name)
                .eq(SecUser::getDelFlag, 0));
        if (exists != null) {
            throw Errors.biz(Errors.CONFLICT, "该租户下已存在用户 " + name);
        }
        SecUser u = new SecUser();
        u.setId(Ids.next("u"));
        u.setTenantId(tenantCode);
        u.setPlmUserId("local-" + name);
        u.setUsername(name);
        u.setPasswordHash(MemberPassword.encode(password));
        u.setDisplayName(displayName == null || displayName.isBlank() ? name : displayName.trim());
        u.setEmail(email == null || email.isBlank() ? null : email.trim());
        u.setRole(targetRole);
        u.setStatus("ACTIVE");
        u.setDelFlag(0);
        u.setCreateBy(actor == null ? null : actor.userId());
        u.setCreateTime(LocalDateTime.now());
        userMapper.insert(u);
        record(actor, tenantCode, "USER_CREATE", "OK", null, null, null, null);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("userId", u.getId());
        out.put("tenantCode", t.getTenantCode());
        out.put("username", u.getUsername());
        out.put("displayName", u.getDisplayName());
        out.put("role", u.getRole());
        out.put("status", u.getStatus());
        out.put("notice", "客户端登录时使用租户标识 " + t.getTenantCode() + " + 用户名 " + name);
        return out;
    }

    @Transactional
    public Map<String, Object> setMemberPassword(String tenantCode, String userId, String password, AuditActor actor) {
        SecUser user = userMapper.selectOne(new LambdaQueryWrapper<SecUser>()
                .eq(SecUser::getTenantId, tenantCode).eq(SecUser::getId, userId).eq(SecUser::getDelFlag, 0));
        if (user == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "该企业下没有此成员");
        user.setPasswordHash(MemberPassword.encode(password));
        user.setUpdateTime(LocalDateTime.now());
        userMapper.updateById(user);
        memberSessions.revokeMember(tenantCode, userId);
        record(actor, tenantCode, "MEMBER_PASSWORD_SET", "OK", null, null, null, null);
        return Map.of("userId", userId);
    }

    /** 启用 / 停用租户用户；停用后该用户无法再登录，已签发的会话在下次校验时失效 */
    @Transactional
    public Map<String, Object> setUserStatus(String tenantCode, String userId, String status, AuditActor actor) {
        String target = status == null ? "" : status.trim().toUpperCase();
        if (!"ACTIVE".equals(target) && !"DISABLED".equals(target)) {
            throw Errors.biz(Errors.BAD_REQUEST, "状态只支持 ACTIVE / DISABLED");
        }
        SecUser u = userMapper.selectOne(new LambdaQueryWrapper<SecUser>()
                .eq(SecUser::getId, userId).eq(SecUser::getTenantId, tenantCode)
                .eq(SecUser::getDelFlag, 0));
        if (u == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "用户不存在或不属于该租户");
        boolean changed = !target.equals(u.getStatus());
        if (changed) {
            u.setStatus(target);
            u.setUpdateBy(actor == null ? null : actor.userId());
            u.setUpdateTime(LocalDateTime.now());
            userMapper.updateById(u);
            if ("DISABLED".equals(target)) memberSessions.revokeMember(tenantCode, userId);
            record(actor, tenantCode, "USER_STATUS", "OK", null, null, null, null);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("userId", u.getId());
        out.put("username", u.getUsername());
        out.put("status", u.getStatus());
        out.put("changed", changed);
        return out;
    }

    public Map<String, Object> createTenant(String tenantCode, String name, String remark,
                                            AuditActor actor) {
        return createTenant(tenantCode, name, remark, null, actor);
    }

    public Map<String, Object> createTenant(String tenantCode, String name, String remark,
                                            String keyMode, AuditActor actor) {
        String code = tenantCode == null ? "" : tenantCode.trim();
        if (!code.matches("[A-Za-z0-9_-]{2,32}")) {
            throw Errors.biz(Errors.BAD_REQUEST, "租户标识只允许 2-32 位字母、数字、下划线或短横线");
        }
        String displayName = (name == null || name.isBlank()) ? code : name.trim();
        if (displayName.length() > 80) {
            throw Errors.biz(Errors.BAD_REQUEST, "租户名称过长");
        }
        SecTenant t = tenants.create(code, displayName, null, "AUTO", 100, remark, keyMode);
        record(actor, code, "TENANT_CREATE", "OK", null, null, null, null);
        boolean serverManaged = TenantService.SERVER_MANAGED.equals(t.getKeyMode());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantCode", t.getTenantCode());
        out.put("name", t.getName());
        out.put("keyMode", t.getKeyMode());
        out.put("remark", t.getRemark());
        out.put("createdAt", t.getCreateTime() == null ? null : t.getCreateTime().toString());
        out.put("kek", serverManaged ? bao.keyState(code) : null);
        out.put("checks", serverManaged
                ? List.of(
                        step("租户记录创建", true, "tenantCode=" + code),
                        step("OpenBao 独立 KEK", bao.keyState(code) != null, bao.keyNameOf(code)),
                        step("租户与 KEK 关联", true, "sec_kek.tenant_id=" + code))
                : List.of(
                        step("租户记录创建", true, "tenantCode=" + code),
                        step("客户端自管 KEK", true, "由 Security Client 生成并持有，服务端不接触"),
                        step("服务端 KEK 跳过", true, "CLIENT_MANAGED 不创建 OpenBao KEK")));
        return out;
    }

    /** 切换租户密钥托管模式：只影响之后的新上传，历史文件保留实际加密模式 */
    public Map<String, Object> setKeyMode(String tenantCode, String keyMode, AuditActor actor) {
        SecTenant before = findTenant(tenantCode);
        String from = TenantService.normalizeKeyMode(before.getKeyMode());
        SecTenant t = tenants.setKeyMode(tenantCode, keyMode);
        String to = TenantService.normalizeKeyMode(t.getKeyMode());
        boolean changed = !from.equals(to);
        if (changed) {
            record(actor, tenantCode, "TENANT_KEY_MODE", "OK", null, null, null, null);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantCode", tenantCode);
        out.put("keyMode", to);
        out.put("previousKeyMode", from);
        out.put("changed", changed);
        out.put("fileCount", files.countByTenant(tenantCode));
        out.put("notice", "已有文件保留各自实际加密模式；新模式仅对后续上传生效");
        return out;
    }

    /** 启用 / 停用租户；停用后该租户下所有文件接口都会被服务端拒绝 */
    public Map<String, Object> setTenantStatus(String tenantCode, String status, AuditActor actor) {
        String target = status == null ? "" : status.trim().toUpperCase();
        if (!"ACTIVE".equals(target) && !"DISABLED".equals(target)) {
            throw Errors.biz(Errors.BAD_REQUEST, "状态只支持 ACTIVE / DISABLED");
        }
        SecTenant t = findTenant(tenantCode);
        if (target.equals(t.getStatus())) {
            Map<String, Object> same = new LinkedHashMap<>();
            same.put("tenantCode", tenantCode);
            same.put("status", t.getStatus());
            same.put("changed", false);
            return same;
        }
        tenants.setStatus(tenantCode, target);
        record(actor, tenantCode, "DISABLED".equals(target) ? "TENANT_DISABLE" : "TENANT_ENABLE",
                "OK", null, null, null, null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantCode", tenantCode);
        out.put("status", target);
        out.put("changed", true);
        out.put("fileCount", files.countByTenant(tenantCode));
        return out;
    }

    public Map<String, Object> rotateKey(String tenantCode, AuditActor actor) {
        requireTenant(tenantCode);
        int version = tenants.rotateKey(tenantCode);
        record(actor, tenantCode, "KEY_ROTATE", "OK", null, null, null, null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantCode", tenantCode);
        out.put("keyName", bao.keyNameOf(tenantCode));
        out.put("newVersion", version);
        out.put("live", bao.keyState(tenantCode));
        out.put("versions", safeVersions(tenantCode));
        return out;
    }

    /**
     * DEK Rewrap：把租户下仍使用旧版本 KEK 包装的 Wrapped DEK 重新包装到最新版本。
     * 只重包装 DEK，不重新加密文件；每个文件先 rewrap 再解包验证，验证通过才更新数据库。
     * 单文件失败即停止，已成功的保留新版本，未处理的保留旧版本。
     */
    public Map<String, Object> rewrap(String tenantCode, AuditActor actor) {
        requireTenant(tenantCode);
        long started = System.currentTimeMillis();
        int target = bao.currentVersion(tenantCode);
        List<SecFile> rows = fileMapper.selectList(new LambdaQueryWrapper<SecFile>()
                .eq(SecFile::getTenantId, tenantCode).eq(SecFile::getDelFlag, 0)
                .eq(SecFile::getKeyMode, TenantService.SERVER_MANAGED)
                .eq(SecFile::getStatus, "ACTIVE").orderByAsc(SecFile::getCreateTime));

        int rewrapped = 0;
        int skipped = 0;
        List<Map<String, Object>> failures = new ArrayList<>();
        for (SecFile f : rows) {
            int current = f.getKeyVersion() == null ? 0 : f.getKeyVersion();
            if (current >= target) {
                skipped++;
                continue;
            }
            try {
                String newWrapped = bao.rewrap(tenantCode, f.getWrappedDek());
                if (newWrapped == null || !newWrapped.startsWith("vault:")) {
                    throw Errors.biz(Errors.DEPENDENCY_UNAVAILABLE, "OpenBao rewrap 返回值异常");
                }
                byte[] dek = bao.unwrap(tenantCode, newWrapped);
                boolean ok = dek != null && dek.length == 32;
                if (dek != null) java.util.Arrays.fill(dek, (byte) 0);
                if (!ok) throw Errors.biz(Errors.DEPENDENCY_UNAVAILABLE, "新 Wrapped DEK 解包校验失败");

                f.setWrappedDek(newWrapped);
                f.setKeyVersion(target);
                f.setUpdateTime(LocalDateTime.now());
                fileMapper.updateById(f);
                rewrapped++;
            } catch (Exception e) {
                String reason = e instanceof Errors.BizException b ? b.getMessage() : e.getClass().getSimpleName();
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("fileId", f.getFileId());
                item.put("fileName", f.getFileName());
                item.put("reason", reason);
                failures.add(item);
                break;
            }
        }

        long cost = System.currentTimeMillis() - started;
        String result = failures.isEmpty() ? "OK" : "FAIL";
        record(actor, tenantCode, "DEK_REWRAP", result, null, null,
                failures.isEmpty() ? null : "REWRAP_PARTIAL",
                failures.isEmpty() ? null
                        : "成功 " + rewrapped + " 个，失败于文件 " + failures.get(0).get("fileId"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantCode", tenantCode);
        out.put("keyName", bao.keyNameOf(tenantCode));
        out.put("targetVersion", target);
        out.put("total", rows.size());
        out.put("rewrapped", rewrapped);
        out.put("skipped", skipped);
        out.put("failed", failures.size());
        out.put("failures", failures);
        out.put("costMs", cost);
        out.put("verified", true);
        return out;
    }

    // ==================== 密钥 ====================

    public Map<String, Object> keyViews() {
        List<SecTenant> tenantRows = tenantMapper.selectList(new LambdaQueryWrapper<SecTenant>()
                .eq(SecTenant::getDelFlag, 0).orderByAsc(SecTenant::getCreateTime));
        List<SecKek> keks = kekMapper.selectList(new LambdaQueryWrapper<SecKek>()
                .eq(SecKek::getDelFlag, 0));

        List<Map<String, Object>> keys = new ArrayList<>();
        for (SecKek k : keks) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("tenantCode", k.getTenantId());
            m.put("tenantName", tenantRows.stream()
                    .filter(t -> t.getTenantCode().equals(k.getTenantId()))
                    .map(SecTenant::getName).findFirst().orElse(k.getTenantId()));
            m.put("keyName", k.getKeyName());
            m.put("mount", k.getMount());
            m.put("algorithm", k.getAlgorithm());
            m.put("dbVersion", k.getKeyVersion());
            m.put("status", k.getStatus());
            m.put("rotateCount", k.getRotateCount());
            m.put("lastRotateTime", k.getLastRotateTime() == null ? null : k.getLastRotateTime().toString());
            m.put("createdAt", k.getCreateTime() == null ? null : k.getCreateTime().toString());
            m.put("keyPath", "transit/keys/" + k.getKeyName());
            m.put("fileCount", files.countByTenant(k.getTenantId()));
            m.put("lastUsedAt", lastUsedAt(k.getTenantId()));
            try {
                m.put("live", bao.keyState(k.getTenantId()));
            } catch (Errors.BizException e) {
                m.put("live", null);
                m.put("liveError", e.getMessage());
            }
            keys.add(m);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("openbaoHealthy", bao.healthy());
        out.put("health", bao.healthInfo());
        out.put("transit", safeTransit(tenantRows.isEmpty() ? null : tenantRows.get(0).getTenantCode()));
        out.put("keys", keys);
        out.put("kekPolicy", "KEK 明文永不离开 OpenBao；页面只展示密钥名、版本与创建时间");
        return out;
    }

    /** 密钥详情：数据库记录 + OpenBao 实时状态 + 版本历史 + 各版本文件用量 */
    public Map<String, Object> keyDetail(String tenantCode) {
        SecTenant t = findTenant(tenantCode);
        SecKek kek = kekMapper.selectOne(new LambdaQueryWrapper<SecKek>()
                .eq(SecKek::getTenantId, tenantCode).eq(SecKek::getDelFlag, 0));
        if (kek == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "租户 KEK 不存在");

        List<SecFile> rows = fileMapper.selectList(new LambdaQueryWrapper<SecFile>()
                .eq(SecFile::getTenantId, tenantCode).eq(SecFile::getDelFlag, 0)
                .eq(SecFile::getStatus, "ACTIVE"));
        Map<Integer, Map<String, Object>> usage = new LinkedHashMap<>();
        for (SecFile f : rows) {
            int v = f.getKeyVersion() == null ? 0 : f.getKeyVersion();
            Map<String, Object> u = usage.computeIfAbsent(v, k -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("keyVersion", k);
                m.put("fileCount", 0L);
                m.put("cipherBytes", 0L);
                return m;
            });
            u.put("fileCount", (Long) u.get("fileCount") + 1);
            u.put("cipherBytes", (Long) u.get("cipherBytes")
                    + (f.getCipherSize() == null ? 0 : f.getCipherSize()));
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantCode", t.getTenantCode());
        out.put("tenantName", t.getName());
        out.put("keyName", kek.getKeyName());
        out.put("mount", kek.getMount());
        out.put("algorithm", kek.getAlgorithm());
        out.put("dbVersion", kek.getKeyVersion());
        out.put("status", kek.getStatus());
        out.put("rotateCount", kek.getRotateCount());
        out.put("lastRotateTime", kek.getLastRotateTime() == null ? null : kek.getLastRotateTime().toString());
        out.put("createdAt", kek.getCreateTime() == null ? null : kek.getCreateTime().toString());
        try {
            out.put("live", bao.keyState(tenantCode));
        } catch (Errors.BizException e) {
            out.put("live", null);
            out.put("liveError", e.getMessage());
        }
        out.put("versions", safeVersions(tenantCode));
        out.put("usage", new ArrayList<>(usage.values()));
        out.put("openbaoHealth", bao.healthInfo());
        out.put("keyPath", "transit/keys/" + kek.getKeyName());
        out.put("fileCount", rows.size());
        out.put("lastUsedAt", lastUsedAt(tenantCode));
        out.put("historyNote", "轮换只影响新生成 DEK 的包装密钥版本；历史文件仍用 Wrapped DEK 中的旧版本解包，Rewrap 后切到最新版本");
        return out;
    }

    private String lastUsedAt(String tenantCode) {
        SecFile latest = fileMapper.selectOne(new LambdaQueryWrapper<SecFile>()
                .eq(SecFile::getTenantId, tenantCode).eq(SecFile::getDelFlag, 0)
                .eq(SecFile::getStatus, "ACTIVE")
                .orderByDesc(SecFile::getUpdateTime).last("limit 1"));
        return latest == null || latest.getUpdateTime() == null
                ? null : latest.getUpdateTime().toString();
    }

    // ==================== 文件 ====================

    /**
     * 平台级文件查询：支持关键字、租户、加密状态、时间范围与分页。
     * tenantCode 为空表示全部租户（平台视角）。
     */
    public Map<String, Object> platformFiles(String tenantCode, String q, String status,
                                             String from, String to, long page, long size) {
        String scoped = blankToNull(tenantCode);
        if (scoped != null) requireTenant(scoped);
        long p = Math.max(1, page);
        long s = Math.min(Math.max(1, size), 200);

        LambdaQueryWrapper<SecFile> w = new LambdaQueryWrapper<SecFile>()
                .eq(SecFile::getDelFlag, 0).eq(SecFile::getStatus, "ACTIVE");
        if (scoped != null) w.eq(SecFile::getTenantId, scoped);
        if (q != null && !q.isBlank()) {
            w.apply("file_name ILIKE {0}", "%" + escapeLike(q.trim()) + "%");
        }
        if ("ENCRYPTED".equalsIgnoreCase(status) || "PLAIN".equalsIgnoreCase(status)) {
            // 与 isEncrypted 一致：客户端包装的 Wrapped DEK 没有 vault: 前缀
            String encrypted = "(COALESCE(wrapped_dek, '') LIKE 'vault:%' OR "
                    + "(key_mode IN ('CLIENT_MANAGED', 'SHARED_KEK') "
                    + "AND BTRIM(COALESCE(wrapped_dek, '')) <> ''))";
            w.apply("ENCRYPTED".equalsIgnoreCase(status) ? encrypted : "NOT " + encrypted);
        } else if (TenantService.CLIENT_MANAGED.equals(status)
                || TenantService.SERVER_MANAGED.equals(status)
                || TenantService.SHARED_KEK.equals(status)) {
            w.eq(SecFile::getKeyMode, status);
        }
        LocalDateTime fromTime = parseTime(from, false);
        LocalDateTime toTime = parseTime(to, true);
        if (fromTime != null) w.ge(SecFile::getCreateTime, fromTime);
        if (toTime != null) w.le(SecFile::getCreateTime, toTime);
        w.orderByDesc(SecFile::getCreateTime);

        List<SecFile> all = fileMapper.selectList(w);
        long total = all.size();
        long start = Math.min((p - 1) * s, total);
        long end = Math.min(start + s, total);
        Map<String, String> names = tenantNames();
        List<Map<String, Object>> records = new ArrayList<>();
        for (SecFile f : all.subList((int) start, (int) end)) {
            records.add(listView(f, names));
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantCode", scoped);
        out.put("total", total);
        out.put("page", p);
        out.put("size", s);
        out.put("records", records);
        return out;
    }

    /** 单租户文件列表（兼容旧接口） */
    public Map<String, Object> listFiles(String tenantCode, long page, long size) {
        requireTenant(tenantCode);
        Map<String, Object> p = files.list(tenantCode, page, size, null);
        @SuppressWarnings("unchecked")
        List<SecFile> rows = (List<SecFile>) p.get("records");
        Map<String, String> names = Map.of(tenantCode, findTenant(tenantCode).getName());
        List<Map<String, Object>> records = new ArrayList<>();
        for (SecFile f : rows) records.add(listView(f, names));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantCode", tenantCode);
        out.put("total", p.get("total"));
        out.put("records", records);
        return out;
    }

    /** 控制台仅能管理自己上传的平台文件，员工文件由上传者在桌面端管理。 */
    public Map<String, Object> shareConsoleFile(String tenantCode, String fileId, boolean shared, AuditActor actor) {
        requireTenant(tenantCode);
        SecFile file = files.require(tenantCode, fileId);
        if (!TenantService.SERVER_MANAGED.equals(file.getKeyMode()) || !actor.userId().equals(file.getUploaderId())) {
            throw Errors.biz(Errors.NO_PERMISSION, "仅支持当前管理员上传的平台托管文件");
        }
        if (fileMapper.setShared(tenantCode, fileId, actor.userId(), shared) != 1) {
            throw Errors.biz(Errors.CONFLICT, "文件已变化，请刷新后重试");
        }
        record(actor, tenantCode, shared ? "SHARE_TENANT" : "UNSHARE_TENANT", "OK", fileId, file.getFileName(), null, null);
        return Map.of("tenantShared", shared);
    }

    public Map<String, Object> fileDetail(String tenantCode, String fileId) {
        requireTenant(tenantCode);
        SecFile f = files.require(tenantCode, fileId);
        Map<String, Object> out = detailView(tenantCode, f);
        out.put("timeline", auditSearch(tenantCode, null, null, null, fileId, null, null, 1, 30)
                .get("records"));
        return out;
    }

    /**
     * 上传并加密：明文流经服务端，使用租户 KEK 派生 DEK（OpenBao datakey），
     * 以 AES-256-GCM 分块加密后写入密文存储。
     *
     * <p>上传大小限制与文件类型限制取自平台设置，在服务端真实生效。</p>
     */
    public Map<String, Object> upload(String tenantCode, String fileName, long declaredSize,
                                      InputStream plainIn, AuditActor actor) {
        SecTenant tenant = requireTenant(tenantCode);
        String safeName = sanitizeFileName(fileName);
        String fileId = Ids.next("f");
        long maxBytes = settings.maxUploadBytes();
        try {
            if (declaredSize > maxBytes) {
                throw Errors.biz(Errors.TOO_LARGE,
                        "文件超过上传大小限制（" + settings.maxUploadMb() + " MB）");
            }
            if (!settings.extensionAllowed(safeName)) {
                throw Errors.biz(Errors.BAD_REQUEST,
                        "当前平台不允许上传该类型文件，允许：" + settings.allowedExtensionsText());
            }
            InputStream limited = new LimitedInputStream(plainIn, maxBytes);
            if (TenantService.CLIENT_MANAGED.equals(tenant.getKeyMode())) {
                throw Errors.biz(Errors.CONFLICT, "客户自管企业请从桌面客户端上传");
            }
            SecFile f = files.upload(tenant.getTenantCode(), fileId, safeName, null, null, null,
                    actor == null ? "platform-admin" : actor.userId(), "NORMAL", limited, declaredSize);

            // 回读数据库，确认 Wrapped DEK 真的落库（不是内存对象）
            SecFile db = fileMapper.selectOne(new LambdaQueryWrapper<SecFile>()
                    .eq(SecFile::getTenantId, tenant.getTenantCode())
                    .eq(SecFile::getFileId, fileId).eq(SecFile::getDelFlag, 0));
            boolean wrappedSaved = db != null && isEncrypted(db);
            boolean cipherSaved = store.exists(f.getObjectKey())
                    && store.size(f.getObjectKey()) == f.getCipherSize();
            boolean looksLikeTrd1 = cipherHeadIsTrd1(f.getObjectKey());

            record(actor, tenant.getTenantCode(), "ENCRYPT", "OK", f.getFileId(), f.getFileName(),
                    null, null);

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("file", detailView(tenant.getTenantCode(), f));
            List<Map<String, Object>> checks = new ArrayList<>();
            checks.add(step("文件校验", true,
                    "大小 " + f.getPlainSize() + " 字节（限制 " + settings.maxUploadMb()
                            + " MB），类型 " + settings.allowedExtensionsText()));
            checks.add(step("生成文件 DEK", wrappedSaved,
                    "OpenBao transit/datakey/plaintext，256 bit，key=" + f.getKeyName()
                            + " v" + f.getKeyVersion()));
            checks.add(step("AES-256-GCM 加密", "AES-256-GCM".equals(f.getAlgorithm()),
                    "TRD1 容器，块大小 " + f.getChunkSize() + " 字节，共 " + f.getChunkCount() + " 块"));
            checks.add(step("Wrapped DEK 保存", wrappedSaved,
                    "sec_file.wrapped_dek = " + shorten(f.getWrappedDek(), 42)));
            checks.add(step("文件密文保存", cipherSaved && looksLikeTrd1,
                    "objectKey=" + f.getObjectKey()
                            + "，密文 " + f.getCipherSize() + " 字节"));
            out.put("checks", checks);
            out.put("cipherPath", cipherPath(f.getObjectKey()));
            return out;
        } catch (Errors.BizException e) {
            record(actor, tenant.getTenantCode(), "ENCRYPT", "FAIL", fileId, safeName,
                    String.valueOf(e.getCode()), e.getMessage());
            throw e;
        } catch (Exception e) {
            record(actor, tenant.getTenantCode(), "ENCRYPT", "FAIL", fileId, safeName,
                    String.valueOf(Errors.INTERNAL), e.getClass().getSimpleName());
            throw Errors.biz(Errors.INTERNAL, "加密上传失败");
        }
    }

    /** 下载并解密：真实解包 DEK、真实解密、真实 SHA-256 校验 */
    public DecryptResult decrypt(String tenantCode, String fileId, AuditActor actor) {
        requireTenant(tenantCode);
        SecFile f = files.require(tenantCode, fileId);
        boolean team = TenantService.SHARED_KEK.equals(f.getKeyMode());
        long started = System.currentTimeMillis();
        boolean clientManaged = "CLIENT_MANAGED".equalsIgnoreCase(String.valueOf(f.getKeyMode()));
        try {
            byte[] plain;
            if (team) {
                plain = deliveries.request(f, actor.userId());
            } else if (clientManaged) {
                // 客户自管：KEK 在客户端，服务端必须先向归属设备申请授权，拿到本次 DEK
                String deviceId = clientKeks.deviceOf(tenantCode, f.getClientKekId(),
                        f.getClientKekVersion());
                byte[] dek = channel.requestDek(tenantCode, f, deviceId, "DOWNLOAD", "CONSOLE",
                        "控制台请求解密文件", actor == null ? null : actor.ip());
                try (InputStream cipher = files.openCipher(f)) {
                    plain = crypto.decryptBytesWithDek(cipher, dek);
                } finally {
                    java.util.Arrays.fill(dek, (byte) 0);
                }
            } else {
                try (InputStream cipher = files.openCipher(f)) {
                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    crypto.decryptTo(tenantCode, f.getWrappedDek(), cipher, out);
                    plain = out.toByteArray();
                }
            }
            String sha = sha256Hex(plain);
            boolean integrityOk = f.getPlainSha256() != null
                    && f.getPlainSha256().equalsIgnoreCase(sha);
            if (!integrityOk) {
                throw Errors.biz(Errors.INTERNAL, "解密结果 SHA-256 与记录不一致");
            }
            long cost = System.currentTimeMillis() - started;
            record(actor, tenantCode, "DECRYPT", "OK", f.getFileId(), f.getFileName(), null, null);
            String keyName = team ? f.getSharedKekId() : clientManaged ? f.getClientKekId() : f.getKeyName();
            Integer keyVersion = team ? f.getSharedKekVersion() : clientManaged ? f.getClientKekVersion() : f.getKeyVersion();
            return new DecryptResult(plain, f.getFileName(), sha, true,
                    keyName, keyVersion == null ? 0 : keyVersion, cost, f.getCipherSize());
        } catch (Errors.BizException e) {
            record(actor, tenantCode, "DECRYPT", "FAIL", f.getFileId(), f.getFileName(),
                    String.valueOf(e.getCode()), e.getMessage());
            throw e;
        } catch (Exception e) {
            record(actor, tenantCode, "DECRYPT", "FAIL", f.getFileId(), f.getFileName(),
                    String.valueOf(Errors.INTERNAL), e.getClass().getSimpleName());
            throw Errors.biz(Errors.INTERNAL, "解密失败");
        }
    }

    public byte[] cipherBytes(String tenantCode, String fileId) {
        requireTenant(tenantCode);
        SecFile f = files.require(tenantCode, fileId);
        try (InputStream in = files.openCipher(f)) {
            return in.readAllBytes();
        } catch (Exception e) {
            throw Errors.biz(Errors.INTERNAL, "读取密文失败");
        }
    }

    public Map<String, Object> deleteFile(String tenantCode, String fileId, AuditActor actor) {
        requireTenant(tenantCode);
        SecFile f = files.delete(tenantCode, fileId);
        record(actor, tenantCode, "FILE_DELETE", "OK", f.getFileId(), f.getFileName(), null, null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("fileId", fileId);
        out.put("deleted", true);
        out.put("cipherRemoved", !store.exists(f.getObjectKey()));
        return out;
    }

    /**
     * 批量删除：逐个处理，单个失败不影响其余。
     *
     * <p>每个文件按自身 tenant_id 定位（前端传入的租户只用于限定范围），
     * 删除即软删元数据 + 移除对象存储中的密文，操作全部写入审计。</p>
     */
    public Map<String, Object> deleteFiles(List<String> fileIds, String tenantCode, AuditActor actor) {
        if (fileIds == null || fileIds.isEmpty()) {
            throw Errors.biz(Errors.BAD_REQUEST, "请选择要删除的文件");
        }
        if (fileIds.size() > 200) {
            throw Errors.biz(Errors.BAD_REQUEST, "单次最多删除 200 个文件");
        }
        int deleted = 0;
        List<Map<String, Object>> failures = new ArrayList<>();
        for (String raw : fileIds) {
            String fileId = raw == null ? null : raw.trim();
            if (fileId == null || fileId.isEmpty()) continue;
            SecFile f = null;
            try {
                f = fileMapper.selectOne(new LambdaQueryWrapper<SecFile>()
                        .eq(SecFile::getFileId, fileId).eq(SecFile::getDelFlag, 0)
                        .eq(SecFile::getStatus, "ACTIVE"));
                if (f == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "文件不存在或已删除");
                if (tenantCode != null && !tenantCode.isBlank() && !tenantCode.equals(f.getTenantId())) {
                    throw Errors.biz(Errors.CROSS_TENANT, "文件不属于当前租户");
                }
                files.delete(f.getTenantId(), fileId);
                record(actor, f.getTenantId(), "FILE_DELETE", "OK", fileId, f.getFileName(), null, null);
                deleted++;
            } catch (Errors.BizException e) {
                Map<String, Object> fail = new LinkedHashMap<>();
                fail.put("fileId", fileId);
                fail.put("code", e.getCode());
                fail.put("message", e.getMessage());
                failures.add(fail);
                record(actor, f == null ? tenantCode : f.getTenantId(), "FILE_DELETE", "FAIL",
                        fileId, f == null ? null : f.getFileName(),
                        String.valueOf(e.getCode()), e.getMessage());
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", fileIds.size());
        out.put("deleted", deleted);
        out.put("failed", failures.size());
        out.put("failures", failures);
        return out;
    }

    // ==================== 设备 ====================

    /** 平台级设备列表：设备被吊销后无法自行重新注册，管理员可在此恢复 */
    public List<Map<String, Object>> deviceViews(String tenantCode) {
        return deviceMapper.consoleDevices(tenantCode == null ? "" : tenantCode.trim());
    }

    /** 恢复被吊销（禁用）的设备 */
    public Map<String, Object> enableDevice(String tenantCode, String deviceId, AuditActor actor) {
        SecDevice d = deviceMapper.selectOne(new LambdaQueryWrapper<SecDevice>()
                .eq(SecDevice::getId, deviceId).eq(SecDevice::getTenantId, tenantCode)
                .eq(SecDevice::getDelFlag, 0));
        if (d == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "设备不存在或不属于该租户");
        boolean changed = !"ACTIVE".equals(d.getStatus());
        if (changed) {
            d.setStatus("ACTIVE");
            d.setUpdateTime(LocalDateTime.now());
            deviceMapper.updateById(d);
            record(actor, tenantCode, "DEVICE_ENABLE", "OK", null, null, null, null);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("deviceId", d.getId());
        out.put("deviceName", d.getDeviceName());
        out.put("status", d.getStatus());
        out.put("changed", changed);
        return out;
    }

    // ==================== 审计 ====================

    /** 统一写入审计：操作主体与来源 IP 由会话提供，前端无法伪造 */
    private void record(AuditActor actor, String tenantCode, String operation, String result,
                        String fileId, String fileName, String errorCode, String errorMessage) {
        String user = actor == null || actor.userId() == null ? "platform-admin" : actor.userId();
        audit.record(tenantCode, operation, result, user, user, null, null,
                fileId, fileName, null, null, null, actor == null ? null : actor.ip(), null, null,
                errorCode, errorMessage);
    }

    /** 平台级操作留痕（设置修改、临时文件清理、登录等） */
    public void auditEvent(String tenantCode, String operation, String result,
                           AuditActor actor, String errorCode, String message) {
        record(actor, tenantCode, operation, result, null, null, errorCode, message);
    }

    public List<Map<String, Object>> auditRows(String tenantCode, int limit) {
        Map<String, Object> page = auditSearch(tenantCode, null, null, null, null, null, null,
                1, limit <= 0 ? AUDIT_DEFAULT_LIMIT : Math.min(limit, 500));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) page.get("records");
        return rows;
    }

    /**
     * 审计查询：时间范围、租户、操作类型、结果、操作主体、文件。
     * 审计记录只由后端写入，前端无法提交操作结果。
     */
    public Map<String, Object> auditSearch(String tenantCode, String operation, String result,
                                           String operator, String fileId, String from, String to,
                                           long page, long size) {
        String scoped = blankToNull(tenantCode);
        // 审计查询允许查看已停用租户的历史记录（管理视角），只校验租户存在
        if (scoped != null) findTenant(scoped);
        long p = Math.max(1, page);
        long s = Math.min(Math.max(1, size), 500);

        LambdaQueryWrapper<SecAuditLog> w = new LambdaQueryWrapper<>();
        if (scoped != null) w.eq(SecAuditLog::getTenantId, scoped);
        if (operation != null && !operation.isBlank() && !"ALL".equalsIgnoreCase(operation)) {
            w.eq(SecAuditLog::getOperation, operation.trim().toUpperCase());
        }
        if (result != null && !result.isBlank() && !"ALL".equalsIgnoreCase(result)) {
            w.eq(SecAuditLog::getResult, result.trim().toUpperCase());
        }
        if (operator != null && !operator.isBlank()) {
            w.and(x -> x.like(SecAuditLog::getUserId, operator.trim())
                    .or().like(SecAuditLog::getUsername, operator.trim()));
        }
        if (fileId != null && !fileId.isBlank()) {
            w.eq(SecAuditLog::getFileId, fileId.trim());
        }
        LocalDateTime fromTime = parseTime(from, false);
        LocalDateTime toTime = parseTime(to, true);
        if (fromTime != null) w.ge(SecAuditLog::getCreateTime, fromTime);
        if (toTime != null) w.le(SecAuditLog::getCreateTime, toTime);
        w.orderByDesc(SecAuditLog::getCreateTime);

        List<SecAuditLog> all = auditMapper.selectList(w);
        long total = all.size();
        long start = Math.min((p - 1) * s, total);
        long end = Math.min(start + s, total);
        Map<String, String> names = tenantNames();
        List<Map<String, Object>> records = new ArrayList<>();
        for (SecAuditLog a : all.subList((int) start, (int) end)) {
            records.add(auditView(a, names));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantCode", scoped);
        out.put("total", total);
        out.put("page", p);
        out.put("size", s);
        out.put("records", records);
        return out;
    }

    public Map<String, Object> auditDetail(String id) {
        SecAuditLog a = auditMapper.selectById(id);
        if (a == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "审计记录不存在");
        return auditView(a, tenantNames());
    }

    // ==================== 内部 ====================

    private Map<String, Object> kekView(String tenantCode, SecKek kek) {
        Map<String, Object> km = new LinkedHashMap<>();
        km.put("keyName", kek == null ? bao.keyNameOf(tenantCode) : kek.getKeyName());
        km.put("dbVersion", kek == null ? null : kek.getKeyVersion());
        km.put("rotateCount", kek == null ? 0 : kek.getRotateCount());
        km.put("lastRotateTime", kek == null || kek.getLastRotateTime() == null
                ? null : kek.getLastRotateTime().toString());
        km.put("status", kek == null ? "MISSING" : kek.getStatus());
        try {
            km.put("live", bao.keyState(tenantCode));
        } catch (Errors.BizException e) {
            km.put("live", null);
            km.put("liveError", e.getMessage());
        }
        return km;
    }

    private List<Map<String, Object>> safeVersions(String tenantCode) {
        try {
            return bao.keyVersions(tenantCode);
        } catch (Errors.BizException e) {
            return List.of();
        }
    }

    private Map<String, String> tenantNames() {
        Map<String, String> m = new LinkedHashMap<>();
        for (SecTenant t : tenantMapper.selectList(new LambdaQueryWrapper<SecTenant>()
                .eq(SecTenant::getDelFlag, 0))) {
            m.put(t.getTenantCode(), t.getName());
        }
        return m;
    }

    private boolean isEncrypted(SecFile f) {
        String dek = f.getWrappedDek();
        if (dek == null || dek.isBlank()) return false;
        // 客户端包装（单机 KEK / 企业共享 KEK）的 Wrapped DEK 不以 vault: 开头，但同样是加密入库
        String mode = String.valueOf(f.getKeyMode());
        if ("CLIENT_MANAGED".equalsIgnoreCase(mode) || "SHARED_KEK".equalsIgnoreCase(mode)) return true;
        return dek.startsWith("vault:");
    }

    private Map<String, Object> listView(SecFile f, Map<String, String> names) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("fileId", f.getFileId());
        m.put("tenantId", f.getTenantId());
        m.put("tenantName", names.getOrDefault(f.getTenantId(), f.getTenantId()));
        m.put("fileName", f.getFileName());
        m.put("fileVersion", f.getFileVersion() == null ? 1 : f.getFileVersion());
        m.put("plainSize", f.getPlainSize());
        m.put("cipherSize", f.getCipherSize());
        m.put("algorithm", f.getAlgorithm());
        boolean client = TenantService.CLIENT_MANAGED.equals(f.getKeyMode());
        boolean shared = TenantService.SHARED_KEK.equals(f.getKeyMode());
        m.put("keyMode", f.getKeyMode());
        m.put("tenantShared", Boolean.TRUE.equals(f.getTenantShared()));
        m.put("keyName", shared ? f.getSharedKekId()
                : (client ? f.getClientKekId() : f.getKeyName()));
        m.put("keyVersion", shared ? f.getSharedKekVersion()
                : (client ? f.getClientKekVersion() : f.getKeyVersion()));
        m.put("plainSha256", f.getPlainSha256());
        m.put("encrypted", isEncrypted(f));
        m.put("createdAt", f.getCreateTime() == null ? null : f.getCreateTime().toString());
        return m;
    }

    private Map<String, Object> detailView(String tenantCode, SecFile f) {
        Map<String, Object> m = listView(f, Map.of(tenantCode, findTenant(tenantCode).getName()));
        boolean client = TenantService.CLIENT_MANAGED.equals(f.getKeyMode());
        boolean shared = TenantService.SHARED_KEK.equals(f.getKeyMode());
        m.put("objectKey", f.getObjectKey());
        m.put("cipherPath", cipherPath(f.getObjectKey()));
        m.put("bucket", f.getBucket());
        m.put("formatVersion", f.getFormatVersion());
        m.put("chunkSize", f.getChunkSize());
        m.put("chunkCount", f.getChunkCount());
        m.put("status", f.getStatus());
        m.put("uploaderId", f.getUploaderId());
        m.put("wrappedDek", f.getWrappedDek());
        m.put("dekStatus", isEncrypted(f) ? "WRAPPED" : "MISSING");
        m.put("keyPath", (client || shared) ? null : "transit/keys/" + f.getKeyName());
        m.put("chain", List.of(
                label("文件", f.getFileName() + " · v" + (f.getFileVersion() == null ? 1 : f.getFileVersion())
                        + " · " + f.getPlainSize() + " 字节"),
                label("DEK", "独立数据密钥 · " + f.getAlgorithm() + " · Wrapped: "
                        + shorten(f.getWrappedDek(), 26)),
                label("KEK", m.get("keyName") + " · v" + m.get("keyVersion")),
                shared ? label("企业共享 KEK", "KEK 只在成员客户端密钥包中，服务端无任何私钥")
                        : (client ? label("客户自管", "解密需向持有该密钥的客户端申请授权")
                                : label("OpenBao", "transit/keys/" + f.getKeyName()))));
        return m;
    }

    private Map<String, Object> auditView(SecAuditLog a, Map<String, String> names) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", a.getId());
        m.put("tenantId", a.getTenantId());
        m.put("tenantName", a.getTenantId() == null ? null
                : names.getOrDefault(a.getTenantId(), a.getTenantId()));
        m.put("operation", a.getOperation());
        m.put("result", a.getResult());
        m.put("userId", a.getUserId());
        m.put("username", a.getUsername());
        m.put("fileId", a.getFileId());
        m.put("fileName", a.getFileName());
        m.put("errorCode", a.getErrorCode());
        m.put("errorMessage", a.getErrorMessage());
        m.put("clientIp", a.getClientIp());
        m.put("createdAt", a.getCreateTime() == null ? null : a.getCreateTime().toString());
        return m;
    }

    private String cipherPath(String objectKey) {
        if (store instanceof LocalFileObjectStore local) return local.absolutePath(objectKey);
        return store.backend() + "/" + objectKey;
    }

    private long cipherBytesOf(String tenantCode) {
        return fileMapper.selectList(new LambdaQueryWrapper<SecFile>()
                        .eq(SecFile::getTenantId, tenantCode).eq(SecFile::getDelFlag, 0)
                        .eq(SecFile::getStatus, "ACTIVE"))
                .stream().mapToLong(f -> f.getCipherSize() == null ? 0 : f.getCipherSize()).sum();
    }

    private boolean cipherHeadIsTrd1(String objectKey) {
        try (InputStream in = store.get(objectKey)) {
            byte[] head = in.readNBytes(4);
            return head.length == 4 && head[0] == 'T' && head[1] == 'R' && head[2] == 'D' && head[3] == '1';
        } catch (Exception e) {
            return false;
        }
    }

    private Map<String, Object> safeTransit(String probeTenant) {
        try {
            return bao.transitState(probeTenant);
        } catch (Exception e) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("mounted", false);
            m.put("reachable", false);
            m.put("reason", e.getClass().getSimpleName());
            return m;
        }
    }

    private boolean dbHealthy() {
        try {
            tenantMapper.selectCount(null);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static Map<String, Object> step(String name, boolean ok, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("step", name);
        m.put("ok", ok);
        m.put("detail", detail);
        return m;
    }

    private static Map<String, Object> label(String name, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("detail", detail);
        return m;
    }

    private static String blankToNull(String s) {
        return (s == null || s.isBlank()) ? null : s.trim();
    }

    private static String escapeLike(String s) {
        return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    /** 支持 yyyy-MM-dd、yyyy-MM-dd HH:mm、ISO 日期时间三种写法 */
    private static LocalDateTime parseTime(String s, boolean endOfDay) {
        if (s == null || s.isBlank()) return null;
        String v = s.trim().replace(' ', 'T');
        try {
            if (v.length() == 10) {
                LocalDate d = LocalDate.parse(v);
                return endOfDay ? d.atTime(23, 59, 59) : d.atStartOfDay();
            }
            if (v.length() == 16) v = v + ":00";
            return LocalDateTime.parse(v);
        } catch (Exception e) {
            throw Errors.biz(Errors.BAD_REQUEST, "时间格式不正确：" + s);
        }
    }

    private static String sanitizeFileName(String name) {
        if (name == null || name.isBlank()) return "unnamed";
        String n = name.replace('\\', '/');
        int i = n.lastIndexOf('/');
        if (i >= 0) n = n.substring(i + 1);
        n = n.replace("\"", "").replace("\r", "").replace("\n", "").trim();
        if (n.isEmpty()) n = "unnamed";
        return n.length() > 200 ? n.substring(0, 200) : n;
    }

    private static String shorten(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max) + "...";
    }

    private static String sha256Hex(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (Exception e) {
            throw Errors.biz(Errors.INTERNAL, "摘要计算失败");
        }
    }
}
