package com.mileworks.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.mileworks.security.auth.GrantCrypto;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.Ids;
import com.mileworks.security.entity.SecKekEnvelope;
import com.mileworks.security.entity.SecSharedKek;
import com.mileworks.security.entity.SecUser;
import com.mileworks.security.entity.SecUserKey;
import com.mileworks.security.entity.SecUserKeyBackup;
import com.mileworks.security.mapper.SecKekEnvelopeMapper;
import com.mileworks.security.mapper.SecSharedKekMapper;
import com.mileworks.security.mapper.SecUserKeyBackupMapper;
import com.mileworks.security.mapper.SecUserKeyMapper;
import com.mileworks.security.mapper.SecUserMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

import java.security.PublicKey;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 模式二：企业共享 KEK + 每用户密钥包。
 *
 * <p>安全边界（服务端必须守住）：</p>
 * <ul>
 *   <li>服务端只保存公钥、密钥包密文、私钥备份密文，永远不接触 KEK / 私钥明文；</li>
 *   <li>密钥包只能由成员用自己的私钥解开，服务端无法代解；</li>
 *   <li>服务端无法解密 SHARED_KEK 文件，只能转发已授权的 Wrapped DEK。</li>
 * </ul>
 *
 * <p>能力边界（业务事实，需在界面与文档中如实说明）：密钥包一旦分发，
 * 服务端无法阻止持有者事后解密其已获得的旧 KEK 与旧密文；撤销只能影响后续分发。</p>
 */
@Slf4j
@Service
public class SharedKeyService {

    private static final String KEY_ALGORITHM = "RSA-OAEP-SHA256";
    private static final String KEK_ALGORITHM = "AES-256-GCM";
    private static final int MAX_ENVELOPE_B64 = 4096;
    private static final int MAX_BACKUP_B64 = 65536;

    private final SecUserKeyMapper userKeyMapper;
    private final SecSharedKekMapper sharedKekMapper;
    private final SecKekEnvelopeMapper envelopeMapper;
    private final SecUserKeyBackupMapper backupMapper;
    private final SecUserMapper userMapper;
    private final JdbcTemplate jdbc;
    private final TenantService tenants;

    public SharedKeyService(SecUserKeyMapper userKeyMapper, SecSharedKekMapper sharedKekMapper,
                            SecKekEnvelopeMapper envelopeMapper, SecUserKeyBackupMapper backupMapper,
                            SecUserMapper userMapper, JdbcTemplate jdbc, TenantService tenants) {
        this.userKeyMapper = userKeyMapper;
        this.sharedKekMapper = sharedKekMapper;
        this.envelopeMapper = envelopeMapper;
        this.backupMapper = backupMapper;
        this.userMapper = userMapper;
        this.jdbc = jdbc;
        this.tenants = tenants;
    }

    // ==================== 用户身份公钥 ====================

    /** 登记/更新本机用户公钥；指纹变化时版本递增，旧版本保留供历史密钥包核对。 */
    @Transactional
    public Map<String, Object> registerIdentity(String tenantId, String userId,
                                                String publicKeyB64, String algorithm) {
        if (publicKeyB64 == null || publicKeyB64.isBlank()) {
            throw Errors.biz(Errors.BAD_REQUEST, "缺少用户公钥");
        }
        String alg = algorithm == null || algorithm.isBlank() ? KEY_ALGORITHM : algorithm.trim();
        if (!KEY_ALGORITHM.equals(alg)) {
            throw Errors.biz(Errors.BAD_REQUEST, "用户密钥算法仅支持 " + KEY_ALGORITHM);
        }
        PublicKey pub = GrantCrypto.parsePublicKey(publicKeyB64);
        String fingerprint = GrantCrypto.fingerprint(pub);

        SecUserKey current = activeKey(tenantId, userId);
        if (current != null) {
            if (fingerprint.equals(current.getFingerprint())) {
                return identityView(current);
            }
            throw Errors.biz(Errors.CONFLICT, "已登记个人身份，请申请新设备或恢复原密钥");
        }
        int nextVersion = current == null ? 1 : (current.getKeyVersion() == null ? 1 : current.getKeyVersion()) + 1;
        SecUserKey k = new SecUserKey();
        k.setId(Ids.next("uk"));
        k.setTenantId(tenantId);
        k.setUserId(userId);
        k.setAlgorithm(alg);
        k.setPublicKey(publicKeyB64);
        k.setFingerprint(fingerprint);
        k.setKeyVersion(nextVersion);
        k.setStatus("ACTIVE");
        k.setDelFlag(0);
        k.setCreateTime(LocalDateTime.now());
        userKeyMapper.insert(k);
        log.info("用户身份公钥已登记: tenant={}, user={}, v{}, fp={}", tenantId, userId, nextVersion, fingerprint);
        return identityView(k);
    }

    /** 旧版已创建密钥但未启用自管时，明确切换，保留原版本链。 */
    @Transactional
    public Map<String, Object> activate(SessionService.Session session) {
        String tenant = session.tenantId();
        String user = session.userId();
        requireAdmin(tenant, user, "仅企业管理员可以启用自管");
        SecSharedKek key = activeKek(tenant);
        if (key == null || activeBackup(tenant, user) == null) {
            throw Errors.biz(Errors.CONFLICT, "请先完成企业恢复备份");
        }
        requireActiveEnvelope(tenant, user, session.deviceId(), key.getKekId(), key.getKekVersion());
        SecUserKey primary = activeKey(tenant, user);
        if (primary == null || !hasEnvelope(tenant, user, key.getKekId(), key.getKekVersion(), primary.getFingerprint())) {
            throw Errors.biz(Errors.CONFLICT, "恢复身份尚未获得当前密钥包");
        }
        tenants.setKeyMode(tenant, TenantService.CLIENT_MANAGED);
        return Map.of("tenantMode", TenantService.CLIENT_MANAGED);
    }

    public SecUserKey activeKey(String tenantId, String userId) {
        return userKeyMapper.selectOne(new LambdaQueryWrapper<SecUserKey>()
                .eq(SecUserKey::getTenantId, tenantId)
                .eq(SecUserKey::getUserId, userId)
                .eq(SecUserKey::getStatus, "ACTIVE")
                .eq(SecUserKey::getDelFlag, 0)
                .orderByDesc(SecUserKey::getKeyVersion)
                .last("limit 1"));
    }

    /** 当前登录账号的模式二状态：身份公钥、备份状态、共享 KEK 与我自己的密钥包。 */
    public Map<String, Object> me(String tenantId, String userId, String deviceId) {
        SecUser user = userMapper.selectById(userId);
        SecUserKey key = activeKey(tenantId, userId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("userId", userId);
        out.put("username", user == null ? null : user.getUsername());
        out.put("displayName", user == null ? null : user.getDisplayName());
        out.put("role", user == null ? null : user.getRole());
        out.put("identity", key == null ? null : identityView(key));
        out.put("hasBackup", activeBackup(tenantId, userId) != null);
        out.put("tenantMode", tenants.keyModeOf(tenantId));
        out.put("shared", sharedView(tenantId, userId, deviceFingerprint(tenantId, userId, deviceId)));
        return out;
    }

    // ==================== 成员与密钥包 ====================

    /** 租户成员及其公钥/密钥包状态（公钥本身是公开信息，用于管理员分发密钥包）。 */
    public List<Map<String, Object>> members(String tenantId) {
        SecSharedKek active = activeKek(tenantId);
        List<SecUser> users = userMapper.selectList(new LambdaQueryWrapper<SecUser>()
                .eq(SecUser::getTenantId, tenantId)
                .eq(SecUser::getDelFlag, 0)
                .orderByAsc(SecUser::getCreateTime));
        Map<String, SecKekEnvelope> envelopes = new HashMap<>();
        if (active != null) {
            for (SecKekEnvelope e : envelopesOf(tenantId, active.getKekId(), active.getKekVersion())) {
                envelopes.put(e.getUserId(), e);
            }
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (SecUser u : users) {
            SecUserKey k = activeKey(tenantId, u.getId());
            SecKekEnvelope e = envelopes.get(u.getId());
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("userId", u.getId());
            m.put("username", u.getUsername());
            m.put("displayName", u.getDisplayName());
            m.put("role", u.getRole());
            m.put("status", u.getStatus());
            m.put("hasKey", k != null);
            m.put("publicKey", k == null ? null : k.getPublicKey());
            m.put("fingerprint", k == null ? null : k.getFingerprint());
            m.put("keyVersion", k == null ? null : k.getKeyVersion());
            m.put("hasEnvelope", e != null && "ACTIVE".equals(e.getStatus()));
            m.put("envelopeStatus", e == null ? "NONE" : e.getStatus());
            out.add(m);
        }
        return out;
    }

    /**
     * 创建/登记共享 KEK 版本（同时提交该版本的全部密钥包）。
     *
     * <p>首次创建需管理员已备份个人密钥；已存在 KEK 时
     * 只有企业管理员可以新增版本（轮换）。</p>
     */
    @Transactional
    public Map<String, Object> createVersion(String tenantId, String actorId, String kekId,
                                             int kekVersion, String algorithm,
                                             List<Map<?, ?>> envelopes) {
        if (kekId == null || !kekId.matches("[A-Za-z0-9._-]{4,64}")) {
            throw Errors.biz(Errors.BAD_REQUEST, "kekId 缺失或格式非法");
        }
        if (kekVersion < 1) throw Errors.biz(Errors.BAD_REQUEST, "kekVersion 必须 >= 1");
        String alg = algorithm == null || algorithm.isBlank() ? KEK_ALGORITHM : algorithm.trim();
        if (!KEK_ALGORITHM.equals(alg)) throw Errors.biz(Errors.BAD_REQUEST, "共享 KEK 仅支持 " + KEK_ALGORITHM);
        if (envelopes == null || envelopes.isEmpty()) {
            throw Errors.biz(Errors.BAD_REQUEST, "创建共享 KEK 必须同时提交密钥包");
        }

        requireAdmin(tenantId, actorId, "仅企业管理员可启用或更新企业加密");
        if (activeBackup(tenantId, actorId) == null) {
            throw Errors.biz(Errors.CONFLICT, "请先保存管理员恢复凭据");
        }
        List<SecSharedKek> history = history(tenantId, kekId);
        // 一个企业只允许一把共享 KEK；换编号等同于另起一套密钥体系，必须显式禁止
        SecSharedKek tenantActive = activeKek(tenantId);
        if (tenantActive != null && !kekId.equals(tenantActive.getKekId())) {
            throw Errors.biz(Errors.CONFLICT,
                    "本企业已存在共享密钥 " + tenantActive.getKekId() + "，不允许再创建第二把");
        }
        int maxVersion = history.stream().mapToInt(h -> h.getKekVersion() == null ? 0 : h.getKekVersion())
                .max().orElse(0);
        if (maxVersion == 0) {
            if (kekVersion != 1) throw Errors.biz(Errors.BAD_REQUEST, "首次创建共享 KEK 必须从版本 1 开始");
        } else {
            requireAdmin(tenantId, actorId, "只有企业管理员可以轮换共享 KEK");
            if (kekVersion != maxVersion + 1) {
                throw Errors.biz(Errors.BAD_REQUEST, "新版本必须为 v" + (maxVersion + 1));
            }
            for (SecSharedKek h : history) {
                if ("ACTIVE".equals(h.getStatus())) {
                    h.setStatus("RETIRED");
                    h.setUpdateTime(LocalDateTime.now());
                    sharedKekMapper.updateById(h);
                }
            }
        }

        SecSharedKek k = new SecSharedKek();
        k.setId(Ids.next("skek"));
        k.setTenantId(tenantId);
        k.setKekId(kekId);
        k.setKekVersion(kekVersion);
        k.setAlgorithm(alg);
        k.setStatus("ACTIVE");
        k.setCreatedBy(actorId);
        k.setRotatedFromVersion(maxVersion == 0 ? null : maxVersion);
        k.setDelFlag(0);
        k.setCreateTime(LocalDateTime.now());
        sharedKekMapper.insert(k);

        boolean actorHasEnvelope = false;
        for (Map<?, ?> raw : envelopes) {
            String uid = str(raw, "userId");
            String envelope = str(raw, "envelope");
            String fingerprint = str(raw, "keyFingerprint");
            if (uid == null || uid.isBlank()) throw Errors.biz(Errors.BAD_REQUEST, "密钥包缺少 userId");
            if (maxVersion == 0) {
                SecUserKey target = activeKey(tenantId, actorId);
                if (!uid.equals(actorId) || target == null || !target.getFingerprint().equals(fingerprint)) {
                    throw Errors.biz(Errors.NO_PERMISSION, "初始化只能绑定当前管理员");
                }
            } else if (!hasEnvelope(tenantId, uid, kekId, maxVersion, fingerprint)) {
                throw Errors.biz(Errors.NO_PERMISSION, "只能为仍获授权的身份更新密钥");
            }
            upsertEnvelope(tenantId, kekId, kekVersion, uid, envelope, fingerprint, actorId);
            if (uid.equals(actorId)) actorHasEnvelope = true;
        }
        if (!actorHasEnvelope) {
            throw Errors.biz(Errors.BAD_REQUEST, "创建者必须为自己生成一份密钥包，否则无法使用该 KEK");
        }
        if (maxVersion == 0) tenants.setKeyMode(tenantId, TenantService.CLIENT_MANAGED);
        log.info("共享 KEK 已登记: tenant={}, kek={}v{}, by={}, envelopes={}",
                tenantId, kekId, kekVersion, actorId, envelopes.size());
        return sharedView(tenantId, actorId);
    }

    /** 管理员或已持有当前版本密钥包的成员，为其他成员分发/更新密钥包。 */
    @Transactional
    public Map<String, Object> grantEnvelope(String tenantId, String actorId, String userId,
                                             Integer kekVersion, String envelope, String fingerprint) {
        SecSharedKek active = activeKek(tenantId);
        if (active == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "企业尚未启用共享密钥");
        int version = kekVersion == null || kekVersion < 1 ? active.getKekVersion() : kekVersion;
        if (!versionEquals(active.getKekVersion(), version)) {
            throw Errors.biz(Errors.BAD_REQUEST, "只能为当前活动版本分发密钥包");
        }
        requireAdmin(tenantId, actorId, "仅管理员可以授权其他成员");
        SecUserKey target = activeKey(tenantId, userId);
        if (target == null) {
            throw Errors.biz(Errors.BAD_REQUEST, "该成员尚未登录过客户端或未登记用户公钥");
        }
        if (fingerprint != null && !fingerprint.isBlank()
                && !fingerprint.equals(target.getFingerprint())) {
            throw Errors.biz(Errors.CONFLICT, "该成员公钥已变更，请刷新成员列表后重新分发");
        }
        upsertEnvelope(tenantId, active.getKekId(), version, userId, envelope,
                target.getFingerprint(), actorId);
        log.info("密钥包已分发: tenant={}, user={}, kek={}v{}, by={}",
                tenantId, userId, active.getKekId(), version, actorId);
        return sharedView(tenantId, actorId);
    }

    /** 撤销成员在本企业的全部密钥包（只影响后续获取，无法收回已获得的 KEK）。 */
    @Transactional
    public Map<String, Object> revokeEnvelopes(String tenantId, String actorId, String userId) {
        requireAdmin(tenantId, actorId, "只有企业管理员可以撤销成员的企业共享密钥授权");
        if (actorId.equals(userId)) throw Errors.biz(Errors.NO_PERMISSION, "不能撤销自己的管理员身份");
        jdbc.update("UPDATE sec_team_device SET status='REVOKED',decided_by=?,decided_at=now() WHERE tenant_id=? AND user_id=?",
                actorId, tenantId, userId);
        List<SecKekEnvelope> rows = envelopeMapper.selectList(new LambdaQueryWrapper<SecKekEnvelope>()
                .eq(SecKekEnvelope::getTenantId, tenantId)
                .eq(SecKekEnvelope::getUserId, userId)
                .eq(SecKekEnvelope::getStatus, "ACTIVE")
                .eq(SecKekEnvelope::getDelFlag, 0));
        for (SecKekEnvelope e : rows) {
            e.setStatus("REVOKED");
            e.setRevokedBy(actorId);
            e.setRevokedTime(LocalDateTime.now());
            e.setUpdateTime(LocalDateTime.now());
            envelopeMapper.updateById(e);
        }
        log.info("密钥包已撤销: tenant={}, user={}, count={}, by={}", tenantId, userId, rows.size(), actorId);
        return Map.of("userId", userId, "revoked", rows.size());
    }

    /** 上传/下载时的边界校验：成员必须持有该版本的活动密钥包。 */
    public void requireActiveEnvelope(String tenant, String user, String device, String kekId, int version) {
        if (!hasEnvelope(tenant, user, kekId, version, deviceFingerprint(tenant, user, device))) {
            throw Errors.biz(Errors.AUTHZ_REVOKED, "此设备尚未获准解密该版本文件，请查看企业授权");
        }
    }

    String deviceFingerprint(String tenant, String user, String device) {
        return jdbc.queryForList("SELECT fingerprint FROM sec_team_device WHERE tenant_id=? AND user_id=? AND device_id=? AND status='APPROVED'",
                String.class, tenant, user, device).stream().findFirst().orElse("");
    }

    boolean hasEnvelope(String tenant, String user, String kekId, int version, String fingerprint) {
        return fingerprint != null && !fingerprint.isBlank() && Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS(SELECT 1 FROM sec_kek_envelope
                 WHERE tenant_id=? AND user_id=? AND kek_id=? AND kek_version=?
                   AND key_fingerprint=? AND status='ACTIVE' AND del_flag=0)
                """, Boolean.class, tenant, user, kekId, version, fingerprint));
    }

    /** 校验共享 KEK 版本存在且为 ACTIVE。 */
    public SecSharedKek requireActiveKek(String tenantId, String kekId, int version) {
        SecSharedKek k = sharedKekMapper.selectOne(new LambdaQueryWrapper<SecSharedKek>()
                .eq(SecSharedKek::getTenantId, tenantId)
                .eq(SecSharedKek::getKekId, kekId)
                .eq(SecSharedKek::getKekVersion, version)
                .eq(SecSharedKek::getDelFlag, 0));
        if (k == null) throw Errors.biz(Errors.BAD_REQUEST, "共享 KEK 版本不存在");
        if (!"ACTIVE".equals(k.getStatus())) {
            throw Errors.biz(Errors.BAD_REQUEST, "共享 KEK v" + version + " 已停用，新文件必须使用当前活动版本");
        }
        return k;
    }

    // ==================== 私钥口令备份 ====================

    @Transactional
    public Map<String, Object> saveBackup(String tenantId, String userId, String blob,
                                         String kdf, Integer iterations, Integer keyVersion) {
        if (blob == null || blob.isBlank()) throw Errors.biz(Errors.BAD_REQUEST, "备份内容为空");
        if (blob.length() > MAX_BACKUP_B64) throw Errors.biz(Errors.BAD_REQUEST, "备份内容过大");
        try {
            Base64.getDecoder().decode(blob);
        } catch (Exception e) {
            throw Errors.biz(Errors.BAD_REQUEST, "备份内容必须是 base64");
        }
        String k = kdf == null || kdf.isBlank() ? "PBKDF2-HMAC-SHA256" : kdf;
        if (!"PBKDF2-HMAC-SHA256".equals(k)) throw Errors.biz(Errors.BAD_REQUEST, "仅支持 PBKDF2-HMAC-SHA256");
        int iter = iterations == null ? 200000 : iterations;
        if (iter < 10000 || iter > 5000000) throw Errors.biz(Errors.BAD_REQUEST, "迭代次数超出允许范围");
        SecUserKey key = activeKey(tenantId, userId);
        if (key == null) throw Errors.biz(Errors.BAD_REQUEST, "请先登记用户公钥再备份私钥");

        SecUserKeyBackup b = activeBackup(tenantId, userId);
        boolean isNew = b == null;
        if (!isNew) throw Errors.biz(Errors.CONFLICT, "已有恢复备份，请保留原恢复口令，勿覆盖");
        if (isNew) {
            b = new SecUserKeyBackup();
            b.setId(Ids.next("ukb"));
            b.setTenantId(tenantId);
            b.setUserId(userId);
            b.setDelFlag(0);
            b.setCreateTime(LocalDateTime.now());
        }
        b.setKeyVersion(keyVersion == null || keyVersion < 1 ? key.getKeyVersion() : keyVersion);
        b.setKdf(k);
        b.setIterations(iter);
        b.setSalt(null);
        b.setBlob(blob);
        b.setStatus("ACTIVE");
        b.setUpdateTime(LocalDateTime.now());
        if (isNew) backupMapper.insert(b);
        else backupMapper.updateById(b);
        log.info("用户私钥备份已更新: tenant={}, user={}, bytes={}", tenantId, userId, blob.length());
        return Map.of("hasBackup", true, "kdf", b.getKdf(),
                "iterations", b.getIterations(), "keyVersion", b.getKeyVersion(),
                "updatedAt", b.getUpdateTime().toString());
    }

    public Map<String, Object> backup(String tenantId, String userId) {
        SecUserKeyBackup b = activeBackup(tenantId, userId);
        if (b == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "尚未上传私钥备份");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("blob", b.getBlob());
        out.put("kdf", b.getKdf());
        out.put("iterations", b.getIterations());
        out.put("keyVersion", b.getKeyVersion());
        out.put("updatedAt", b.getUpdateTime() == null ? null : b.getUpdateTime().toString());
        return out;
    }

    private SecUserKeyBackup activeBackup(String tenantId, String userId) {
        return backupMapper.selectOne(new LambdaQueryWrapper<SecUserKeyBackup>()
                .eq(SecUserKeyBackup::getTenantId, tenantId)
                .eq(SecUserKeyBackup::getUserId, userId)
                .eq(SecUserKeyBackup::getDelFlag, 0)
                .orderByDesc(SecUserKeyBackup::getUpdateTime)
                .last("limit 1"));
    }

    // ==================== 内部 ====================

    void upsertEnvelope(String tenantId, String kekId, int version, String userId,
                                String envelope, String fingerprint, String actorId) {
        if (envelope == null || envelope.isBlank()) {
            throw Errors.biz(Errors.BAD_REQUEST, "密钥包内容为空");
        }
        if (envelope.length() > MAX_ENVELOPE_B64) {
            throw Errors.biz(Errors.BAD_REQUEST, "密钥包内容过大");
        }
        try {
            byte[] raw = Base64.getDecoder().decode(envelope);
            if (raw.length < 128 || raw.length > 1024) {
                throw Errors.biz(Errors.BAD_REQUEST, "密钥包长度不符合 RSA 密文（成员公钥可能过短）");
            }
        } catch (IllegalArgumentException e) {
            throw Errors.biz(Errors.BAD_REQUEST, "密钥包必须是 base64 密文");
        }
        SecKekEnvelope existing = envelopeMapper.selectOne(new LambdaQueryWrapper<SecKekEnvelope>()
                .eq(SecKekEnvelope::getTenantId, tenantId)
                .eq(SecKekEnvelope::getKekId, kekId)
                .eq(SecKekEnvelope::getKekVersion, version)
                .eq(SecKekEnvelope::getUserId, userId)
                .eq(SecKekEnvelope::getKeyFingerprint, fingerprint)
                .eq(SecKekEnvelope::getDelFlag, 0));
        boolean isNew = existing == null;
        SecKekEnvelope e = isNew ? new SecKekEnvelope() : existing;
        if (isNew) {
            e.setId(Ids.next("env"));
            e.setTenantId(tenantId);
            e.setKekId(kekId);
            e.setKekVersion(version);
            e.setUserId(userId);
            e.setAlgorithm(KEY_ALGORITHM);
            e.setDelFlag(0);
            e.setCreateTime(LocalDateTime.now());
        }
        e.setEnvelope(envelope);
        e.setKeyFingerprint(fingerprint);
        e.setStatus("ACTIVE");
        e.setGrantedBy(actorId);
        e.setRevokedBy(null);
        e.setRevokedTime(null);
        e.setUpdateTime(LocalDateTime.now());
        if (isNew) envelopeMapper.insert(e);
        else envelopeMapper.updateById(e);
    }

    /** 指定版本上某成员的活动密钥包（无则返回 null）。 */
    public SecKekEnvelope envelopeOf(String tenantId, String kekId, int version, String userId) {
        return envelopeMapper.selectOne(new LambdaQueryWrapper<SecKekEnvelope>()
                .eq(SecKekEnvelope::getTenantId, tenantId)
                .eq(SecKekEnvelope::getKekId, kekId)
                .eq(SecKekEnvelope::getKekVersion, version)
                .eq(SecKekEnvelope::getUserId, userId)
                .eq(SecKekEnvelope::getStatus, "ACTIVE")
                .eq(SecKekEnvelope::getDelFlag, 0)
                .last("limit 1"));
    }

    private List<SecSharedKek> history(String tenantId, String kekId) {        return sharedKekMapper.selectList(new LambdaQueryWrapper<SecSharedKek>()
                .eq(SecSharedKek::getTenantId, tenantId)
                .eq(SecSharedKek::getKekId, kekId)
                .eq(SecSharedKek::getDelFlag, 0)
                .orderByAsc(SecSharedKek::getKekVersion));
    }

    public SecSharedKek activeKek(String tenantId) {
        return sharedKekMapper.selectOne(new LambdaQueryWrapper<SecSharedKek>()
                .eq(SecSharedKek::getTenantId, tenantId)
                .eq(SecSharedKek::getStatus, "ACTIVE")
                .eq(SecSharedKek::getDelFlag, 0)
                .orderByDesc(SecSharedKek::getKekVersion)
                .last("limit 1"));
    }

    private List<SecKekEnvelope> envelopesOf(String tenantId, String kekId, Integer version) {
        return envelopeMapper.selectList(new LambdaQueryWrapper<SecKekEnvelope>()
                .eq(SecKekEnvelope::getTenantId, tenantId)
                .eq(SecKekEnvelope::getKekId, kekId)
                .eq(SecKekEnvelope::getKekVersion, version)
                .eq(SecKekEnvelope::getDelFlag, 0));
    }

    /** 当前租户共享 KEK 概览 + 我自己的密钥包（只返回自己的密文）。 */
    public Map<String, Object> sharedView(String tenantId, String userId) {
        SecUserKey key = activeKey(tenantId, userId);
        return sharedView(tenantId, userId, key == null ? "" : key.getFingerprint());
    }

    private Map<String, Object> sharedView(String tenantId, String userId, String fingerprint) {
        Map<String, Object> out = new LinkedHashMap<>();
        SecSharedKek active = activeKek(tenantId);
        if (active == null) {
            out.put("kekId", null);
            out.put("activeVersion", 0);
            out.put("versions", List.of());
            out.put("myEnvelope", null);
            out.put("enrolled", false);
            return out;
        }
        out.put("kekId", active.getKekId());
        out.put("activeVersion", active.getKekVersion());
        out.put("algorithm", active.getAlgorithm());
        out.put("versions", history(tenantId, active.getKekId()).stream()
                .sorted(Comparator.comparing(SecSharedKek::getKekVersion).reversed())
                .map(h -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("version", h.getKekVersion());
                    m.put("status", h.getStatus());
                    m.put("createdBy", h.getCreatedBy());
                    m.put("rotatedFromVersion", h.getRotatedFromVersion());
                    m.put("createdAt", h.getCreateTime() == null ? null : h.getCreateTime().toString());
                    m.put("envelopeCount", envelopesOf(tenantId, h.getKekId(), h.getKekVersion()).stream()
                            .filter(e -> "ACTIVE".equals(e.getStatus())).count());
                    return m;
                }).toList());
        SecKekEnvelope mine = envelopeMapper.selectOne(new LambdaQueryWrapper<SecKekEnvelope>()
                .eq(SecKekEnvelope::getTenantId, tenantId)
                .eq(SecKekEnvelope::getUserId, userId)
                .eq(SecKekEnvelope::getKeyFingerprint, fingerprint)
                .eq(SecKekEnvelope::getStatus, "ACTIVE")
                .eq(SecKekEnvelope::getDelFlag, 0)
                .orderByDesc(SecKekEnvelope::getKekVersion)
                .last("limit 1"));
        if (mine == null) {
            out.put("myEnvelope", null);
            out.put("enrolled", false);
        } else {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("version", mine.getKekVersion());
            m.put("envelope", mine.getEnvelope());
            m.put("keyFingerprint", mine.getKeyFingerprint());
            m.put("status", mine.getStatus());
            m.put("kekId", mine.getKekId());
            out.put("myEnvelope", m);
            out.put("enrolled", mine.getKekVersion().equals(active.getKekVersion()));
        }
        // 历史版本的密钥包（解密旧文件时需要旧 KEK）
        List<Map<String, Object>> old = envelopeMapper.selectList(new LambdaQueryWrapper<SecKekEnvelope>()
                        .eq(SecKekEnvelope::getTenantId, tenantId)
                        .eq(SecKekEnvelope::getUserId, userId)
                .eq(SecKekEnvelope::getKeyFingerprint, fingerprint)
                        .eq(SecKekEnvelope::getStatus, "ACTIVE")
                        .eq(SecKekEnvelope::getDelFlag, 0)
                        .orderByDesc(SecKekEnvelope::getKekVersion))
                .stream().map(e -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("version", e.getKekVersion());
                    m.put("envelope", e.getEnvelope());
                    m.put("keyFingerprint", e.getKeyFingerprint());
                    m.put("kekId", e.getKekId());
                    return m;
                }).toList();
        out.put("myEnvelopes", old);
        return out;
    }

    private Map<String, Object> identityView(SecUserKey k) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("publicKey", k.getPublicKey());
        m.put("fingerprint", k.getFingerprint());
        m.put("keyVersion", k.getKeyVersion());
        m.put("algorithm", k.getAlgorithm());
        m.put("status", k.getStatus());
        m.put("createdAt", k.getCreateTime() == null ? null : k.getCreateTime().toString());
        return m;
    }

    private void requireAdmin(String tenantId, String userId, String message) {
        SecUser u = userMapper.selectById(userId);
        if (u == null || !tenantId.equals(u.getTenantId())
                || !"ADMIN".equalsIgnoreCase(u.getRole())) {
            throw Errors.biz(Errors.NO_PERMISSION, message);
        }
    }

    private static boolean versionEquals(Integer a, int b) {
        return a != null && a == b;
    }

    private static String str(Map<?, ?> m, String k) {
        Object v = m == null ? null : m.get(k);
        return v == null ? null : String.valueOf(v);
    }
}
