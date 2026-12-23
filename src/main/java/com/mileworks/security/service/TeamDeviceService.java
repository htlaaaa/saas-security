package com.mileworks.security.service;

import com.mileworks.security.auth.GrantCrypto;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.Ids;
import com.mileworks.security.entity.SecSharedKek;
import com.mileworks.security.service.SessionService.Session;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** 每台设备各持一份由本机公钥保护的密钥包。服务端只负责登记和分发密文。 */
@Service
public class TeamDeviceService {
    private final JdbcTemplate jdbc;
    private final SharedKeyService keys;

    public TeamDeviceService(JdbcTemplate jdbc, SharedKeyService keys) {
        this.jdbc = jdbc;
        this.keys = keys;
    }

    public record Device(String requestId, String userId, String username, String deviceName,
                         String fingerprint, String publicKey, String requestedAt) {}

    private static final String PENDING = """
            SELECT q.request_id,q.user_id,u.username,d.device_name,q.fingerprint,q.public_key,q.requested_at
              FROM sec_team_device q
              JOIN sec_user u ON u.tenant_id=q.tenant_id AND u.id=q.user_id AND u.status='ACTIVE' AND u.del_flag=0
              JOIN sec_device d ON d.tenant_id=q.tenant_id AND d.id=q.device_id AND d.user_id=q.user_id
                               AND d.status='ACTIVE' AND d.del_flag=0
             WHERE q.tenant_id=? AND q.device_id<>? AND q.status='PENDING'
               AND (q.user_id=? OR ?)
            """;

    private boolean admin(Session s) {
        return Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS(SELECT 1 FROM sec_user WHERE tenant_id=? AND id=?
                    AND status='ACTIVE' AND role='ADMIN' AND del_flag=0)
                """, Boolean.class, s.tenantId(), s.userId()));
    }

    private List<Device> pending(Session s, String request) {
        String sql = PENDING + (request == null ? " ORDER BY q.requested_at" : " AND q.request_id=? FOR UPDATE OF q");
        Object[] args = request == null
                ? new Object[]{s.tenantId(), s.deviceId(), s.userId(), admin(s)}
                : new Object[]{s.tenantId(), s.deviceId(), s.userId(), admin(s), request};
        return jdbc.query(sql, (r, i) -> new Device(r.getString(1), r.getString(2), r.getString(3),
                r.getString(4), r.getString(5), r.getString(6), r.getString(7)), args);
    }

    public Map<String, Object> me(Session s) {
        Map<String, Object> out = keys.me(s.tenantId(), s.userId(), s.deviceId());
        var device = jdbc.queryForList("""
                SELECT status,fingerprint FROM sec_team_device WHERE tenant_id=? AND user_id=? AND device_id=?
                """, s.tenantId(), s.userId(), s.deviceId()).stream().findFirst().orElse(Map.of());
        out.put("deviceStatus", device.getOrDefault("status", "NEW"));
        out.put("deviceFingerprint", device.getOrDefault("fingerprint", ""));
        boolean enrolled = Boolean.TRUE.equals(((Map<?, ?>) out.get("shared")).get("enrolled"));
        out.put("requests", enrolled ? pending(s, null) : List.of());
        return out;
    }

    @Transactional
    public Map<String, Object> join(Session s, String publicKey, boolean retry) {
        if (publicKey == null || publicKey.isBlank() || publicKey.length() > 4096) {
            throw Errors.biz(Errors.BAD_REQUEST, "设备身份缺失");
        }
        String fp = GrantCrypto.fingerprint(GrantCrypto.parsePublicKey(publicKey));
        SecSharedKek active = keys.activeKek(s.tenantId());
        if (active == null) throw Errors.biz(Errors.CONFLICT, "企业尚未启用自管加密");
        boolean known = keys.hasEnvelope(s.tenantId(), s.userId(), active.getKekId(), active.getKekVersion(), fp);
        String state = known ? "APPROVED" : "PENDING";
        jdbc.update("""
                INSERT INTO sec_team_device(tenant_id,user_id,device_id,request_id,public_key,fingerprint,status)
                VALUES(?,?,?,?,?,?,?)
                ON CONFLICT (tenant_id,device_id) DO UPDATE SET
                    request_id=excluded.request_id,public_key=excluded.public_key,fingerprint=excluded.fingerprint,
                    status=excluded.status,requested_at=now(),decided_by=null,decided_at=null
                WHERE sec_team_device.user_id=excluded.user_id AND
                    (excluded.status='APPROVED' OR (sec_team_device.status IN ('REJECTED','REVOKED') AND ?)
                      OR (sec_team_device.status='APPROVED' AND (sec_team_device.fingerprint<>excluded.fingerprint OR ?))
                      OR (sec_team_device.status='PENDING' AND sec_team_device.fingerprint<>excluded.fingerprint))
                """, s.tenantId(), s.userId(), s.deviceId(), Ids.next("join"), publicKey, fp, state, retry, retry);
        return Map.of("status", state);
    }

    @Transactional
    public Map<String, Object> decide(Session s, String request, String fp, boolean approve, List<?> packages) {
        if (request == null || request.isBlank()) throw Errors.biz(Errors.BAD_REQUEST, "缺少申请编号");
        SecSharedKek active = keys.activeKek(s.tenantId());
        if (active == null) throw Errors.biz(Errors.CONFLICT, "企业尚未启用");
        keys.requireActiveEnvelope(s.tenantId(), s.userId(), s.deviceId(), active.getKekId(), active.getKekVersion());
        Device target = pending(s, request).stream().findFirst()
                .orElseThrow(() -> Errors.biz(Errors.NO_PERMISSION, "无权处理或申请已结束"));
        if (!target.fingerprint().equals(fp)) throw Errors.biz(Errors.CONFLICT, "设备身份已变化，请重新核对");
        if (approve) {
            Set<Integer> versions = new HashSet<>();
            for (Object entry : packages) {
                if (!(entry instanceof Map<?, ?> item) || !(item.get("version") instanceof Number number)
                        || !(item.get("envelope") instanceof String envelope)
                        || !active.getKekId().equals(item.get("kekId")) || !versions.add(number.intValue())) {
                    throw Errors.biz(Errors.BAD_REQUEST, "密钥包与企业不匹配");
                }
                keys.requireActiveEnvelope(s.tenantId(), s.userId(), s.deviceId(), active.getKekId(), number.intValue());
                keys.upsertEnvelope(s.tenantId(), active.getKekId(), number.intValue(), target.userId(),
                        envelope, fp, s.userId());
            }
            if (!versions.contains(active.getKekVersion())) throw Errors.biz(Errors.CONFLICT, "企业密钥已更新，请刷新后重试");
        }
        String status = approve ? "APPROVED" : "REJECTED";
        jdbc.update("""
                UPDATE sec_team_device SET status=?,decided_by=?,decided_at=now()
                 WHERE tenant_id=? AND request_id=? AND status='PENDING'
                """, status, s.userId(), s.tenantId(), request);
        return Map.of("status", status, "userId", target.userId());
    }

    /** 轮换只覆盖仍获授权的身份，包括已备份的管理员恢复身份。 */
    public List<Map<String, Object>> recipients(Session s) {
        if (!admin(s)) throw Errors.biz(Errors.NO_PERMISSION, "仅管理员可更新企业密钥");
        SecSharedKek active = keys.activeKek(s.tenantId());
        if (active == null) throw Errors.biz(Errors.CONFLICT, "企业尚未启用");
        keys.requireActiveEnvelope(s.tenantId(), s.userId(), s.deviceId(), active.getKekId(), active.getKekVersion());
        return jdbc.queryForList("""
                WITH identities AS (
                  SELECT tenant_id,user_id,fingerprint,public_key FROM sec_user_key WHERE status='ACTIVE' AND del_flag=0
                  UNION
                  SELECT t.tenant_id,t.user_id,t.fingerprint,t.public_key FROM sec_team_device t
                   JOIN sec_device d ON d.tenant_id=t.tenant_id AND d.id=t.device_id AND d.user_id=t.user_id
                    WHERE t.status='APPROVED' AND d.status='ACTIVE' AND d.del_flag=0)
                SELECT DISTINCT i.user_id AS "userId", i.fingerprint, i.public_key AS "publicKey"
                  FROM identities i JOIN sec_kek_envelope e ON e.tenant_id=i.tenant_id AND e.user_id=i.user_id
                        AND e.key_fingerprint=i.fingerprint
                  JOIN sec_user u ON u.id=i.user_id AND u.tenant_id=i.tenant_id
                 WHERE e.tenant_id=? AND e.kek_id=? AND e.kek_version=? AND e.status='ACTIVE' AND e.del_flag=0
                        AND u.status='ACTIVE' AND u.del_flag=0
                """, s.tenantId(), active.getKekId(), active.getKekVersion());
    }
}
