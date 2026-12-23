package com.mileworks.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.mileworks.security.audit.AuditService;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.Ids;
import com.mileworks.security.config.SecurityProperties;
import com.mileworks.security.entity.SecClientAuthRequest;
import com.mileworks.security.entity.SecClientSession;
import com.mileworks.security.entity.SecFile;
import com.mileworks.security.mapper.SecClientAuthRequestMapper;
import com.mileworks.security.mapper.SecClientSessionMapper;
import com.mileworks.security.mapper.SecSessionMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.socket.WebSocketSession;
import reactor.core.publisher.Sinks;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.MGF1ParameterSpec;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 客户端通信通道与反向授权。
 *
 * <p>职责：WebSocket 在线状态维护、服务端 → 客户端 的解密授权申请、
 * 一次性会话密钥、等待/超时、DEK 回传解包。</p>
 *
 * <p>安全边界：客户端只回传「本次申请的单文件 DEK」，且必须用本次申请的一次性
 * RSA 公钥包裹；KEK 永不进入服务端。客户端离线时立即拒绝，不排队、不降级。</p>
 */
@Slf4j
@Service
public class ClientChannelService {

    private final SecClientSessionMapper sessionMapper;
    private final SecSessionMapper memberSessions;
    private final SecClientAuthRequestMapper requestMapper;
    private final AuditService audit;
    private final SecurityProperties props;

    private static final ObjectMapper JSON = new ObjectMapper();

    /** deviceId → 当前连接（单实例部署下的权威在线状态） */
    private final Map<String, Conn> connections = new ConcurrentHashMap<>();
    /** requestId → 等待中的决定 */
    private final Map<String, CompletableFuture<Decision>> pending = new ConcurrentHashMap<>();

    public ClientChannelService(SecClientSessionMapper sessionMapper, SecSessionMapper memberSessions,
                               SecClientAuthRequestMapper requestMapper,
                               AuditService audit,
                               SecurityProperties props) {
        this.sessionMapper = sessionMapper;
        this.memberSessions = memberSessions;
        this.requestMapper = requestMapper;
        this.audit = audit;
        this.props = props;
    }

    /** 一条 WebSocket 连接（发送端由 WebSocketHandler 绑定） */
    public static final class Conn {
        public final String tenantId;
        public final String deviceId;
        public final String sessionId;
        public final WebSocketSession ws;
        public final Sinks.Many<String> out;
        public volatile long lastSeen;
        public volatile String clientVersion;
        public volatile String kekId;
        public volatile Integer kekVersion;

        Conn(String tenantId, String deviceId, String sessionId, WebSocketSession ws,
             Sinks.Many<String> out) {
            this.tenantId = tenantId;
            this.deviceId = deviceId;
            this.sessionId = sessionId;
            this.ws = ws;
            this.out = out;
            this.lastSeen = System.currentTimeMillis();
        }

        public void send(Map<String, Object> msg) {
            try {
                out.tryEmitNext(JSON.writeValueAsString(msg));
            } catch (Exception e) {
                // 序列化失败只影响本次推送
            }
        }
    }

    /** 客户端的决定 */
    public record Decision(boolean approved, String dekCipher, String reason, boolean auto) {}

    // ============ 连接注册与在线状态 ============

    public Conn connect(String tenantId, String deviceId, String sessionId,
                        WebSocketSession ws, Sinks.Many<String> out, String ip) {
        Conn conn = new Conn(tenantId, deviceId, sessionId, ws, out);
        Conn old = connections.put(deviceId, conn);
        if (old != null && old != conn) {
            // 同一设备只保留一个连接：旧连接下发取消并关闭
            old.send(Map.of("type", "auth.cancelAll", "reason", "设备在其他连接重新登录"));
            try { old.ws.close(); } catch (Exception ignored) { }
        }

        SecClientSession row = sessionMapper.selectOne(new LambdaQueryWrapper<SecClientSession>()
                .eq(SecClientSession::getDeviceId, deviceId)
                .eq(SecClientSession::getStatus, "ONLINE")
                .orderByDesc(SecClientSession::getConnectedTime)
                .last("limit 1"));
        // 同一设备换了会话：旧在线记录先置离线，保证一个设备只有一条 ONLINE
        sessionMapper.update(null, new LambdaUpdateWrapper<SecClientSession>()
                .eq(SecClientSession::getDeviceId, deviceId)
                .eq(SecClientSession::getStatus, "ONLINE")
                .ne(SecClientSession::getSessionId, sessionId)
                .set(SecClientSession::getStatus, "OFFLINE")
                .set(SecClientSession::getDisconnectedTime, LocalDateTime.now()));
        // 进程被强杀后客户端会用同一个 sessionId 重连：必须复用历史行，
        // 否则 INSERT 会撞 uk_sec_client_session(device_id, session_id)
        if (row == null || !sessionId.equals(row.getSessionId())) {
            row = sessionMapper.selectOne(new LambdaQueryWrapper<SecClientSession>()
                    .eq(SecClientSession::getDeviceId, deviceId)
                    .eq(SecClientSession::getSessionId, sessionId)
                    .last("limit 1"));
        }
        boolean isNew = row == null;
        if (isNew) {
            row = new SecClientSession();
            row.setId(Ids.next("csess"));
            row.setTenantId(tenantId);
            row.setDeviceId(deviceId);
            row.setCreateTime(LocalDateTime.now());
        }
        row.setSessionId(sessionId);
        row.setClientIp(ip);
        row.setStatus("ONLINE");
        row.setConnectedTime(LocalDateTime.now());
        row.setLastHeartbeatTime(LocalDateTime.now());
        row.setDisconnectedTime(null);
        row.setUpdateTime(LocalDateTime.now());
        if (isNew) sessionMapper.insert(row);
        else sessionMapper.updateById(row);

        log.info("客户端已连接: tenant={}, device={}, session={}", tenantId, deviceId, sessionId);
        audit.record(tenantId, "CLIENT_CHANNEL_CONNECT", "OK", null, null, deviceId, null,
                null, null, null, null, null, ip, null, null, null, null);
        return conn;
    }

    public void disconnect(String deviceId, String sessionId) {
        Conn c = connections.get(deviceId);
        if (c != null && c.sessionId.equals(sessionId)) connections.remove(deviceId, c);
        SecClientSession row = sessionMapper.selectOne(new LambdaQueryWrapper<SecClientSession>()
                .eq(SecClientSession::getDeviceId, deviceId)
                .eq(SecClientSession::getSessionId, sessionId));
        if (row != null && "ONLINE".equals(row.getStatus())) {
            row.setStatus("OFFLINE");
            row.setDisconnectedTime(LocalDateTime.now());
            row.setUpdateTime(LocalDateTime.now());
            sessionMapper.updateById(row);
            log.info("客户端已断开: device={}, session={}", deviceId, sessionId);
            audit.record(row.getTenantId(), "CLIENT_CHANNEL_DISCONNECT", "OK", null, null,
                    deviceId, null, null, null, null, null, null, row.getClientIp(),
                    null, null, null, null);
        }
    }

    public void heartbeat(String deviceId, String clientVersion, String kekId, Integer kekVersion) {
        Conn c = connections.get(deviceId);
        if (c == null) return;
        c.lastSeen = System.currentTimeMillis();
        if (clientVersion != null) c.clientVersion = clientVersion;
        if (kekId != null) c.kekId = kekId;
        if (kekVersion != null) c.kekVersion = kekVersion;
        sessionMapper.update(null, new LambdaUpdateWrapper<SecClientSession>()
                .eq(SecClientSession::getDeviceId, deviceId)
                .eq(SecClientSession::getStatus, "ONLINE")
                .set(SecClientSession::getLastHeartbeatTime, LocalDateTime.now())
                .set(SecClientSession::getClientVersion, c.clientVersion)
                .set(SecClientSession::getKekId, c.kekId)
                .set(SecClientSession::getKekVersion, c.kekVersion));
    }

    /** 心跳超时的连接视为离线（客户端进程被强杀等场景） */
    @org.springframework.scheduling.annotation.Scheduled(
            fixedDelayString = "${security.client.heartbeat-sweep-seconds:15}000",
            initialDelayString = "20000")
    public void sweepStale() {
        long timeout = props.getClient().getHeartbeatTimeoutSeconds() * 1000L;
        long now = System.currentTimeMillis();
        for (Conn c : connections.values()) {
            if (now - c.lastSeen > timeout) {
                log.warn("客户端心跳超时: device={}, silent={}ms", c.deviceId, now - c.lastSeen);
                try { c.ws.close(); } catch (Exception ignored) { }
                connections.remove(c.deviceId, c);
                disconnect(c.deviceId, c.sessionId);
            }
        }
    }

    public boolean isOnline(String deviceId) {
        Conn c = connections.get(deviceId);
        return c != null && c.ws.isOpen();
    }

    public int onlineCount(String tenantId) {
        AtomicInteger n = new AtomicInteger();
        connections.values().forEach(c -> {
            if (c.ws.isOpen() && c.tenantId.equals(tenantId)) n.incrementAndGet();
        });
        return n.get();
    }

    public List<Map<String, Object>> onlineClients(String tenantId) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Conn c : connections.values()) {
            if (!c.ws.isOpen() || !c.tenantId.equals(tenantId)) continue;
            out.add(view(c));
        }
        return out;
    }

    /** 平台管理端：全部租户的在线客户端 */
    public List<Map<String, Object>> allOnline() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Conn c : connections.values()) {
            if (!c.ws.isOpen()) continue;
            out.add(view(c));
        }
        return out;
    }

    private static Map<String, Object> view(Conn c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("tenantId", c.tenantId);
        m.put("deviceId", c.deviceId);
        m.put("sessionId", c.sessionId);
        m.put("clientVersion", c.clientVersion);
        m.put("kekId", c.kekId);
        m.put("kekVersion", c.kekVersion);
        m.put("lastHeartbeat", java.time.Instant.ofEpochMilli(c.lastSeen).toString());
        return m;
    }

    // ============ 反向授权：服务端请求客户端解包 DEK ============

    /**
     * 向持有客户端 KEK 的设备申请一次解密授权，返回**本次申请**的明文 DEK。
     *
     * <p>调用方负责在用完后清零返回数组。客户端拒绝抛 403，离线抛 409，超时抛 408。</p>
     */
    public byte[] requestDek(String tenantId, SecFile f, String deviceId, String opType,
                             String requester, String reason, String ip) {
        Conn conn = connections.get(deviceId);
        if (conn == null || !conn.ws.isOpen() || !memberSessions.activeChannel(tenantId, deviceId, conn.sessionId)) {
            audit.record(tenantId, "CLIENT_AUTH_REQUEST", "FAIL", null, null, deviceId, null,
                    f.getFileId(), f.getFileName(), f.getProjectId(), null, null, ip,
                    null, null, String.valueOf(Errors.CLIENT_OFFLINE), "客户端离线，拒绝解密");
            throw Errors.biz(Errors.CLIENT_OFFLINE, "客户端离线，无法取得解密授权（不允许服务端绕过）");
        }

        long ttl = props.getClient().getAuthRequestTtlSeconds();
        String requestId = Ids.next("AR");
        KeyPair kp;
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(2048);
            kp = g.generateKeyPair();
        } catch (Exception e) {
            throw Errors.biz(Errors.INTERNAL, "一次性会话密钥生成失败");
        }

        SecClientAuthRequest row = new SecClientAuthRequest();
        row.setId(Ids.next("careq"));
        row.setTenantId(tenantId);
        row.setRequestId(requestId);
        row.setFileId(f.getFileId());
        row.setDeviceId(deviceId);
        row.setKekId(f.getClientKekId());
        row.setKekVersion(f.getClientKekVersion());
        row.setOpType(opType == null ? "PREVIEW" : opType);
        row.setRequester(requester);
        row.setReason(reason);
        row.setStatus("PENDING");
        row.setServerPubKey(Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()));
        row.setAutoApproved(false);
        row.setExpireTime(LocalDateTime.now().plusSeconds(ttl));
        row.setCreateTime(LocalDateTime.now());
        requestMapper.insert(row);

        CompletableFuture<Decision> future = new CompletableFuture<>();
        pending.put(requestId, future);

        Map<String, Object> msg = new LinkedHashMap<>();
        msg.put("type", "auth.request");
        msg.put("requestId", requestId);
        msg.put("fileId", f.getFileId());
        msg.put("fileName", f.getFileName());
        msg.put("opType", row.getOpType());
        msg.put("requester", requester == null ? "PLM" : requester);
        msg.put("reason", reason);
        msg.put("kekId", f.getClientKekId());
        msg.put("kekVersion", f.getClientKekVersion());
        msg.put("expiresAt", row.getExpireTime().atZone(java.time.ZoneId.systemDefault())
                .toInstant().toString());
        msg.put("expiresInSeconds", ttl);
        msg.put("serverPublicKey", row.getServerPubKey());
        msg.put("nonce", Ids.randomHex(16));
        msg.put("ts", System.currentTimeMillis());
        conn.send(msg);

        audit.record(tenantId, "CLIENT_AUTH_REQUEST", "OK", null, null, deviceId, null,
                f.getFileId(), f.getFileName(), f.getProjectId(), requestId, null, ip,
                null, null, null, null);

        Decision d;
        try {
            d = future.get(ttl, TimeUnit.SECONDS);
        } catch (java.util.concurrent.TimeoutException e) {
            markExpired(requestId);
            audit.record(tenantId, "CLIENT_AUTH_DECISION", "FAIL", null, null, deviceId, null,
                    f.getFileId(), f.getFileName(), f.getProjectId(), requestId, null, ip,
                    null, null, String.valueOf(Errors.AUTH_TIMEOUT), "客户端未在有效期内响应");
            throw Errors.biz(Errors.AUTH_TIMEOUT, "客户端未在有效期内响应，解密授权超时");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            markExpired(requestId);
            throw Errors.biz(Errors.INTERNAL, "解密授权等待被中断");
        } catch (Exception e) {
            markExpired(requestId);
            throw Errors.biz(Errors.INTERNAL, "解密授权失败");
        } finally {
            pending.remove(requestId);
            // 一次性私钥随 KeyPair 引用释放；DEK 密文在下面按结果清理
        }

        if (!d.approved()) {
            requestMapper.update(null, new LambdaUpdateWrapper<SecClientAuthRequest>()
                    .eq(SecClientAuthRequest::getRequestId, requestId)
                    .set(SecClientAuthRequest::getStatus, "REJECTED")
                    .set(SecClientAuthRequest::getDecidedTime, LocalDateTime.now())
                    .set(SecClientAuthRequest::getAutoApproved, d.auto())
                    .set(SecClientAuthRequest::getErrorMessage, d.reason())
                    .set(SecClientAuthRequest::getUpdateTime, LocalDateTime.now()));
            throw Errors.biz(Errors.AUTH_REJECTED,
                    d.reason() == null ? "客户端拒绝了本次解密授权" : "客户端拒绝：" + d.reason());
        }
        if (d.dekCipher() == null || d.dekCipher().isBlank()) {
            requestMapper.update(null, new LambdaUpdateWrapper<SecClientAuthRequest>()
                    .eq(SecClientAuthRequest::getRequestId, requestId)
                    .set(SecClientAuthRequest::getStatus, "FAILED")
                    .set(SecClientAuthRequest::getErrorCode, "NO_DEK")
                    .set(SecClientAuthRequest::getErrorMessage, "客户端批准但未回传 DEK")
                    .set(SecClientAuthRequest::getUpdateTime, LocalDateTime.now()));
            throw Errors.biz(Errors.INTERNAL, "客户端批准但未回传 DEK");
        }

        byte[] dek;
        try {
            if (!memberSessions.activeChannel(tenantId, deviceId, conn.sessionId)) {
                throw Errors.biz(Errors.AUTHZ_REVOKED, "审批设备的登录已失效");
            }
            dek = decryptOaep(kp.getPrivate(), d.dekCipher());
        } catch (Exception e) {
            requestMapper.update(null, new LambdaUpdateWrapper<SecClientAuthRequest>()
                    .eq(SecClientAuthRequest::getRequestId, requestId)
                    .set(SecClientAuthRequest::getStatus, "FAILED")
                    .set(SecClientAuthRequest::getErrorCode, e instanceof Errors.BizException ? "SESSION_REVOKED" : "DEK_UNWRAP_FAILED")
                    .set(SecClientAuthRequest::getErrorMessage, e instanceof Errors.BizException ? e.getMessage() : "DEK 解包失败")
                    .set(SecClientAuthRequest::getUpdateTime, LocalDateTime.now()));
            if (e instanceof Errors.BizException business) throw business;
            throw Errors.biz(Errors.BAD_REQUEST, "客户端回传的 DEK 无法解包");
        } finally {
            // DEK 密文不再保留
            requestMapper.update(null, new LambdaUpdateWrapper<SecClientAuthRequest>()
                    .eq(SecClientAuthRequest::getRequestId, requestId)
                    .set(SecClientAuthRequest::getDekCipher, null));
        }
        return dek;
    }

    /** 客户端决定：requestId 只能被使用一次（幂等由 PENDING 状态 CAS 保证） */
    public void decide(String tenantId, String deviceId, Map<?, ?> body) {
        String requestId = str(body, "requestId");
        String decision = str(body, "decision");
        if (requestId == null || decision == null) {
            throw Errors.biz(Errors.BAD_REQUEST, "缺少 requestId / decision");
        }
        SecClientAuthRequest row = requestMapper.selectOne(new LambdaQueryWrapper<SecClientAuthRequest>()
                .eq(SecClientAuthRequest::getRequestId, requestId));
        if (row == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "授权申请不存在");
        if (!row.getTenantId().equals(tenantId) || !row.getDeviceId().equals(deviceId)) {
            throw Errors.biz(Errors.CROSS_TENANT, "授权申请与当前设备不匹配");
        }

        boolean approve = "APPROVE".equalsIgnoreCase(decision);
        String dekCipher = approve ? str(body, "dekCipher") : null;
        if (approve && (dekCipher == null || dekCipher.isBlank())) {
            throw Errors.biz(Errors.BAD_REQUEST, "批准时必须回传本次授权的 DEK");
        }
        boolean auto = "true".equalsIgnoreCase(String.valueOf(body.get("auto")));

        int updated = requestMapper.update(null, new LambdaUpdateWrapper<SecClientAuthRequest>()
                .eq(SecClientAuthRequest::getRequestId, requestId)
                .eq(SecClientAuthRequest::getStatus, "PENDING")
                .set(SecClientAuthRequest::getStatus, approve ? "APPROVED" : "REJECTED")
                .set(SecClientAuthRequest::getDekCipher, dekCipher)
                .set(SecClientAuthRequest::getAutoApproved, auto)
                .set(SecClientAuthRequest::getDecidedBy, deviceId)
                .set(SecClientAuthRequest::getDecidedTime, LocalDateTime.now())
                .set(SecClientAuthRequest::getErrorMessage, approve ? null : str(body, "reason"))
                .set(SecClientAuthRequest::getUpdateTime, LocalDateTime.now()));
        if (updated == 0) {
            // 已决、已过期或不存在：重复提交直接拒绝，不重复放行
            throw Errors.biz(Errors.AUTH_DUPLICATE, "该授权申请已处理或已失效，拒绝重复提交");
        }

        audit.record(tenantId, "CLIENT_AUTH_DECISION", approve ? "OK" : "DENY", null, null,
                deviceId, null, row.getFileId(), null, null, requestId, null, null,
                null, null, null, approve ? (auto ? "自动批准" : "人工批准")
                        : str(body, "reason"));
        CompletableFuture<Decision> f = pending.get(requestId);
        if (f != null) {
            f.complete(new Decision(approve, dekCipher, str(body, "reason"), auto));
        }
    }

    private void markExpired(String requestId) {
        requestMapper.update(null, new LambdaUpdateWrapper<SecClientAuthRequest>()
                .eq(SecClientAuthRequest::getRequestId, requestId)
                .eq(SecClientAuthRequest::getStatus, "PENDING")
                .set(SecClientAuthRequest::getStatus, "EXPIRED")
                .set(SecClientAuthRequest::getErrorCode, String.valueOf(Errors.AUTH_TIMEOUT))
                .set(SecClientAuthRequest::getErrorMessage, "客户端未在有效期内响应")
                .set(SecClientAuthRequest::getUpdateTime, LocalDateTime.now()));
    }

    public List<SecClientAuthRequest> authRequests(String tenantId, String status, int limit) {
        LambdaQueryWrapper<SecClientAuthRequest> q = new LambdaQueryWrapper<SecClientAuthRequest>()
                .eq(SecClientAuthRequest::getTenantId, tenantId);
        if (status != null && !status.isBlank()) q.eq(SecClientAuthRequest::getStatus, status);
        q.orderByDesc(SecClientAuthRequest::getCreateTime).last("limit " + Math.max(1, Math.min(limit, 200)));
        List<SecClientAuthRequest> rows = requestMapper.selectList(q);
        // 对外视图不包含任何密钥材料
        rows.forEach(r -> r.setServerPubKey(null));
        return rows;
    }

    public int pendingCount(String tenantId) {
        return Math.toIntExact(requestMapper.selectCount(new LambdaQueryWrapper<SecClientAuthRequest>()
                .eq(SecClientAuthRequest::getTenantId, tenantId)
                .eq(SecClientAuthRequest::getStatus, "PENDING")));
    }

    private static byte[] decryptOaep(PrivateKey priv, String cipherB64) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.DECRYPT_MODE, priv, new OAEPParameterSpec("SHA-256", "MGF1",
                MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
        byte[] dek = c.doFinal(Base64.getDecoder().decode(cipherB64));
        if (dek.length != 32) {
            Arrays.fill(dek, (byte) 0);
            throw Errors.biz(Errors.BAD_REQUEST, "DEK 长度非法");
        }
        return dek;
    }

    private static String str(Map<?, ?> m, String k) {
        Object v = m.get(k);
        return v == null ? null : String.valueOf(v);
    }
}
