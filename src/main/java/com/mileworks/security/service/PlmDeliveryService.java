package com.mileworks.security.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.Ids;
import com.mileworks.security.service.SessionService.Session;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeoutException;

/** PLM 仅在请求期间交付密文。授权绑定原连接、租户及文件，不签发可复用的解密凭证。 */
@Service
public class PlmDeliveryService {
    public record Request(String id, String fileId, String fileName, String actor, String purpose, long expires) {}
    private record Pending(Request request, String tenant, String owner, String key, int version,
                           int size, byte[] cipher, CompletableFuture<byte[]> answer) {}
    private final ConcurrentHashMap<String, Pending> pending = new ConcurrentHashMap<>();
    private final Semaphore slots = new Semaphore(4);
    private final ObjectMapper json = new ObjectMapper();
    private final JdbcTemplate jdbc;
    private final SharedKeyService keys;
    private final SessionService sessions;
    private final String clients;
    private static final int MAX = 64 * 1024 * 1024;

    public PlmDeliveryService(JdbcTemplate jdbc, SharedKeyService keys, SessionService sessions,
                              @Value("${SEC_PLM_CLIENTS:}") String clients) {
        this.jdbc = jdbc;
        this.keys = keys;
        this.sessions = sessions;
        this.clients = clients;
    }

    public String authenticate(String token) {
        if (token != null && token.length() >= 32 && token.length() <= 256) {
            byte[] digest = sha(token.getBytes(StandardCharsets.UTF_8));
            for (String entry : clients.split(",")) {
                String[] parts = entry.trim().split(":", 2);
                if (parts.length == 2 && parts[1].matches("[0-9a-fA-F]{64}")
                        && MessageDigest.isEqual(digest, HexFormat.of().parseHex(parts[1]))) {
                    return parts[0];
                }
            }
        }
        throw Errors.biz(Errors.UNAUTHORIZED, "PLM 接口未启用或凭证无效");
    }

    private static byte[] sha(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public Mono<byte[]> request(String tenant, String actor, String purpose, InputStream body) throws IOException {
        if (!"PREVIEW".equals(purpose) && !"DOWNLOAD".equals(purpose)) throw invalid();
        if (actor == null || !actor.matches("[a-zA-Z0-9@_.-]{1,80}")) throw invalid();
        if (!slots.tryAcquire()) throw Errors.biz(Errors.CONFLICT, "申请过多，请稍后重试");
        Pending p;
        try {
            byte[] bytes = body.readNBytes(MAX + 1);
            if (bytes.length > MAX) throw Errors.biz(Errors.TOO_LARGE, "密文超过 64 MiB");
            p = parse(tenant, actor, purpose, bytes);
            // 只有在调用方实际订阅时才加入待办。
        } catch (IOException | RuntimeException e) {
            slots.release();
            throw e;
        }
        return Mono.defer(() -> {
                    pending.put(p.request.id, p);
                    return Mono.fromFuture(p.answer);
                })
                .timeout(Duration.ofSeconds(120))
                .onErrorMap(TimeoutException.class, e -> Errors.biz(Errors.AUTH_TIMEOUT, "客户未在两分钟内确认"))
                .doFinally(signal -> {
                    pending.remove(p.request.id, p);
                    slots.release();
                });
    }

    private Pending parse(String tenant, String actor, String purpose, byte[] bytes) {
        if (bytes.length < 65) throw invalid();
        ByteBuffer header = ByteBuffer.wrap(bytes);
        long length = header.getLong(8);
        int n = header.getInt(28);
        if (header.getInt(0) != 0x54524431 || length < 1 || length > MAX
                || n <= 0 || n > 8192 || 64L + n + length + 32 > bytes.length) throw invalid();
        try {
            var m = json.readTree(bytes, 64, n);
            String name = m.path("fileName").asText("");
            String file = m.path("fileId").asText("");
            String owner = m.path("owner").asText("");
            String key = m.path("key").asText("");
            int version = m.path("version").asInt();
            if (!tenant.equals(m.path("tenant").asText()) || !"PLM1".equals(m.path("format").asText())
                    || !file.matches("F[0-9a-f]{8,40}") || name.isBlank() || name.length() > 255
                    || name.matches("(?s).*[\\p{Cc}\\p{Cf}/\\\\].*") || owner.isBlank() || key.isBlank() || version < 1) throw invalid();
            Request request = new Request("plm-" + Ids.randomHex(24), file, name, actor, purpose,
                    System.currentTimeMillis() + 120_000);
            return new Pending(request, tenant, owner, key, version, (int) length, bytes, new CompletableFuture<>());
        } catch (IOException e) {
            throw invalid();
        }
    }

    private static Errors.BizException invalid() {
        return Errors.biz(Errors.BAD_REQUEST, "请检查申请人、用途和本企业的 .plmenc 文件");
    }

    private boolean allowed(Pending p, Session s) {
        if (p == null || p.answer.isDone() || p.request.expires <= System.currentTimeMillis()
                || !p.tenant.equals(s.tenantId())) return false;
        if (!p.owner.equals(s.userId()) && !Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM sec_user WHERE tenant_id=? AND id=? AND role='ADMIN'
                AND status='ACTIVE' AND del_flag=0)
                """, Boolean.class, s.tenantId(), s.userId()))) return false;
        try {
            keys.requireActiveEnvelope(s.tenantId(), s.userId(), s.deviceId(), p.key, p.version);
            return true;
        } catch (Errors.BizException denied) {
            return false;
        }
    }

    public List<Request> list(Session s) {
        return pending.values().stream().filter(p -> allowed(p, s)).map(Pending::request).toList();
    }

    private Pending require(Session s, String id) {
        Pending p = pending.get(id);
        if (!allowed(p, s)) throw Errors.biz(Errors.NO_PERMISSION, "请求已结束或无权处理");
        return p;
    }

    public byte[] cipher(Session s, String id) {
        return require(s, id).cipher;
    }

    public void decide(Session s, String id, String file, boolean approve, InputStream body) throws IOException {
        Pending p = require(s, id);
        if (!p.request.fileId.equals(file)) throw invalid();
        byte[] plain = null;
        if (approve) {
            plain = body.readNBytes(p.size + 1);
            if (plain.length != p.size || !MessageDigest.isEqual(sha(plain),
                    java.util.Arrays.copyOfRange(p.cipher, 32, 64))) throw invalid();
        }
        if (!allowed(p, sessions.require(s.token()))) throw Errors.biz(Errors.NO_PERMISSION, "申请已过期");
        boolean handled = approve ? p.answer.complete(plain)
                : p.answer.completeExceptionally(Errors.biz(Errors.AUTH_REJECTED, "客户已拒绝本次申请"));
        if (!handled) throw Errors.biz(Errors.CONFLICT, "申请已处理");
    }
}
