package com.mileworks.security.web;

import com.mileworks.security.audit.AuditService;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.R;
import com.mileworks.security.service.SessionService;
import com.mileworks.security.service.SharedKeyService;
import com.mileworks.security.service.TeamDeviceService;
import com.mileworks.security.service.TeamDeliveryService;
import com.mileworks.security.service.PlmDeliveryService;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.List;
import java.util.Map;

/**
 * 模式二接口：用户公钥、企业共享 KEK、成员密钥包、私钥口令备份。
 *
 * <p>该组接口只处理“已加密的密钥材料”（公钥、密钥包密文、备份密文），
 * 任何明文 KEK / 明文私钥都不会出现在请求或响应中。</p>
 */
@Component
public class KeyHandler {

    private final SessionService sessions;
    private final SharedKeyService keys;
    private final AuditService audit;
    private final TeamDeviceService devices;
    private final TeamDeliveryService deliveries;
    private final PlmDeliveryService plm;

    public KeyHandler(SessionService sessions, SharedKeyService keys, AuditService audit, TeamDeviceService devices, TeamDeliveryService deliveries, PlmDeliveryService plm) {
        this.plm = plm;
        this.deliveries = deliveries;
        this.devices = devices;
        this.sessions = sessions;
        this.keys = keys;
        this.audit = audit;
    }

    public Mono<ServerResponse> plmRequest(ServerRequest req) {
        return Mono.defer(() -> {
            String tenant = plm.authenticate(bearer(req));
            try (var body = FluxStreams.from(req.bodyToFlux(DataBuffer.class))) {
                return plm.request(tenant, req.headers().firstHeader("X-Plm-User"),
                        req.headers().firstHeader("X-Plm-Purpose"), body);
            } catch (java.io.IOException e) {
                return Mono.<byte[]>error(e);
            }
        }).subscribeOn(Schedulers.boundedElastic())
                .flatMap(this::binary).onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> plmCipher(ServerRequest req) {
        return Mono.fromCallable(() -> plm.cipher(sessions.require(bearer(req)), req.pathVariable("id")))
                .subscribeOn(Schedulers.boundedElastic()).flatMap(this::binary).onErrorResume(this::handleError);
    }

    private Mono<ServerResponse> binary(byte[] data) {
        return ServerResponse.ok().header("Cache-Control", "no-store")
                .contentType(MediaType.APPLICATION_OCTET_STREAM).bodyValue(data);
    }

    public Mono<ServerResponse> deliver(ServerRequest req) {
        return Mono.fromCallable(() -> {
            var s = sessions.require(bearer(req));
            String id = req.pathVariable("id");
            String file = req.headers().firstHeader("X-File-Id");
            boolean approve = "APPROVE".equals(req.headers().firstHeader("X-Decision"));
            if (!approve && !"REJECT".equals(req.headers().firstHeader("X-Decision"))) {
                throw Errors.biz(Errors.BAD_REQUEST, "请明确同意或拒绝");
            }
            try (var body = FluxStreams.from(req.bodyToFlux(DataBuffer.class))) {
                if (id.startsWith("plm-")) {
                    plm.decide(s, id, file, approve, body);
                } else {
                    deliveries.decide(s, id, file, approve, body);
                }
            }
            audit.record(s.tenantId(), approve ? "TEAM_DELIVERY_APPROVE" : "TEAM_DELIVERY_REJECT", "OK",
                    s.userId(), null, s.deviceId(), null, file, null, null, id, null, null, null, null, null, null);
            return R.ok(Map.of("accepted", true));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok).onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> activate(ServerRequest req) {
        return Mono.fromCallable(() -> {
            var s = sessions.require(bearer(req));
            var result = keys.activate(s);
            audit.record(s.tenantId(), "TEAM_ACTIVATE", "OK", s.userId(), null, s.deviceId(), null,
                    null, null, null, null, null, null, null, null, null, null);
            return R.ok(result);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok).onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> join(ServerRequest req) {
        return req.bodyToMono(Map.class).defaultIfEmpty(Map.of()).flatMap(body -> Mono.fromCallable(() -> {
            var s = sessions.require(bearer(req));
            return R.ok(devices.join(s, str(body, "publicKey"), Boolean.TRUE.equals(body.get("retry"))));
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok).onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> decide(ServerRequest req) {
        return req.bodyToMono(Map.class).defaultIfEmpty(Map.of()).flatMap(body -> Mono.fromCallable(() -> {
            var s = sessions.require(bearer(req));
            String id = str(body, "requestId");
            if (!(body.get("approve") instanceof Boolean approve)) throw Errors.biz(Errors.BAD_REQUEST, "请选择处理结果");
            var result = devices.decide(s, id, str(body, "fingerprint"), approve,
                    body.get("packages") instanceof List<?> list ? list : List.of());
            audit.record(s.tenantId(), approve ? "TEAM_DEVICE_APPROVE" : "TEAM_DEVICE_REJECT", "OK",
                    s.userId(), null, s.deviceId(), null, null, null, null, id, null, null, null, null, null, null);
            return R.ok(result);
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok).onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> recipients(ServerRequest req) {
        return Mono.fromCallable(() -> R.ok(Map.of("records", devices.recipients(sessions.require(bearer(req))))))
                .subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok).onErrorResume(this::handleError);
    }

    /** 当前账号的模式二状态：身份公钥、备份、共享 KEK 与我自己的密钥包。 */
    public Mono<ServerResponse> me(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            var result = devices.me(s);
            result.put("deliveries", deliveries.list(s));
            result.put("plmRequests", plm.list(s));
            return R.ok(result);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 登记本机用户公钥（只上传公钥，私钥永不出本机）。 */
    public Mono<ServerResponse> registerMe(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            Map<String, Object> out = keys.registerIdentity(s.tenantId(), s.userId(),
                    str(body, "publicKey"), str(body, "algorithm"));
            audit.record(s.tenantId(), "USER_KEY_REGISTER", "OK", s.userId(), null,
                    s.deviceId(), null, null, null, null, null, null, null, null, null, null, null);
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 租户成员与公钥/密钥包状态（公钥是公开信息，用于管理员分发密钥包）。 */
    public Mono<ServerResponse> members(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            List<Map<String, Object>> rows = keys.members(s.tenantId());
            return R.ok(Map.of("total", rows.size(), "records", rows));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 创建共享 KEK 版本（首次引导或轮换），同时提交各成员密钥包。 */
    @SuppressWarnings("unchecked")
    public Mono<ServerResponse> createShared(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            Object rawEnvelopes = body.get("envelopes");
            List<Map<?, ?>> envelopes = rawEnvelopes instanceof List<?> list
                    ? (List<Map<?, ?>>) list : null;
            var active = keys.activeKek(s.tenantId());
            if (active != null) {
                keys.requireActiveEnvelope(s.tenantId(), s.userId(), s.deviceId(), active.getKekId(), active.getKekVersion());
            }
            Map<String, Object> out = keys.createVersion(s.tenantId(), s.userId(),
                    str(body, "kekId"), intVal(body, "kekVersion", 1),
                    str(body, "algorithm"), envelopes);
            audit.record(s.tenantId(), "SHARED_KEK_CREATE", "OK", s.userId(), null,
                    s.deviceId(), null, null, null, null, null, null, null, null, null, null, null);
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 管理员为单个成员分发/更新当前版本密钥包。 */
    public Mono<ServerResponse> grantEnvelope(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            String userId = str(body, "userId");
            var active = keys.activeKek(s.tenantId());
            if (active == null) throw Errors.biz(Errors.CONFLICT, "尚未启用企业自管");
            keys.requireActiveEnvelope(s.tenantId(), s.userId(), s.deviceId(), active.getKekId(), active.getKekVersion());
            Map<String, Object> out = keys.grantEnvelope(s.tenantId(), s.userId(), userId,
                    intVal(body, "kekVersion", 0) == 0 ? null : intVal(body, "kekVersion", 0),
                    str(body, "envelope"), str(body, "keyFingerprint"));
            audit.record(s.tenantId(), "SHARED_KEK_GRANT", "OK", s.userId(), null,
                    s.deviceId(), null, null, null, null, null, null, null, null, null, null, null);
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 撤销成员的企业共享密钥授权（只影响后续获取）。 */
    public Mono<ServerResponse> revokeEnvelope(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            String userId = req.pathVariable("userId");
            if (userId.equals(s.userId())) {
                throw Errors.biz(Errors.BAD_REQUEST, "不能撤销自己的企业共享密钥授权，请由其他管理员操作");
            }
            Map<String, Object> out = keys.revokeEnvelopes(s.tenantId(), s.userId(), userId);
            audit.record(s.tenantId(), "SHARED_KEK_REVOKE", "OK", s.userId(), null,
                    s.deviceId(), null, null, null, null, null, null, null, null, null, null, null);
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 私钥口令备份（密文上传，服务端无法解开）。 */
    public Mono<ServerResponse> putBackup(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            Map<String, Object> out = keys.saveBackup(s.tenantId(), s.userId(),
                    str(body, "blob"), str(body, "kdf"), intVal(body, "iterations", 0),
                    intVal(body, "keyVersion", 0));
            audit.record(s.tenantId(), "USER_KEY_BACKUP", "OK", s.userId(), null,
                    s.deviceId(), null, null, null, null, null, null, null, null, null, null, null);
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 取回自己的私钥备份密文（换电脑恢复时使用）。 */
    public Mono<ServerResponse> getBackup(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            Map<String, Object> out = keys.backup(s.tenantId(), s.userId());
            audit.record(s.tenantId(), "USER_KEY_BACKUP_READ", "OK", s.userId(), null,
                    s.deviceId(), null, null, null, null, null, null, null, null, null, null, null);
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ==================== 内部 ====================

    private Mono<ServerResponse> ok(R<?> r) {
        return ServerResponse.ok().contentType(MediaType.APPLICATION_JSON).bodyValue(r);
    }

    private Mono<ServerResponse> handleError(Throwable e) {
        Throwable cause = e.getCause() != null ? e.getCause() : e;
        if (cause instanceof Errors.BizException b) {
            return ServerResponse.status(statusOf(b.getCode()))
                    .bodyValue(R.fail(b.getCode(), b.getMessage()));
        }
        return ServerResponse.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .bodyValue(R.fail(Errors.INTERNAL, "服务端内部错误"));
    }

    private static HttpStatus statusOf(int code) {
        if (code == 40001 || code == 40002) return HttpStatus.BAD_REQUEST;
        if (code == 40101 || code == 40102 || code == 40103) return HttpStatus.UNAUTHORIZED;
        if (code >= 40301 && code <= 40307) return HttpStatus.FORBIDDEN;
        if (code == 40401) return HttpStatus.NOT_FOUND;
        if (code == 40801) return HttpStatus.REQUEST_TIMEOUT;
        if (code >= 40901 && code <= 40903) return HttpStatus.CONFLICT;
        if (code == 41301) return HttpStatus.PAYLOAD_TOO_LARGE;
        return HttpStatus.INTERNAL_SERVER_ERROR;
    }

    private static String bearer(ServerRequest req) {
        String h = req.headers().firstHeader("Authorization");
        if (h == null || !h.startsWith("Bearer ")) return null;
        return h.substring(7);
    }

    private static String str(Map<?, ?> m, String k) {
        Object v = m == null ? null : m.get(k);
        return v == null ? null : String.valueOf(v);
    }

    private static int intVal(Map<?, ?> m, String k, int def) {
        Object v = m == null ? null : m.get(k);
        if (v == null) return def;
        try {
            return Integer.parseInt(String.valueOf(v));
        } catch (Exception e) {
            return def;
        }
    }
}
