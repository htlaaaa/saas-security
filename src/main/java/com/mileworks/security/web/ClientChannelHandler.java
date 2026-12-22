package com.mileworks.security.web;

import com.mileworks.security.audit.AuditService;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.R;
import com.mileworks.security.entity.SecClientAuthRequest;
import com.mileworks.security.service.ClientChannelService;
import com.mileworks.security.service.ClientKekService;
import com.mileworks.security.service.SessionService;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 客户端专用接口：KEK 元数据与通道状态。
 *
 * <p>严格只收发元数据：任何请求体中的密钥材料字段都会被拒绝（400），
 * 服务端不存在读取客户端 KEK 的通道。</p>
 */
@Component
public class ClientChannelHandler {

    private final SessionService sessions;
    private final ClientKekService keks;
    private final ClientChannelService channel;
    private final AuditService audit;
    private final com.mileworks.security.service.TenantService tenants;

    public ClientChannelHandler(SessionService sessions, ClientKekService keks,
                                ClientChannelService channel, AuditService audit,
                                com.mileworks.security.service.TenantService tenants) {
        this.sessions = sessions;
        this.keks = keks;
        this.channel = channel;
        this.audit = audit;
        this.tenants = tenants;
    }

    /** 客户端本地生成 KEK 后上报元数据 */
    public Mono<ServerResponse> registerKek(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            Map<String, Object> out = keks.register(s.tenantId(), s.deviceId(), body);
            audit.record(s.tenantId(), "CLIENT_KEK_REGISTER", "OK", s.userId(), null,
                    s.deviceId(), null, null, null, null, null, null, null, null, null,
                    null, null);
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> listKeks(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            List<Map<String, Object>> rows =
                    keks.list(s.tenantId(), req.queryParam("deviceId").orElse(s.deviceId()));
            return R.ok(Map.of("total", rows.size(), "records", rows));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> disableKek(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            Integer version = req.queryParam("version").map(Integer::valueOf).orElse(null);
            Map<String, Object> out = keks.disable(s.tenantId(), s.deviceId(),
                    req.pathVariable("id"), version);
            audit.record(s.tenantId(), "CLIENT_KEK_DISABLE", "OK", s.userId(), null,
                    s.deviceId(), null, null, null, null, null, null, null, null, null,
                    null, null);
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 通道状态：在线、最后心跳、当前 KEK */
    public Mono<ServerResponse> status(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            boolean online = channel.isOnline(s.deviceId());
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("online", online);
            out.put("deviceId", s.deviceId());
            // 租户级密钥模式：客户端据此决定上传/下载通道（服务端仍会逐请求校验）
            out.put("tenantKeyMode", tenants.keyModeOf(s.tenantId()));
            out.put("wsPath", "/api/v1/client/ws");
            for (Map<String, Object> c : channel.onlineClients(s.tenantId())) {
                if (s.deviceId().equals(c.get("deviceId"))) {
                    out.put("clientVersion", c.get("clientVersion"));
                    out.put("kekId", c.get("kekId"));
                    out.put("kekVersion", c.get("kekVersion"));
                    out.put("lastHeartbeat", c.get("lastHeartbeat"));
                }
            }
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 本设备的反向授权历史（不含任何密钥材料） */
    public Mono<ServerResponse> authRequests(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            List<SecClientAuthRequest> rows = channel.authRequests(
                    s.tenantId(), req.queryParam("status").orElse(null), 100);
            List<Map<String, Object>> list = rows.stream()
                    .filter(r -> s.deviceId().equals(r.getDeviceId()))
                    .map(ClientChannelHandler::view).toList();
            return R.ok(Map.of("total", list.size(), "records", list));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    private static Map<String, Object> view(SecClientAuthRequest r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("requestId", r.getRequestId());
        m.put("fileId", r.getFileId());
        m.put("opType", r.getOpType());
        m.put("requester", r.getRequester());
        m.put("reason", r.getReason());
        m.put("status", r.getStatus());
        m.put("autoApproved", r.getAutoApproved());
        m.put("createdAt", r.getCreateTime() == null ? null : r.getCreateTime().toString());
        m.put("decidedAt", r.getDecidedTime() == null ? null : r.getDecidedTime().toString());
        m.put("expiresAt", r.getExpireTime() == null ? null : r.getExpireTime().toString());
        // serverPubKey / dekCipher 一律不返回
        return m;
    }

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
        if (code == 41301) return HttpStatus.CONFLICT;
        return HttpStatus.INTERNAL_SERVER_ERROR;
    }

    private static String bearer(ServerRequest req) {
        String h = req.headers().firstHeader("Authorization");
        if (h == null || !h.startsWith("Bearer ")) return null;
        return h.substring(7);
    }
}
