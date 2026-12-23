package com.mileworks.security.web;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.R;
import com.mileworks.security.entity.*;
import com.mileworks.security.mapper.SecAuditLogMapper;
import com.mileworks.security.mapper.SecDecryptRequestMapper;
import com.mileworks.security.mapper.SecFileAuthorizationMapper;
import com.mileworks.security.mapper.SecUserMapper;
import com.mileworks.security.service.GrantService;
import com.mileworks.security.service.SessionService;
import com.mileworks.security.audit.AuditService;
import lombok.extern.slf4j.Slf4j;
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

/** 管理后台接口：审计、用户、授权、审批、统计 */
@Slf4j
@Component
public class AdminHandler {

    private final SecAuditLogMapper auditMapper;
    private final SecUserMapper userMapper;
    private final SecFileAuthorizationMapper authzMapper;
    private final SecDecryptRequestMapper requestMapper;
    private final SessionService sessions;
    private final GrantService grants;
    private final AuditService audit;

    public AdminHandler(SecAuditLogMapper auditMapper, SecUserMapper userMapper,
                        SecFileAuthorizationMapper authzMapper, SecDecryptRequestMapper requestMapper,
                        SessionService sessions, GrantService grants, AuditService audit) {
        this.auditMapper = auditMapper;
        this.userMapper = userMapper;
        this.authzMapper = authzMapper;
        this.requestMapper = requestMapper;
        this.sessions = sessions;
        this.grants = grants;
        this.audit = audit;
    }

    private SessionService.Session requireAdmin(ServerRequest request) {
        SessionService.Session session = sessions.require(bearer(request));
        SecUser member = userMapper.selectById(session.userId());
        if (member == null || !session.tenantId().equals(member.getTenantId())
                || !"ADMIN".equals(member.getRole()) || !"ACTIVE".equals(member.getStatus())) {
            throw Errors.biz(Errors.NO_PERMISSION, "需要企业管理员权限");
        }
        return session;
    }

    public Mono<ServerResponse> auditList(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = requireAdmin(req);
            long page = p(req, "page", 1), size = p(req, "size", 50);
            LambdaQueryWrapper<SecAuditLog> q = new LambdaQueryWrapper<SecAuditLog>()
                    .eq(SecAuditLog::getTenantId, s.tenantId());
            q.eq(req.queryParam("operation").filter(v -> !v.isBlank()).isPresent(),
                    SecAuditLog::getOperation, req.queryParam("operation").orElse(null));
            q.eq(req.queryParam("result").filter(v -> !v.isBlank()).isPresent(),
                    SecAuditLog::getResult, req.queryParam("result").orElse(null));
            q.eq(req.queryParam("userId").filter(v -> !v.isBlank()).isPresent(),
                    SecAuditLog::getUserId, req.queryParam("userId").orElse(null));
            q.eq(req.queryParam("fileId").filter(v -> !v.isBlank()).isPresent(),
                    SecAuditLog::getFileId, req.queryParam("fileId").orElse(null));
            q.eq(req.queryParam("deviceId").filter(v -> !v.isBlank()).isPresent(),
                    SecAuditLog::getDeviceId, req.queryParam("deviceId").orElse(null));
            q.orderByDesc(SecAuditLog::getCreateTime);
            List<SecAuditLog> all = auditMapper.selectList(q);
            long total = all.size();
            long from = Math.min((page - 1) * size, total);
            long to = Math.min(from + size, total);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("total", total);
            out.put("records", all.subList((int) from, (int) to));
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> users(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = requireAdmin(req);
            List<SecUser> list = userMapper.selectList(new LambdaQueryWrapper<SecUser>()
                    .eq(SecUser::getTenantId, s.tenantId()).eq(SecUser::getDelFlag, 0));
            list.forEach(u -> u.setEmail(u.getEmail()));
            return R.ok(list);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> authorizations(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = requireAdmin(req);
            LambdaQueryWrapper<SecFileAuthorization> q = new LambdaQueryWrapper<SecFileAuthorization>()
                    .eq(SecFileAuthorization::getTenantId, s.tenantId())
                    .eq(SecFileAuthorization::getDelFlag, 0);
            q.eq(req.queryParam("fileId").filter(v -> !v.isBlank()).isPresent(),
                    SecFileAuthorization::getFileId, req.queryParam("fileId").orElse(null));
            return R.ok(authzMapper.selectList(q));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> grant(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            SessionService.Session s = requireAdmin(req);
            String uid = req.pathVariable("uid");
            SecFileAuthorization a = authzMapper.selectOne(new LambdaQueryWrapper<SecFileAuthorization>()
                    .eq(SecFileAuthorization::getTenantId, s.tenantId())
                    .eq(SecFileAuthorization::getFileId, req.pathVariable("fid"))
                    .eq(SecFileAuthorization::getUserId, uid));
            boolean isNew = a == null;
            if (isNew) {
                a = new SecFileAuthorization();
                a.setId(com.mileworks.security.common.Ids.next("authz"));
                a.setTenantId(s.tenantId());
                a.setFileId(req.pathVariable("fid"));
                a.setUserId(uid);
                a.setSource("MANUAL");
                a.setCreateTime(java.time.LocalDateTime.now());
            }
            a.setCanDownload(Boolean.TRUE.equals(body.get("canDownload")));
            a.setCanDecrypt(Boolean.TRUE.equals(body.get("canDecrypt")));
            a.setGrantMode(str(body, "grantMode") == null ? "AUTO" : str(body, "grantMode"));
            a.setStatus("ACTIVE");
            if (isNew) authzMapper.insert(a); else authzMapper.updateById(a);
            return R.ok(a);
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> requests(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = requireAdmin(req);
            return R.ok(grants.listRequests(s.tenantId(), req.queryParam("status").orElse(null)));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> approve(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            SessionService.Session s = requireAdmin(req);
            grants.approve(s.tenantId(), req.pathVariable("no"), s.userId(),
                    str(body, "comment"), intVal(body, "expireMinutes", 30));
            audit.record(s.tenantId(), "DECRYPT_APPROVE", "OK", s.userId(), null, s.deviceId(),
                    null, null, null, null, null, req.pathVariable("no"), ip(req), null, null, null, null);
            return R.ok(Map.of("status", "APPROVED"));
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> reject(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            SessionService.Session s = requireAdmin(req);
            grants.reject(s.tenantId(), req.pathVariable("no"), s.userId(), str(body, "reason"));
            return R.ok(Map.of("status", "REJECTED"));
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> dashboard(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = requireAdmin(req);
            long files = auditMapper.selectCount(new LambdaQueryWrapper<SecAuditLog>()
                    .eq(SecAuditLog::getTenantId, s.tenantId()).eq(SecAuditLog::getOperation, "UPLOAD"));
            long grantsOk = auditMapper.selectCount(new LambdaQueryWrapper<SecAuditLog>()
                    .eq(SecAuditLog::getTenantId, s.tenantId()).eq(SecAuditLog::getOperation, "GRANT_ISSUED"));
            long denies = auditMapper.selectCount(new LambdaQueryWrapper<SecAuditLog>()
                    .eq(SecAuditLog::getTenantId, s.tenantId()).eq(SecAuditLog::getResult, "DENY"));
            long fails = auditMapper.selectCount(new LambdaQueryWrapper<SecAuditLog>()
                    .eq(SecAuditLog::getTenantId, s.tenantId()).eq(SecAuditLog::getResult, "FAIL"));
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("uploadCount", files);
            d.put("grantIssuedCount", grantsOk);
            d.put("denyCount", denies);
            d.put("failCount", fails);
            return R.ok(d);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    private Mono<ServerResponse> ok(R<?> r) {
        return ServerResponse.ok().contentType(MediaType.APPLICATION_JSON).bodyValue(r);
    }

    private Mono<ServerResponse> handleError(Throwable e) {
        Throwable c = e.getCause() != null && !(e instanceof Errors.BizException) ? e.getCause() : e;
        if (c instanceof Errors.BizException b) {
            return ServerResponse.status(HttpStatus.BAD_REQUEST).bodyValue(R.fail(b.getCode(), b.getMessage()));
        }
        log.error("管理接口异常: {}", c.getClass().getName());
        return ServerResponse.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .bodyValue(R.fail(Errors.INTERNAL, "服务端内部错误"));
    }

    private static String bearer(ServerRequest req) {
        String h = req.headers().firstHeader("Authorization");
        return h != null && h.startsWith("Bearer ") ? h.substring(7) : null;
    }

    private static String ip(ServerRequest req) {
        return req.exchange().getRequest().getRemoteAddress() == null ? null
                : req.exchange().getRequest().getRemoteAddress().getAddress().getHostAddress();
    }

    private static long p(ServerRequest req, String k, long def) {
        try { return Long.parseLong(req.queryParam(k).orElse(String.valueOf(def))); }
        catch (Exception e) { return def; }
    }

    private static int intVal(Map<?, ?> m, String k, int def) {
        Object v = m.get(k);
        if (v == null) return def;
        try { return Integer.parseInt(String.valueOf(v)); } catch (Exception e) { return def; }
    }

    private static String str(Map<?, ?> m, String k) {
        Object v = m.get(k);
        return v == null ? null : String.valueOf(v);
    }
}
