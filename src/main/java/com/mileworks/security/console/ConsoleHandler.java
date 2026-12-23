package com.mileworks.security.console;

import com.mileworks.security.common.Errors;
import com.mileworks.security.common.R;
import com.mileworks.security.system.SettingsService;
import com.mileworks.security.system.SystemInfoService;
import com.mileworks.security.web.FluxStreams;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.io.InputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 控制台接口：工作台 / 文件 / 租户 / 密钥 / 审计 / 系统设置。
 *
 * <p>除建立会话外，所有接口都要求控制台会话令牌；文件类接口必须携带 tenantId，
 * 服务端会用 {@code tenant_id + file_id} 定位记录，前端改 fileId 无法跨租户读取。
 * 不传 tenantId 表示"全部租户"，仅影响查询范围，不是授权依据。</p>
 */
@Slf4j
@Component
public class ConsoleHandler {

    private final ConsoleService console;
    private final ConsoleSessionService sessions;
    private final SettingsService settings;
    private final SystemInfoService system;
    private final com.mileworks.security.service.ClientChannelService channel;
    private final com.mileworks.security.mapper.SecClientKekMapper kekMapper;
    private final com.mileworks.security.mapper.SecClientAuthRequestMapper authReqMapper;

    public ConsoleHandler(ConsoleService console, ConsoleSessionService sessions,
                          SettingsService settings, SystemInfoService system,
                          com.mileworks.security.service.ClientChannelService channel,
                          com.mileworks.security.mapper.SecClientKekMapper kekMapper,
                          com.mileworks.security.mapper.SecClientAuthRequestMapper authReqMapper) {
        this.console = console;
        this.sessions = sessions;
        this.settings = settings;
        this.system = system;
        this.channel = channel;
        this.kekMapper = kekMapper;
        this.authReqMapper = authReqMapper;
    }

    /**
     * 客户端管理：在线状态、客户端 KEK 元数据、反向授权申请。
     *
     * <p>只读视图：客户端 KEK 在这里仅有编号/版本/状态，永不存在查看密钥内容的入口。</p>
     */
    public Mono<ServerResponse> clients(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            String tenant = req.queryParam("tenantId").filter(v -> !v.isBlank()).orElse(null);
            var online = channel.allOnline();
            if (tenant != null) online.removeIf(c -> !tenant.equals(c.get("tenantId")));

            var kq = new com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper<
                    com.mileworks.security.entity.SecClientKek>()
                    .eq(com.mileworks.security.entity.SecClientKek::getDelFlag, 0);
            if (tenant != null) kq.eq(com.mileworks.security.entity.SecClientKek::getTenantId, tenant);
            kq.orderByDesc(com.mileworks.security.entity.SecClientKek::getCreateTime);
            var keks = kekMapper.selectList(kq);

            var aq = new com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper<
                    com.mileworks.security.entity.SecClientAuthRequest>();
            if (tenant != null) aq.eq(com.mileworks.security.entity.SecClientAuthRequest::getTenantId, tenant);
            aq.orderByDesc(com.mileworks.security.entity.SecClientAuthRequest::getCreateTime)
                    .last("limit 100");
            var reqs = authReqMapper.selectList(aq);
            // 一次性公钥与 DEK 密文属于运行时材料，管理端不返回
            reqs.forEach(r -> {
                r.setServerPubKey(null);
                r.setDekCipher(null);
            });

            long pending = reqs.stream().filter(r -> "PENDING".equals(r.getStatus())).count();
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("onlineCount", online.size());
            out.put("online", online);
            out.put("keks", keks);
            out.put("authRequests", reqs);
            out.put("pendingAuth", pending);
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ==================== 会话 ====================

    public Mono<ServerResponse> newSession(ServerRequest req) {
        return req.bodyToMono(Map.class).defaultIfEmpty(Map.of())
                .flatMap(body -> Mono.fromCallable(() -> {
                    String username = str(body, "username");
                    String password = str(body, "password");
                    String clientIp = ip(req);
                    if (!sessions.authenticate(username, password)) {
                        console.auditEvent(null, "LOGIN", "FAIL",
                                new ConsoleService.AuditActor(
                                        username == null || username.isBlank() ? "unknown" : username,
                                        clientIp),
                                "AUTH_FAILED", "控制台登录失败：用户名或口令不正确");
                        throw Errors.biz(Errors.UNAUTHORIZED, "用户名或密码不正确");
                    }
                    ConsoleSessionService.ConsoleSession s =
                            console.openSession(sessions, username, clientIp);
                    console.auditEvent(null, "LOGIN", "OK",
                            new ConsoleService.AuditActor(username, clientIp), null, null);
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("token", s.token());
                    out.put("expiresAt", s.expiresAt().toString());
                    out.put("user", Map.of("userId", s.userId(), "username", s.username(),
                            "role", s.role()));
                    out.put("scope", "PLATFORM_ADMIN");
                    out.put("tenantCodes", sessions.tenantCodes(s));
                    out.put("platformName", settings.platformName());
                    out.put("identityNotice", "平台管理员会话；租户隔离由服务端逐接口校验");
                    return R.ok(out);
                }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 退出登录：服务端立即失效该会话 */
    public Mono<ServerResponse> logout(ServerRequest req) {
        return Mono.fromCallable(() -> {
            ConsoleSessionService.ConsoleSession s = auth(req);
            sessions.revoke(req.queryParam("token").orElse(bearer(req)));
            console.auditEvent(null, "LOGOUT", "OK",
                    new ConsoleService.AuditActor(s.userId(), s.clientIp()), null, null);
            return R.ok(Map.of("loggedOut", true));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ==================== 工作台 ====================

    public Mono<ServerResponse> dashboard(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            return R.ok(console.dashboard(tenant(req)));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> overview(ServerRequest req) {
        return dashboard(req);
    }

    public Mono<ServerResponse> dependencies(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            return R.ok(console.dependencies());
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ==================== 租户 ====================

    public Mono<ServerResponse> tenants(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            return R.ok(console.tenantViews());
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> tenantDetail(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            return R.ok(console.tenantDetail(req.pathVariable("code")));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> createTenant(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            ConsoleSessionService.ConsoleSession s = auth(req);
            return R.ok(console.createTenant(str(body, "tenantCode"), str(body, "name"),
                    str(body, "remark"), str(body, "keyMode"), actor(s)));
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> tenantStatus(ServerRequest req) {
        return req.bodyToMono(Map.class).defaultIfEmpty(Map.of())
                .flatMap(body -> Mono.fromCallable(() -> {
                    ConsoleSessionService.ConsoleSession s = auth(req);
                    String status = str(body, "status");
                    if (status == null) status = req.queryParam("status").orElse(null);
                    return R.ok(console.setTenantStatus(req.pathVariable("code"), status, actor(s)));
                }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 切换租户密钥托管模式（SERVER_MANAGED / CLIENT_MANAGED） */
    public Mono<ServerResponse> keyMode(ServerRequest req) {
        return req.bodyToMono(Map.class).defaultIfEmpty(Map.of())
                .flatMap(body -> Mono.fromCallable(() -> {
                    ConsoleSessionService.ConsoleSession s = auth(req);
                    String mode = str(body, "keyMode");
                    if (mode == null) mode = req.queryParam("keyMode").orElse(null);
                    return R.ok(console.setKeyMode(req.pathVariable("code"), mode, actor(s)));
                }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ==================== 设备 ====================

    public Mono<ServerResponse> devices(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            return R.ok(console.deviceViews(tenant(req)));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> enableDevice(ServerRequest req) {
        return Mono.fromCallable(() -> {
            ConsoleSessionService.ConsoleSession s = auth(req);
            return R.ok(console.enableDevice(req.pathVariable("code"),
                    req.pathVariable("deviceId"), actor(s)));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ==================== 租户用户 ====================

    /** 平台级用户列表：可按租户筛选、按用户名/显示名搜索 */
    public Mono<ServerResponse> platformUsers(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            return R.ok(console.platformUsers(tenant(req), req.queryParam("q").orElse(null)));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> tenantUsers(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            return R.ok(console.userViews(req.pathVariable("code")));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> createTenantUser(ServerRequest req) {
        return req.bodyToMono(Map.class).defaultIfEmpty(Map.of())
                .flatMap(body -> Mono.fromCallable(() -> {
                    ConsoleSessionService.ConsoleSession s = auth(req);
                    return R.ok(console.createUser(req.pathVariable("code"),
                            str(body, "username"), str(body, "displayName"),
                            str(body, "email"), str(body, "role"), str(body, "password"), actor(s)));
                }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> memberPassword(ServerRequest req) {
        return req.bodyToMono(Map.class).defaultIfEmpty(Map.of())
                .flatMap(body -> Mono.fromCallable(() -> {
                    ConsoleSessionService.ConsoleSession s = auth(req);
                    return R.ok(console.setMemberPassword(req.pathVariable("code"), req.pathVariable("userId"),
                            str(body, "password"), actor(s)));
                }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok).onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> tenantUserStatus(ServerRequest req) {
        return req.bodyToMono(Map.class).defaultIfEmpty(Map.of())
                .flatMap(body -> Mono.fromCallable(() -> {
                    ConsoleSessionService.ConsoleSession s = auth(req);
                    String status = str(body, "status");
                    if (status == null) status = req.queryParam("status").orElse(null);
                    return R.ok(console.setUserStatus(req.pathVariable("code"),
                            req.pathVariable("userId"), status, actor(s)));
                }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> rotateKey(ServerRequest req) {
        return Mono.fromCallable(() -> {
            ConsoleSessionService.ConsoleSession s = auth(req);
            return R.ok(console.rotateKey(req.pathVariable("code"), actor(s)));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** DEK Rewrap：只重包装 DEK，不重新加密文件；逐文件校验后更新 */
    public Mono<ServerResponse> rewrap(ServerRequest req) {
        return Mono.fromCallable(() -> {
            ConsoleSessionService.ConsoleSession s = auth(req);
            return R.ok(console.rewrap(req.pathVariable("code"), actor(s)));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ==================== 文件 ====================

    public Mono<ServerResponse> upload(ServerRequest req) {
        String tenantCode = tenant(req);
        String fileName = req.queryParam("fileName")
                .orElseGet(() -> req.headers().firstHeader("X-File-Name"));
        long declared = parseLong(req.headers().firstHeader("Content-Length"), -1);

        return Mono.fromCallable(() -> {
            ConsoleSessionService.ConsoleSession s = auth(req);
            if (fileName == null || fileName.isBlank()) {
                throw Errors.biz(Errors.BAD_REQUEST, "缺少文件名");
            }
            InputStream in = FluxStreams.from(req.bodyToFlux(DataBuffer.class));
            return R.ok(console.upload(tenantCode, fileName, declared, in, actor(s)));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 平台级文件列表：关键字 / 租户 / 状态 / 时间范围 / 分页 */
    public Mono<ServerResponse> searchFiles(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            return R.ok(console.platformFiles(
                    tenant(req),
                    req.queryParam("q").orElse(null),
                    req.queryParam("status").orElse(null),
                    req.queryParam("from").orElse(null),
                    req.queryParam("to").orElse(null),
                    parseLong(req.queryParam("page").orElse("1"), 1),
                    parseLong(req.queryParam("size").orElse("20"), 20)));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> listFiles(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            long page = parseLong(req.queryParam("page").orElse("1"), 1);
            long size = parseLong(req.queryParam("size").orElse("100"), 100);
            String code = req.pathVariable("code");
            if (code == null || code.isBlank()) code = tenant(req);
            return R.ok(console.listFiles(code, page, size));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> fileDetail(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            return R.ok(console.fileDetail(tenant(req), req.pathVariable("fileId")));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 下载并自动解密：返回原始文件，响应头携带真实执行结果 */
    public Mono<ServerResponse> shareFile(ServerRequest req) {
        return req.bodyToMono(Map.class).defaultIfEmpty(Map.of()).flatMap(body -> Mono.fromCallable(() -> {
            ConsoleSessionService.ConsoleSession s = auth(req);
            if (!(body.get("shared") instanceof Boolean shared)) throw Errors.biz(Errors.BAD_REQUEST, "请选择共享范围");
            return R.ok(console.shareConsoleFile(tenant(req), req.pathVariable("fileId"), shared, actor(s)));
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok).onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> download(ServerRequest req) {
        return Mono.fromCallable(() -> {
            ConsoleSessionService.ConsoleSession s = auth(req);
            ConsoleService.DecryptResult r = console.decrypt(tenant(req),
                    req.pathVariable("fileId"), actor(s));
            auth(req);
            return ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .header(HttpHeaders.CONTENT_DISPOSITION, contentDisposition(r.fileName()))
                    .header("X-Decrypt-Ok", "true")
                    .header("X-Integrity-Ok", String.valueOf(r.integrityOk()))
                    .header("X-Key-Name", r.keyName())
                    .header("X-Key-Version", String.valueOf(r.keyVersion()))
                    .header("X-Plain-Sha256", r.sha256())
                    .header("X-Cipher-Size", String.valueOf(r.cipherSize()))
                    .header("X-Decrypt-Cost-Ms", String.valueOf(r.costMs()))
                    .cacheControl(CacheControl.noStore())
                    .body(r.data());
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(resp ->
                ServerResponse.status(resp.getStatusCode())
                        .headers(h -> h.addAll(resp.getHeaders()))
                        .bodyValue(resp.getBody())
        ).onErrorResume(this::handleError);
    }

    /** 下载密文（用于验证服务端保存的确实是密文） */
    public Mono<ServerResponse> cipher(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            String fileId = req.pathVariable("fileId");
            byte[] data = console.cipherBytes(tenant(req), fileId);
            return ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .header(HttpHeaders.CONTENT_DISPOSITION,
                            "attachment; filename=\"" + fileId + ".trd1\"")
                    .header("X-Cipher-Magic", data.length >= 4 ? new String(data, 0, 4, StandardCharsets.US_ASCII) : "")
                    .cacheControl(CacheControl.noStore())
                    .body(data);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(resp ->
                ServerResponse.status(resp.getStatusCode())
                        .headers(h -> h.addAll(resp.getHeaders()))
                        .bodyValue(resp.getBody())
        ).onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> deleteFile(ServerRequest req) {
        return Mono.fromCallable(() -> {
            ConsoleSessionService.ConsoleSession s = auth(req);
            return R.ok(console.deleteFile(tenant(req), req.pathVariable("fileId"), actor(s)));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 批量删除文件：Body { fileIds: [], tenantId?: "" } */
    public Mono<ServerResponse> batchDeleteFiles(ServerRequest req) {
        return req.bodyToMono(Map.class).defaultIfEmpty(Map.of())
                .flatMap(body -> Mono.fromCallable(() -> {
                    ConsoleSessionService.ConsoleSession s = auth(req);
                    Object raw = body.get("fileIds");
                    List<String> ids = new java.util.ArrayList<>();
                    if (raw instanceof List<?> list) {
                        for (Object o : list) {
                            if (o != null) ids.add(String.valueOf(o));
                        }
                    }
                    String tenantCode = str(body, "tenantId");
                    if (tenantCode == null || tenantCode.isBlank()) tenantCode = tenant(req);
                    return R.ok(console.deleteFiles(ids, tenantCode, actor(s)));
                }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ==================== 密钥 ====================

    public Mono<ServerResponse> keys(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            return R.ok(console.keyViews());
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> keyDetail(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            return R.ok(console.keyDetail(req.pathVariable("code")));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ==================== 审计 ====================

    public Mono<ServerResponse> audit(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            String tenantCode = req.queryParam("tenantId").orElse(null);
            // 兼容旧客户端：仅带 limit 参数时仍返回数组
            boolean legacy = req.queryParam("limit").isPresent()
                    && req.queryParam("page").isEmpty()
                    && req.queryParam("size").isEmpty();
            if (legacy) {
                int limit = (int) parseLong(req.queryParam("limit").orElse("100"), 100);
                return R.ok(console.auditRows(tenantCode, limit));
            }
            return R.ok(console.auditSearch(
                    tenantCode,
                    req.queryParam("operation").orElse(null),
                    req.queryParam("result").orElse(null),
                    req.queryParam("operator").orElse(null),
                    req.queryParam("fileId").orElse(null),
                    req.queryParam("from").orElse(null),
                    req.queryParam("to").orElse(null),
                    parseLong(req.queryParam("page").orElse("1"), 1),
                    parseLong(req.queryParam("size").orElse("20"), 20)));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> auditDetail(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            return R.ok(console.auditDetail(req.pathVariable("id")));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ==================== 系统设置 ====================

    public Mono<ServerResponse> settings(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            return R.ok(settings.view());
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> updateSettings(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            ConsoleSessionService.ConsoleSession s = auth(req);
            Map<String, Object> updated = settings.update(body, s.userId());
            console.auditEvent(null, "SETTINGS_UPDATE", "OK", actor(s), null,
                    "更新设置项：" + body.keySet());
            return R.ok(updated);
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> cleanupTemp(ServerRequest req) {
        return Mono.fromCallable(() -> {
            ConsoleSessionService.ConsoleSession s = auth(req);
            Map<String, Object> result = system.cleanupTempFiles("MANUAL");
            console.auditEvent(null, "TEMP_CLEANUP", "OK", actor(s), null,
                    "清理临时文件 " + result.get("deleted") + " 个，共 " + result.get("bytes") + " 字节");
            return R.ok(result);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> systemInfo(ServerRequest req) {
        return Mono.fromCallable(() -> {
            auth(req);
            return R.ok(system.info());
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** 依赖连接测试：openbao / minio / database */
    public Mono<ServerResponse> testDependency(ServerRequest req) {
        return Mono.fromCallable(() -> {
            ConsoleSessionService.ConsoleSession s = auth(req);
            String target = req.pathVariable("target");
            Map<String, Object> result;
            try {
                result = system.testDependency(target);
            } catch (IllegalArgumentException e) {
                throw Errors.biz(Errors.BAD_REQUEST, e.getMessage());
            }
            console.auditEvent(null, "DEPENDENCY_TEST",
                    Boolean.TRUE.equals(result.get("ok")) ? "OK" : "FAIL", actor(s),
                    Boolean.TRUE.equals(result.get("ok")) ? null : "TEST_FAILED",
                    "连接测试：" + target);
            return R.ok(result);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ==================== 内部 ====================

    private ConsoleSessionService.ConsoleSession auth(ServerRequest req) {
        return sessions.require(bearer(req));
    }

    private static ConsoleService.AuditActor actor(ConsoleSessionService.ConsoleSession s) {
        return new ConsoleService.AuditActor(s.userId(), s.clientIp());
    }

    private static String ip(ServerRequest req) {
        return req.remoteAddress().map(a -> a.getAddress().getHostAddress()).orElse(null);
    }

    private static String tenant(ServerRequest req) {
        String h = req.headers().firstHeader("X-Tenant-Id");
        return (h != null && !h.isBlank()) ? h : req.queryParam("tenantId").orElse(null);
    }

    private static String bearer(ServerRequest req) {
        String h = req.headers().firstHeader("Authorization");
        if (h == null || !h.startsWith("Bearer ")) return null;
        return h.substring(7);
    }

    private static String contentDisposition(String name) {
        String encoded = URLEncoder.encode(name == null ? "file" : name, StandardCharsets.UTF_8)
                .replace("+", "%20");
        String ascii = (name == null ? "file" : name).replaceAll("[^\\x20-\\x7E]", "_").replace("\"", "");
        return "attachment; filename=\"" + ascii + "\"; filename*=UTF-8''" + encoded;
    }

    private Mono<ServerResponse> ok(R<?> r) {
        return ServerResponse.ok().contentType(MediaType.APPLICATION_JSON).bodyValue(r);
    }

    private Mono<ServerResponse> handleError(Throwable e) {
        Throwable cause = e.getCause() != null ? e.getCause() : e;
        if (cause instanceof Errors.BizException b) {
            return ServerResponse.status(statusOf(b.getCode()))
                    .contentType(MediaType.APPLICATION_JSON)
                    .bodyValue(R.fail(b.getCode(), b.getMessage()));
        }
        log.error("控制台接口异常: {}", cause.getClass().getName(), cause);
        return ServerResponse.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(R.fail(Errors.INTERNAL, "服务端内部错误"));
    }

    private HttpStatus statusOf(int code) {
        if (code == 40001 || code == 40002) return HttpStatus.BAD_REQUEST;
        if (code == 40101 || code == 40102 || code == 40103) return HttpStatus.UNAUTHORIZED;
        if (code >= 40301 && code <= 40307) return HttpStatus.FORBIDDEN;
        if (code == Errors.AUTH_TIMEOUT) return HttpStatus.REQUEST_TIMEOUT;
        if (code == 40401) return HttpStatus.NOT_FOUND;
        if (code >= 40901 && code <= 40903) return HttpStatus.CONFLICT;
        if (code == 41301) return HttpStatus.PAYLOAD_TOO_LARGE;
        if (code == 50301) return HttpStatus.SERVICE_UNAVAILABLE;
        return HttpStatus.INTERNAL_SERVER_ERROR;
    }

    private static long parseLong(String s, long def) {
        if (s == null) return def;
        try { return Long.parseLong(s); } catch (Exception e) { return def; }
    }

    private static String str(Map<?, ?> m, String k) {
        Object v = m == null ? null : m.get(k);
        return v == null ? null : String.valueOf(v);
    }
}
