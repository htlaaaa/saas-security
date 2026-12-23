package com.mileworks.security.web;

import com.mileworks.security.audit.AuditService;
import com.mileworks.security.auth.GrantCrypto;
import com.mileworks.security.auth.MemberPassword;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.R;
import com.mileworks.security.config.SecurityProperties;
import com.mileworks.security.crypto.CryptoService;
import com.mileworks.security.entity.*;
import com.mileworks.security.kms.KeyService;
import com.mileworks.security.kms.TransportKeyService;
import com.mileworks.security.mapper.SecGrantMapper;
import com.mileworks.security.mapper.SecUserMapper;
import com.mileworks.security.service.*;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.*;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;

@Slf4j
@Component
public class SecurityHandler {

    private final TenantService tenants;
    private final DeviceService devices;
    private final SessionService sessions;
    private final FileService files;
    private final GrantService grants;
    private final AuditService audit;
    private final KeyService keyService;
    private final CryptoService crypto;
    private final SecUserMapper userMapper;
    private final SecGrantMapper grantMapper;
    private final SecurityProperties props;
    private final com.mileworks.security.service.WorkspaceService workspace;
    private final TransportKeyService transport;
    private final javax.sql.DataSource dataSource;
    private final ClientKekService clientKeks;
    private final ClientChannelService channel;
    private final SharedKeyService sharedKeks;

    public SecurityHandler(TenantService tenants, DeviceService devices, SessionService sessions,
                           FileService files, GrantService grants, AuditService audit,
                           KeyService keyService, CryptoService crypto,
                           SecUserMapper userMapper, SecGrantMapper grantMapper,
                           SecurityProperties props,
                           com.mileworks.security.service.WorkspaceService workspace,
                           TransportKeyService transport,
                           javax.sql.DataSource dataSource,
                           ClientKekService clientKeks,
                           ClientChannelService channel,
                           SharedKeyService sharedKeks) {
        this.tenants = tenants;
        this.devices = devices;
        this.sessions = sessions;
        this.files = files;
        this.grants = grants;
        this.audit = audit;
        this.keyService = keyService;
        this.crypto = crypto;
        this.userMapper = userMapper;
        this.grantMapper = grantMapper;
        this.props = props;
        this.workspace = workspace;
        this.transport = transport;
        this.dataSource = dataSource;
        this.clientKeks = clientKeks;
        this.channel = channel;
        this.sharedKeks = sharedKeks;
    }

    // ============ 公共 ============

    public Mono<ServerResponse> health(ServerRequest req) {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("status", "UP");
        d.put("version", "1.0.0");
        Map<String, Object> deps = new LinkedHashMap<>();
        deps.put("database", databaseHealthy() ? "UP" : "DOWN");
        deps.put("storage", props.getStorage().getType());
        deps.put("openbao", keyService.healthy() ? "UP" : "DOWN");
        d.put("dependencies", deps);
        return ok(R.ok(d));
    }

    /** 真实探活：连接池取连接并校验 */
    private boolean databaseHealthy() {
        try (java.sql.Connection c = dataSource.getConnection()) {
            return c.isValid(2);
        } catch (Exception e) {
            return false;
        }
    }

    // ============ 认证与设备 ============

    public Mono<ServerResponse> register(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            String code = str(body, "tenantCode");
            String username = str(body, "username");
            String pwd = str(body, "password");
            // dev 模式：用户不存在则自动从 PLM 同步（真实 PLM 集成阶段替换为回调 PLM 认证）
            syncUserIfNeeded(code, username, pwd);
            SecDevice d = devices.register(code, username, str(body, "deviceName"),
                    str(body, "osInfo"), str(body, "appVersion"), str(body, "publicKey"));
            SessionService.Session s = sessions.create(code, d.getUserId(), d.getId(),
                    ip(req.exchange().getRequest()), req.exchange().getRequest().getHeaders().getFirst("User-Agent"));
            audit.record(code, "DEVICE_REGISTER", "OK", d.getUserId(), username,
                    d.getId(), d.getDeviceName(), null, null, null, null, null,
                    ip(req.exchange().getRequest()), null, str(body, "appVersion"), null, null);

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("deviceId", d.getId());
            out.put("fingerprint", d.getFingerprint());
            out.put("status", d.getStatus());
            out.put("sessionToken", s.token());
            out.put("expiresAt", LocalDateTime.now().plusMinutes(props.getAuth().getSessionTtlMinutes()).toString());
            out.put("user", Map.of("userId", d.getUserId(), "username", username, "role", "USER"));
            // 租户级密钥托管模式：客户端据此决定上传/下载走哪条通道，单次请求不可切换
            out.put("keyMode", tenants.keyModeOf(code));
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> login(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            try {
                return loginInternal(body, req);
            } catch (Errors.BizException e) {
                // 认证失败必须留痕；不记录口令，只记录账号、设备与原因
                audit.record(str(body, "tenantCode"), "LOGIN", "FAIL", null,
                        str(body, "username"), str(body, "deviceId"), null,
                        null, null, null, null, null,
                        ip(req.exchange().getRequest()),
                        req.headers().firstHeader("User-Agent"), null,
                        String.valueOf(e.getCode()), e.getMessage());
                throw e;
            }
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    private R<Map<String, Object>> loginInternal(Map<?, ?> body, ServerRequest req) {
        String code = str(body, "tenantCode");
        String username = str(body, "username");
        String pwd = str(body, "password");
        syncUserIfNeeded(code, username, pwd);
        SecUser u = userMapper.selectOne(new LambdaQueryWrapper<SecUser>()
                .eq(SecUser::getTenantId, code).eq(SecUser::getUsername, username)
                .eq(SecUser::getDelFlag, 0));
        if (u == null) throw Errors.biz(Errors.NO_PERMISSION, "用户不存在");

        String deviceId = str(body, "deviceId");
        SecDevice d = devices.requireActive(code, deviceId);
        if (!u.getId().equals(d.getUserId())) throw Errors.biz(Errors.DEVICE_MISMATCH, "设备与登录账号不匹配");
        String nonce = str(body, "nonce");
        long ts = longVal(body, "ts");
        PublicKey pub = GrantCrypto.parsePublicKey(d.getPublicKey());
        if (!GrantCrypto.verify(pub, deviceId, nonce, ts, str(body, "signature"))) {
            throw Errors.biz(Errors.BAD_SIGNATURE, "设备签名校验失败");
        }

        SessionService.Session s = sessions.create(code, u.getId(), deviceId,
                ip(req.exchange().getRequest()), req.exchange().getRequest().getHeaders().getFirst("User-Agent"));
        audit.record(code, "LOGIN", "OK", u.getId(), username, deviceId, d.getDeviceName(),
                null, null, null, null, null, ip(req.exchange().getRequest()), null, null, null, null);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sessionToken", s.token());
        out.put("expiresAt", LocalDateTime.now().plusMinutes(props.getAuth().getSessionTtlMinutes()).toString());
        out.put("user", Map.of("userId", u.getId(), "username", u.getUsername(), "role", u.getRole()));
        out.put("device", Map.of("deviceId", d.getId(), "status", d.getStatus()));
        out.put("keyMode", tenants.keyModeOf(code));
        return R.ok(out);
    }

    /** dev 模式：自动创建用户；生产模式必须先由控制台或 PLM 同步创建用户 */
    private void syncUserIfNeeded(String tenantCode, String username, String password) {
        if (!"ACTIVE".equals(tenants.getByCode(tenantCode).getStatus())) {
            throw Errors.biz(Errors.NO_PERMISSION, "企业已停用");
        }
        if (username == null || password == null) throw Errors.biz(Errors.BAD_REQUEST, "缺少用户名或密码");
        SecUser u = userMapper.selectOne(new LambdaQueryWrapper<SecUser>()
                .eq(SecUser::getTenantId, tenantCode).eq(SecUser::getUsername, username)
                .eq(SecUser::getDelFlag, 0));
        if (u == null) {
            if (!props.getAuth().isDevMode()) {
                throw Errors.biz(Errors.NO_PERMISSION,
                        "用户未同步：请先在控制台「租户管理 → 租户详情 → 新增用户」创建该租户下的用户（或从 PLM 同步）");
            }
            u = new SecUser();
            u.setId(com.mileworks.security.common.Ids.next("u"));
            u.setTenantId(tenantCode);
            u.setPlmUserId("plm-" + username);
            u.setUsername(username);
            u.setDisplayName(username);
            u.setRole("USER");
            u.setStatus("ACTIVE");
            u.setDelFlag(0);
            u.setCreateTime(LocalDateTime.now());
            userMapper.insert(u);
        } else {
            if (!"ACTIVE".equals(u.getStatus())) throw Errors.biz(Errors.NO_PERMISSION, "账号已停用");
            if (u.getPasswordHash() == null) {
                if (!props.getAuth().isDevMode()) {
                    throw Errors.biz(Errors.NO_PERMISSION, "请联系管理员在租户详情中设置登录密码");
                }
            } else if (!MemberPassword.matches(password, u.getPasswordHash())) {
                throw Errors.biz(Errors.UNAUTHORIZED, "用户名或密码错误");
            }
        }
    }

    public Mono<ServerResponse> logout(ServerRequest req) {
        return Mono.fromCallable(() -> {
            sessions.revoke(bearer(req));
            return R.ok();
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> deviceDisable(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            SessionService.Session admin = sessions.require(bearer(req));
            String id = req.pathVariable("id");
            // 禁止自我吊销：零件设备被吊销后无法重新注册（同指纹直接 40303），只能由管理员恢复
            if (id.equals(admin.deviceId())) {
                throw Errors.biz(Errors.BAD_REQUEST, "不能吊销当前正在使用的设备，请从其他设备或管理控制台操作");
            }
            if (!isAdmin(admin.tenantId(), admin.userId())) throw Errors.biz(Errors.NO_PERMISSION, "需要租户管理员权限");
            devices.disable(admin.tenantId(), id, str(body, "reason"));
            sessions.revokeByDevice(admin.tenantId(), id);
            audit.record(admin.tenantId(), "DEVICE_DISABLE", "OK", admin.userId(), null,
                    id, null, null, null, null, null, null, ip(req.exchange().getRequest()), null, null, null, null);
            return R.ok(Map.of("deviceId", id, "status", "DISABLED"));
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> deviceList(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            return R.ok(devices.list(s.tenantId()));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ============ 文件 ============

    /** 上传加密（流式接收明文） */
    public Mono<ServerResponse> upload(ServerRequest req) {
        String tenantId = req.headers().firstHeader("X-Tenant-Id");
        String fileId = req.headers().firstHeader("X-File-Id");
        String fileName = decodeFileName(req.headers().firstHeader("X-File-Name"));
        String plmFileId = req.headers().firstHeader("X-Pdm-File-Id");
        String plmInstanceId = req.headers().firstHeader("X-Pdm-Instance-Id");
        String projectId = req.headers().firstHeader("X-Project-Id");
        String uploaderId = req.headers().firstHeader("X-Uploader-Id");
        String level = req.headers().firstHeader("X-Security-Level");
        long declared = parseLong(req.headers().firstHeader("Content-Length"), -1);

        if (tenantId == null || fileId == null || fileName == null) {
            return badRequest("缺少 X-Tenant-Id / X-File-Id / X-File-Name");
        }

        return Mono.fromCallable(() -> {
            // 两种调用方：① 用户会话（PLM/客户端）② 服务间 hook token（tusd post-finish）
            String userId;
            String deviceId;
            String hookToken = props.getAuth().getHookToken();
            String authHeader = req.headers().firstHeader("Authorization");
            if (hookToken != null && !hookToken.isBlank()
                    && ("Bearer " + hookToken).equals(authHeader)) {
                userId = uploaderId == null ? "hook-service" : uploaderId;
                deviceId = "tusd-hook";
            } else {
                SessionService.Session session = sessions.require(bearer(req));
                if (!tenantId.equals(session.tenantId())) {
                    throw Errors.biz(Errors.CROSS_TENANT, "会话租户与上传租户不一致");
                }
                userId = session.userId();
                deviceId = session.deviceId();
            }
            if (!TenantService.SERVER_MANAGED.equals(tenants.keyModeOf(tenantId))) {
                throw Errors.biz(Errors.CONFLICT, "企业已启用客户自管，请使用最新客户端在本机加密");
            }
            Flux<DataBuffer> body = req.bodyToFlux(DataBuffer.class);
            InputStream in = FluxStreams.from(body);
            SecFile f = files.upload(tenantId, fileId, fileName, plmFileId, plmInstanceId,
                    projectId, userId, level, in, declared);
            // 上传者对自己的文件天然具备下载与解密权限，避免"刚上传却下载 40302"
            files.grant(userId, tenantId, f.getFileId(), true, true, "AUTO", "UPLOAD");
            audit.record(tenantId, "UPLOAD", "OK", userId, null, deviceId, null,
                    fileId, fileName, projectId, req.headers().firstHeader("X-Request-Id"),
                    null, ip(req.exchange().getRequest()), null, null, null, null);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("fileId", f.getFileId());
            out.put("fileName", f.getFileName());
            out.put("plainSize", f.getPlainSize());
            out.put("plainSha256", f.getPlainSha256());
            out.put("cipherSize", f.getCipherSize());
            out.put("algorithm", f.getAlgorithm());
            out.put("formatVersion", f.getFormatVersion());
            out.put("chunkSize", f.getChunkSize());
            out.put("chunkCount", f.getChunkCount());
            out.put("keyName", f.getKeyName());
            out.put("keyVersion", f.getKeyVersion());
            out.put("keyMode", f.getKeyMode());
            out.put("objectKey", f.getObjectKey());
            out.put("createdAt", f.getCreateTime().toString());
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> getFile(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            SecFile f = files.requireMemberRead(s.tenantId(), req.pathVariable("id"), s.userId(), false);
            return R.ok(fileView(f));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> shareFile(ServerRequest req) {
        return req.bodyToMono(Map.class).defaultIfEmpty(Map.of()).flatMap(body -> Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            if (!(body.get("shared") instanceof Boolean shared)) throw Errors.biz(Errors.BAD_REQUEST, "请选择共享范围");
            String id = req.pathVariable("id");
            files.share(s.tenantId(), id, s.userId(), shared);
            audit.record(s.tenantId(), shared ? "SHARE_TENANT" : "UNSHARE_TENANT", "OK",
                    s.userId(), null, s.deviceId(), null, id, null, null, null, null,
                    ip(req.exchange().getRequest()), null, null, null, null);
            return R.ok(Map.of("tenantShared", shared));
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok).onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> listFiles(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            long page = parseLong(req.queryParam("page").orElse("1"), 1);
            long size = parseLong(req.queryParam("size").orElse("20"), 20);
            Map<String, Object> p = files.listForMember(s.tenantId(), s.userId(), page, size, req.queryParam("projectId").orElse(null));
            @SuppressWarnings("unchecked")
            List<SecFile> rows = (List<SecFile>) p.get("records");
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("total", p.get("total"));
            Set<ClientKekService.KeyRef> localKeys = rows.stream()
                    .anyMatch(f -> TenantService.CLIENT_MANAGED.equals(f.getKeyMode()))
                    ? clientKeks.deviceKeys(s.tenantId(), s.deviceId()) : Set.of();
            out.put("records", rows.stream().map(f -> {
                Map<String, Object> view = fileView(f);
                view.put("uploadedByMe", s.userId().equals(f.getUploaderId()));
                if (TenantService.CLIENT_MANAGED.equals(f.getKeyMode())) {
                    view.put("localKeyOwner", localKeys.contains(
                            new ClientKekService.KeyRef(f.getClientKekId(), f.getClientKekVersion())));
                }
                return view;
            }).toList());
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /**
     * 受控下载：只返回密文，不含任何密钥材料。
     *
     * <p>按文件实际加密模式分流：</p>
     * <ul>
     *   <li>CLIENT_MANAGED：密文归客户端使用，客户端用本地 KEK 解开 Wrapped DEK 后自行解密。</li>
     *   <li>SERVER_MANAGED：密文属于运维资产，只有 ADMIN 角色可取，普通用户必须走明文接口。</li>
     * </ul>
     */
    public Mono<ServerResponse> download(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            SecFile f = files.requireClientRead(s.tenantId(), req.pathVariable("id"), s.userId(), false);
            if ("SHARED_KEK".equals(f.getKeyMode())) {
                sharedKeks.requireActiveEnvelope(s.tenantId(), s.userId(), s.deviceId(),
                        f.getSharedKekId(), f.getSharedKekVersion());
            }
            if ("SERVER_MANAGED".equals(f.getKeyMode()) && !isAdmin(s.tenantId(), s.userId())) {
                throw Errors.biz(Errors.NO_PERMISSION,
                        "托管模式密文下载仅限运维（ADMIN）角色，请改用明文下载接口");
            }

            audit.record(s.tenantId(), "DOWNLOAD", "OK", s.userId(), null, s.deviceId(), null,
                    f.getFileId(), f.getFileName(), f.getProjectId(),
                    req.headers().firstHeader("X-Request-Id"), null, ip(req.exchange().getRequest()), null, null, null, null);

            byte[] cipher = readAll(files.openCipher(f));
            return ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .header(HttpHeaders.CONTENT_DISPOSITION, contentDisposition(f.getFileName()))
                    .header("X-File-Id", f.getFileId())
                    .header("X-Plain-Sha256", f.getPlainSha256())
                    .header("X-Format-Version", String.valueOf(f.getFormatVersion()))
                    .header("X-Chunk-Size", String.valueOf(f.getChunkSize()))
                    .cacheControl(CacheControl.noStore())
                    .body(cipher);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(resp ->
                ServerResponse.status(resp.getStatusCode())
                        .headers(h -> h.addAll(resp.getHeaders()))
                        .bodyValue(resp.getBody())
        ).onErrorResume(this::handleError);
    }

    /**
     * 文件解密：返回明文流（供 PLM/业务系统直接使用）。
     *
     * <p>按文件创建时的密钥模式分派，不允许切换或回退：</p>
     * <ul>
     *   <li>SERVER_MANAGED：服务端用 OpenBao 解包 DEK 并解密。</li>
     *   <li>CLIENT_MANAGED：服务端无法解包，必须通过 WebSocket 向持有 KEK 的客户端
     *       申请一次性授权，客户端才回传本次 DEK；离线/拒绝/超时一律失败。</li>
     * </ul>
     */
    public Mono<ServerResponse> decrypt(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            String fileId = req.pathVariable("id");
            SecFile f = files.requireMemberRead(s.tenantId(), fileId, s.userId(), true);
            // 面向成员的接口返回完整原件，统一按下载处理，不信任前端声明的来源与用途。
            String opType = "DOWNLOAD";
            String requester = "MEMBER";
            SecUser member = userMapper.selectById(s.userId());
            String reason = "企业成员 " + (member == null ? s.userId() : member.getUsername()) + " 申请下载明文";
            String clientIp = ip(req.exchange().getRequest());

            byte[] plain;
            try {
                if ("CLIENT_MANAGED".equals(f.getKeyMode())) {
                    String deviceId = clientKeks.deviceOf(s.tenantId(), f.getClientKekId(),
                            f.getClientKekVersion());
                    // 客户端授权后只拿到本次 DEK；用完立即清零
                    byte[] dek = channel.requestDek(s.tenantId(), f, deviceId, opType,
                            requester, reason, clientIp);
                    try (InputStream in = files.openCipher(f)) {
                        sessions.require(bearer(req));
                        files.requireMemberRead(s.tenantId(), fileId, s.userId(), true);
                        plain = crypto.decryptBytesWithDek(in, dek);
                    } finally {
                        Arrays.fill(dek, (byte) 0);
                    }
                } else {
                    plain = files.decryptServerManaged(s.tenantId(), f);
                }
            } catch (Errors.BizException e) {
                audit.record(s.tenantId(), "FILE_DECRYPT_SERVER", "FAIL", s.userId(), null,
                        s.deviceId(), null, fileId, f.getFileName(), f.getProjectId(),
                        req.headers().firstHeader("X-Request-Id"), null,
                        clientIp, null, null, String.valueOf(e.getCode()), e.getMessage());
                throw e;
            }
            audit.record(s.tenantId(), "FILE_DECRYPT_SERVER", "OK", s.userId(), null,
                    s.deviceId(), null, f.getFileId(), f.getFileName(), f.getProjectId(),
                    req.headers().firstHeader("X-Request-Id"), null,
                    clientIp, null, null, null, null);
            return ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .header(HttpHeaders.CONTENT_DISPOSITION, contentDispositionPlain(f.getFileName()))
                    .header("X-File-Id", f.getFileId())
                    .header("X-Plain-Sha256", f.getPlainSha256())
                    .header("X-Key-Mode", String.valueOf(f.getKeyMode()))
                    .cacheControl(CacheControl.noStore())
                    .body(plain);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(resp ->
                ServerResponse.status(resp.getStatusCode())
                        .headers(h -> h.addAll(resp.getHeaders()))
                        .bodyValue(resp.getBody())
        ).onErrorResume(this::handleError);
    }

    /**
     * 客户端取回自己的 Wrapped DEK。
     *
     * <p>两条客户端密钥路径：</p>
     * <ul>
     *   <li>CLIENT_MANAGED（历史单机模式）：只有持有该 KEK 的设备可取；</li>
     *   <li>SHARED_KEK（模式二）：任何持有该版本有效密钥包且具备解密授权的成员可取，
     *       这正是“换电脑也能解密”的关键，但服务端仍然拿不到 KEK 或私钥。</li>
     * </ul>
     *
     * <p>这里刻意不对审批申请做用户授权校验的原因见原有说明：
     * 反向授权场景下请求方可能尚无该文件权限，由持有者审批放行。</p>
     */
    public Mono<ServerResponse> wrappedDek(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            String fileId = req.pathVariable("id");
            SecFile f = files.requireClientRead(s.tenantId(), fileId, s.userId(), true);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("fileId", f.getFileId());
            out.put("fileName", f.getFileName());
            out.put("keyMode", f.getKeyMode());
            out.put("algorithm", f.getAlgorithm());
            out.put("formatVersion", f.getFormatVersion());
            out.put("chunkSize", f.getChunkSize());
            out.put("chunkCount", f.getChunkCount());
            out.put("plainSize", f.getPlainSize());
            out.put("plainSha256", f.getPlainSha256());
            out.put("wrappedDek", f.getWrappedDek());

            if ("SHARED_KEK".equals(f.getKeyMode())) {
                // 企业共享密钥：文件授权 + 该版本密钥包都必须有效
                sharedKeks.requireActiveEnvelope(s.tenantId(), s.userId(), s.deviceId(),
                        f.getSharedKekId(), f.getSharedKekVersion());
                out.put("kekId", f.getSharedKekId());
                out.put("kekVersion", f.getSharedKekVersion());
            } else if ("CLIENT_MANAGED".equals(f.getKeyMode())) {
                String owner = clientKeks.deviceOf(s.tenantId(), f.getClientKekId(),
                        f.getClientKekVersion());
                if (!owner.equals(s.deviceId())) {
                    throw Errors.biz(Errors.DEVICE_MISMATCH, "只有持有该 KEK 的设备可以取回密钥材料");
                }
                out.put("kekId", f.getClientKekId());
                out.put("kekVersion", f.getClientKekVersion());
            } else {
                throw Errors.biz(Errors.BAD_REQUEST, "该文件由服务端托管密钥，无需客户端解包");
            }

            audit.record(s.tenantId(), "CLIENT_DEK_FETCH", "OK", s.userId(), null,
                    s.deviceId(), null, f.getFileId(), f.getFileName(), f.getProjectId(),
                    req.headers().firstHeader("X-Request-Id"), null,
                    ip(req.exchange().getRequest()), null, null, null, null);
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ============ 授权 ============

    public Mono<ServerResponse> grantRequest(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            String fileId = str(body, "fileId");
            Object r = grants.request(bearer(req), fileId, str(body, "publicKey"),
                    str(body, "nonce"), longVal(body, "ts"), str(body, "signature"),
                    str(body, "reason"), ip(req.exchange().getRequest()),
                    req.exchange().getRequest().getHeaders().getFirst("User-Agent"));

            SecFile f = files.require(sessions.require(bearer(req)).tenantId(), fileId);
            audit.record(sessions.require(bearer(req)).tenantId(), "DECRYPT_REQUEST", "OK",
                    sessions.require(bearer(req)).userId(), null, sessions.require(bearer(req)).deviceId(),
                    null, fileId, f.getFileName(), null, req.headers().firstHeader("X-Request-Id"),
                    null, ip(req.exchange().getRequest()), null, null, null, null);
            return R.ok(r);
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> grantExchange(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            GrantService.GrantResult r = grants.exchange(bearer(req), str(body, "requestNo"),
                    str(body, "publicKey"), str(body, "nonce"), longVal(body, "ts"),
                    str(body, "signature"));
            SessionService.Session s = sessions.require(bearer(req));
            audit.record(s.tenantId(), "GRANT_ISSUED", "OK", s.userId(), null, s.deviceId(),
                    null, r.fileId(), null, null, req.headers().firstHeader("X-Request-Id"),
                    r.grantId(), ip(req.exchange().getRequest()), null, null, null, null);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("grantId", r.grantId());
            out.put("fileId", r.fileId());
            out.put("wrappedDek", r.wrappedDek());
            out.put("algorithm", "RSA-OAEP-SHA256");
            out.put("plainSize", r.plainSize());
            out.put("plainSha256", r.plainSha256());
            out.put("chunkSize", r.chunkSize());
            out.put("chunkCount", r.chunkCount());
            out.put("formatVersion", r.formatVersion());
            out.put("expiresAt", java.time.Instant.ofEpochMilli(r.expiresAt()).toString());
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    public Mono<ServerResponse> clientEvent(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            String type = str(body, "eventType");
            String op = "DECRYPT_FAIL".equals(type) ? "DECRYPT_FAIL" : "DECRYPT_OK";
            audit.record(s.tenantId(), op, "DECRYPT_FAIL".equals(op) ? "FAIL" : "OK",
                    s.userId(), null, s.deviceId(), null, str(body, "fileId"), null, null,
                    req.headers().firstHeader("X-Request-Id"), str(body, "grantId"),
                    ip(req.exchange().getRequest()), null, str(body, "appVersion"),
                    str(body, "errorCode"), str(body, "errorMessage"));
            return R.ok();
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ============ OnlyOffice 受控明文工作区 ============

    /** 申请在线编辑：解密到受控工作区，返回 OnlyOffice 可用的编辑令牌 */
    public Mono<ServerResponse> editOpen(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            String fileId = str(body, "fileId");
            files.requireAuthz(s.tenantId(), fileId, s.userId(), true);
            SecFile f = files.require(s.tenantId(), fileId);
            String token = workspace.open(s.tenantId(), fileId, s.userId(), s.deviceId(),
                    f, files.openCipher(f));
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("editToken", token);
            out.put("fileName", f.getFileName());
            out.put("expiresInMinutes", props.getWorkspace().getTtlMinutes());
            out.put("note", "编辑期间存在临时明文副本，OnlyOffice Document Server 具备接触明文的能力");
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /** OnlyOffice 通过受控 URL 读取明文（仅同租户 + 有效令牌） */
    public Mono<ServerResponse> editFile(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            java.nio.file.Path p = workspace.workingFile(req.pathVariable("token"), s.tenantId());
            byte[] data = java.nio.file.Files.readAllBytes(p);
            return ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .header(HttpHeaders.CONTENT_DISPOSITION, "inline")
                    .cacheControl(CacheControl.noStore())
                    .body(data);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(resp ->
                ServerResponse.status(resp.getStatusCode())
                        .headers(h -> h.addAll(resp.getHeaders())).bodyValue(resp.getBody())
        ).onErrorResume(this::handleError);
    }

    /** 关闭编辑会话（取消编辑或正常结束） */
    public Mono<ServerResponse> editClose(ServerRequest req) {
        return Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            workspace.close(req.pathVariable("token"), s.tenantId(), false);
            return R.ok(Map.of("closed", true));
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ============ 客户端本地加密通道（第三阶段） ============

    /** 传输公钥：客户端用它 RSA-OAEP-SHA256 包装本地生成的 DEK，避免明文 DEK 上网 */
    public Mono<ServerResponse> transportKey(ServerRequest req) {
        return Mono.fromCallable(() -> {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("keyId", transport.keyId());
            out.put("algorithm", "RSA-OAEP-SHA256");
            out.put("format", "SPKI-DER-BASE64");
            out.put("publicKey", transport.publicKeyBase64());
            out.put("ephemeral", transport.ephemeral());
            return R.ok(out);
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    /**
     * 客户端本地加密上传：body 为 TRD1 密文，X-Dek-Wrapped 为传输密钥包裹的 DEK。
     * 服务端全程不接触明文件，只校验容器并重新包装 DEK。
     */
    public Mono<ServerResponse> uploadCipher(ServerRequest req) {
        String tenantId = req.headers().firstHeader("X-Tenant-Id");
        String fileId = req.headers().firstHeader("X-File-Id");
        String fileName = decodeFileName(req.headers().firstHeader("X-File-Name"));
        String plmFileId = req.headers().firstHeader("X-Pdm-File-Id");
        String plmInstanceId = req.headers().firstHeader("X-Pdm-Instance-Id");
        String projectId = req.headers().firstHeader("X-Project-Id");
        String level = req.headers().firstHeader("X-Security-Level");
        String wrappedDek = req.headers().firstHeader("X-Dek-Wrapped");
        String keyModeHeader = req.headers().firstHeader("X-Key-Mode");
        String clientKekId = req.headers().firstHeader("X-Client-Kek-Id");
        String clientKekVersionHeader = req.headers().firstHeader("X-Client-Kek-Version");
        String sharedKekId = req.headers().firstHeader("X-Shared-Kek-Id");
        String sharedKekVersionHeader = req.headers().firstHeader("X-Shared-Kek-Version");

        if (tenantId == null || fileId == null || fileName == null) {
            return badRequest("缺少 X-Tenant-Id / X-File-Id / X-File-Name");
        }
        if (wrappedDek == null || wrappedDek.isBlank()) {
            return badRequest("缺少 X-Dek-Wrapped（DEK 必须用包装密钥加密后提交）");
        }
        boolean clientManaged = "CLIENT_MANAGED".equalsIgnoreCase(keyModeHeader);
        boolean sharedKek = "SHARED_KEK".equalsIgnoreCase(keyModeHeader);
        if (keyModeHeader != null && !keyModeHeader.isBlank() && !clientManaged && !sharedKek
                && !"SERVER_MANAGED".equalsIgnoreCase(keyModeHeader)) {
            return badRequest("X-Key-Mode 仅支持 SERVER_MANAGED / CLIENT_MANAGED / SHARED_KEK");
        }
        if (clientManaged) {
            if (clientKekId == null || clientKekId.isBlank()
                    || clientKekVersionHeader == null || clientKekVersionHeader.isBlank()) {
                return badRequest("客户端托管模式必须提供 X-Client-Kek-Id / X-Client-Kek-Version");
            }
            if (!clientKekId.matches("[A-Za-z0-9._-]{4,64}")) {
                return badRequest("X-Client-Kek-Id 格式非法");
            }
        }
        if (sharedKek) {
            if (sharedKekId == null || sharedKekId.isBlank()
                    || sharedKekVersionHeader == null || sharedKekVersionHeader.isBlank()) {
                return badRequest("企业共享密钥模式必须提供 X-Shared-Kek-Id / X-Shared-Kek-Version");
            }
            if (!sharedKekId.matches("[A-Za-z0-9._-]{4,64}")) {
                return badRequest("X-Shared-Kek-Id 格式非法");
            }
        }

        return Mono.fromCallable(() -> {
            SessionService.Session session = sessions.require(bearer(req));
            if (!tenantId.equals(session.tenantId())) {
                throw Errors.biz(Errors.CROSS_TENANT, "会话租户与上传租户不一致");
            }
            // 加密模式由文件实际使用的 KEK 归属决定：
            // 携带客户端 KEK = 客户端自管；明文上传走平台 KEK = 平台托管。这里不再按租户拦截。
            Path cipherTmp = Files.createTempFile("plmsec-client-cipher-", ".trd1");
            byte[] dek = null;
            try {
                long size;
                try (InputStream in = FluxStreams.from(req.bodyToFlux(DataBuffer.class));
                     OutputStream out = Files.newOutputStream(cipherTmp)) {
                    byte[] buf = new byte[64 * 1024];
                    int n;
                    long total = 0;
                    while ((n = in.read(buf)) > 0) {
                        out.write(buf, 0, n);
                        total += n;
                    }
                    size = total;
                }
                if (size <= 0) throw Errors.biz(Errors.BAD_REQUEST, "请求体为空");

                SecFile f;
                if (clientManaged) {
                    int kekVersion;
                    try {
                        kekVersion = Integer.parseInt(clientKekVersionHeader.trim());
                    } catch (NumberFormatException e) {
                        throw Errors.biz(Errors.BAD_REQUEST, "X-Client-Kek-Version 必须为整数");
                    }
                    // 校验 KEK 元数据归属当前设备且 ACTIVE；服务端不解包 DEK
                    clientKeks.requireActive(tenantId, session.deviceId(), clientKekId, kekVersion);
                    f = files.uploadClientManagedCipher(tenantId, fileId, fileName, plmFileId,
                            plmInstanceId, projectId, session.userId(), level,
                            clientKekId, kekVersion, wrappedDek, cipherTmp);
                    clientKeks.touch(tenantId, session.deviceId(), clientKekId, kekVersion);
                } else if (sharedKek) {
                    int kekVersion;
                    try {
                        kekVersion = Integer.parseInt(sharedKekVersionHeader.trim());
                    } catch (NumberFormatException e) {
                        throw Errors.biz(Errors.BAD_REQUEST, "X-Shared-Kek-Version 必须为整数");
                    }
                    // 共享 KEK 必须是当前活动版本，且上传者持有该版本的有效密钥包
                    sharedKeks.requireActiveKek(tenantId, sharedKekId, kekVersion);
                    sharedKeks.requireActiveEnvelope(tenantId, session.userId(), session.deviceId(), sharedKekId, kekVersion);
                    f = files.uploadSharedKekCipher(tenantId, fileId, fileName, plmFileId,
                            plmInstanceId, projectId, session.userId(), level,
                            sharedKekId, kekVersion, wrappedDek, cipherTmp);
                } else {
                    dek = transport.unwrapDek(wrappedDek);
                    f = files.uploadCipher(tenantId, fileId, fileName, plmFileId,
                            plmInstanceId, projectId, session.userId(), level, dek, cipherTmp);
                }
                // 上传者对自己的文件天然具备下载与解密权限
                files.grant(session.userId(), tenantId, f.getFileId(), true, true, "AUTO", "UPLOAD");

                audit.record(tenantId, "UPLOAD_CIPHER", "OK", session.userId(), null,
                        session.deviceId(), null, fileId, fileName, projectId,
                        req.headers().firstHeader("X-Request-Id"), null,
                        ip(req.exchange().getRequest()), null, null, null, null);

                Map<String, Object> out = new LinkedHashMap<>();
                out.put("fileId", f.getFileId());
                out.put("fileName", f.getFileName());
                out.put("plainSize", f.getPlainSize());
                out.put("plainSha256", f.getPlainSha256());
                out.put("cipherSize", f.getCipherSize());
                out.put("algorithm", f.getAlgorithm());
                out.put("formatVersion", f.getFormatVersion());
                out.put("chunkSize", f.getChunkSize());
                out.put("chunkCount", f.getChunkCount());
                out.put("keyName", f.getKeyName());
                out.put("keyVersion", f.getKeyVersion());
                out.put("keyMode", f.getKeyMode());
                out.put("objectKey", f.getObjectKey());
                out.put("createdAt", f.getCreateTime().toString());
                return R.ok(out);
            } finally {
                if (dek != null) Arrays.fill(dek, (byte) 0);
                try {
                    Files.deleteIfExists(cipherTmp);
                } catch (IOException ignore) {
                    log.warn("临时密文清理失败: {}", cipherTmp.getFileName());
                }
            }
        }).subscribeOn(Schedulers.boundedElastic()).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ============ 管理 ============
    // V1：租户与密钥管理已迁移到需要管理员登录的 /api/v1/console/**，
    // 这里不再保留任何未认证的管理入口。

    public Mono<ServerResponse> revokeAuthz(ServerRequest req) {
        return req.bodyToMono(Map.class).flatMap(body -> Mono.fromCallable(() -> {
            SessionService.Session s = sessions.require(bearer(req));
            if (!isAdmin(s.tenantId(), s.userId())) throw Errors.biz(Errors.NO_PERMISSION, "需要企业管理员权限");
            int n = files.revoke(s.tenantId(), req.pathVariable("fid"), req.pathVariable("uid"),
                    s.userId(), str(body, "reason"), grantMapper);
            audit.record(s.tenantId(), "AUTHZ_REVOKE", "OK", s.userId(), null, s.deviceId(),
                    null, req.pathVariable("fid"), null, null, null, null,
                    ip(req.exchange().getRequest()), null, null, null, null);
            return R.ok(Map.of("invalidatedGrants", n, "revoked", true));
        }).subscribeOn(Schedulers.boundedElastic())).flatMap(this::ok)
                .onErrorResume(this::handleError);
    }

    // ============ 内部工具 ============

    /** 租户内 ADMIN（运维）角色判定 */
    private boolean isAdmin(String tenantId, String userId) {
        if (userId == null) return false;
        SecUser u = userMapper.selectById(userId);
        return u != null && tenantId.equals(u.getTenantId())
                && "ADMIN".equalsIgnoreCase(u.getRole());
    }

    private Map<String, Object> fileView(SecFile f) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("fileId", f.getFileId());
        m.put("fileName", f.getFileName());
        m.put("mimeType", f.getMimeType());
        m.put("plainSize", f.getPlainSize());
        m.put("plainSha256", f.getPlainSha256());
        m.put("cipherSize", f.getCipherSize());
        m.put("algorithm", f.getAlgorithm());
        m.put("formatVersion", f.getFormatVersion());
        m.put("chunkSize", f.getChunkSize());
        m.put("chunkCount", f.getChunkCount());
        m.put("projectId", f.getProjectId());
        m.put("securityLevel", f.getSecurityLevel());
        m.put("keyVersion", f.getKeyVersion());
        m.put("keyMode", f.getKeyMode());
        m.put("sharedKekId", f.getSharedKekId());
        m.put("sharedKekVersion", f.getSharedKekVersion());
        m.put("tenantShared", Boolean.TRUE.equals(f.getTenantShared()));
        m.put("encryptionVersion", f.getEncryptionVersion());
        m.put("createdAt", f.getCreateTime().toString());
        // 不含 wrappedDek / objectKey / keyName
        return m;
    }

    private Mono<ServerResponse> ok(R<?> r) {
        return ServerResponse.ok().contentType(MediaType.APPLICATION_JSON).bodyValue(r);
    }

    private Mono<ServerResponse> badRequest(String m) {
        return ServerResponse.badRequest().bodyValue(R.fail(Errors.BAD_REQUEST, m));
    }

    private Mono<ServerResponse> handleError(Throwable e) {
        Throwable cause = e.getCause() != null ? e.getCause() : e;
        if (cause instanceof Errors.BizException b) {
            return ServerResponse.status(statusOf(b.getCode()))
                    .bodyValue(R.fail(b.getCode(), b.getMessage()));
        }
        log.error("未处理异常: " + cause.getClass().getName(), cause);
        return ServerResponse.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .bodyValue(R.fail(Errors.INTERNAL, "服务端内部错误"));
    }

    private HttpStatus statusOf(int code) {
        if (code == 40001 || code == 40002) return HttpStatus.BAD_REQUEST;
        if (code == 40101 || code == 40102 || code == 40103) return HttpStatus.UNAUTHORIZED;
        if (code >= 40301 && code <= 40307) return HttpStatus.FORBIDDEN;
        if (code == 40401) return HttpStatus.NOT_FOUND;
        if (code == 40801) return HttpStatus.REQUEST_TIMEOUT;
        if (code == 40901 || code == 40902 || code == 40903 || code == 41301) return HttpStatus.CONFLICT;
        if (code == 50301) return HttpStatus.SERVICE_UNAVAILABLE;
        return HttpStatus.INTERNAL_SERVER_ERROR;
    }

    private static String bearer(ServerRequest req) {
        String h = req.headers().firstHeader("Authorization");
        if (h == null || !h.startsWith("Bearer ")) return null;
        return h.substring(7);
    }

    private static String ip(ServerHttpRequest r) {
        String x = r.getHeaders().getFirst("X-Forwarded-For");
        return x != null ? x.split(",")[0].trim() : (r.getRemoteAddress() == null ? null : r.getRemoteAddress().getAddress().getHostAddress());
    }

    private static String str(Map<?, ?> m, String k) {
        Object v = m == null ? null : m.get(k);
        return v == null ? null : String.valueOf(v);
    }

    private static long longVal(Map<?, ?> m, String k) {
        Object v = m == null ? null : m.get(k);
        if (v == null) return 0;
        try { return Long.parseLong(String.valueOf(v)); } catch (Exception e) { return 0; }
    }

    private static int intVal(Map<?, ?> m, String k, int def) {
        Object v = m == null ? null : m.get(k);
        if (v == null) return def;
        try { return Integer.parseInt(String.valueOf(v)); } catch (Exception e) { return def; }
    }

    private static long parseLong(String s, long def) {
        if (s == null) return def;
        try { return Long.parseLong(s); } catch (Exception e) { return def; }
    }

    private static String safeName(String s) {
        return s == null ? "file" : s.replace("\"", "").replace("\r", "").replace("\n", "");
    }

    /**
     * 文件名请求头解码（兼容扩展，不影响既有客户端）：
     * HTTP 头只允许 ASCII，含中文/特殊字符的文件名由客户端以 `utf8:<percent-encoded>` 形式发送。
     * 不带前缀时原样返回，老客户端行为完全不变。
     */
    private static String decodeFileName(String v) {
        if (v == null || !v.startsWith("utf8:")) return v;
        try {
            return java.net.URLDecoder.decode(v.substring(5), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return v.substring(5);
        }
    }

    /** 下载响应头：ASCII 回退名 + RFC 5987 的 UTF-8 文件名，避免非 ASCII 头值导致协议错误。 */
    private static String contentDisposition(String name) {
        String safe = safeName(name);
        String ascii = safe.replaceAll("[^\\x20-\\x7E]", "_");
        String encoded = java.net.URLEncoder.encode(safe, StandardCharsets.UTF_8)
                .replace("+", "%20");
        return "attachment; filename=\"" + ascii + ".trd1\"; filename*=UTF-8''" + encoded + ".trd1";
    }

    /** 明文响应头：与密文下载分开，避免客户端误存为 .trd1 */
    private static String contentDispositionPlain(String name) {
        String safe = safeName(name);
        String ascii = safe.replaceAll("[^\\x20-\\x7E]", "_");
        String encoded = java.net.URLEncoder.encode(safe, StandardCharsets.UTF_8)
                .replace("+", "%20");
        return "attachment; filename=\"" + ascii + "\"; filename*=UTF-8''" + encoded;
    }

    private static byte[] readAll(InputStream in) throws IOException {
        try (InputStream i = in; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = i.read(buf)) > 0) out.write(buf, 0, n);
            return out.toByteArray();
        }
    }
}
