package com.mileworks.security.kms;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.mileworks.security.common.Errors;
import com.mileworks.security.config.SecurityProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * OpenBao Transit 实现：租户级 KEK，KEK 永不导出。
 * 接口调用语义复用自 plm-crypt 的 OpenBaoKeyService，已按 2.7.3 实测响应字段实现。
 */
@Slf4j
@Service
public class OpenBaoKeyService implements KeyService {

    private final SecurityProperties props;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http;
    /** dev token 缓存（仅开发）；生产使用 AppRole 短期 token */
    private volatile String cachedToken;
    private volatile long tokenExpireAt;
    private final Map<String, Integer> versionCache = new ConcurrentHashMap<>();
    /** transit 挂载探测只执行一次，避免受限 token 每次调用都产生 403 噪音 */
    private final java.util.concurrent.atomic.AtomicBoolean mountEnsured =
            new java.util.concurrent.atomic.AtomicBoolean(false);

    public OpenBaoKeyService(SecurityProperties props) {
        this.props = props;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    }

    public String keyNameOf(String tenantId) {
        return keyName(tenantId);
    }

    private String keyName(String tenantId) {
        return props.getKms().getKeyPrefix() + "-" + tenantId;
    }

    /** 获取 token：dev 用固定 token；生产用 AppRole 登录换取短期 token */
    /** 内部复用：同进程组件（如 TransportKeyService）需要同一套 OpenBao 认证 */
    String token() {
        long now = System.currentTimeMillis();
        if (cachedToken != null && now < tokenExpireAt - 60_000) return cachedToken;

        SecurityProperties.Kms k = props.getKms();
        if (k.getDevToken() != null && !k.getDevToken().isBlank()) {
            cachedToken = k.getDevToken();
            tokenExpireAt = now + 3_600_000;
            return cachedToken;
        }
        if (k.getRoleId() == null || k.getRoleId().isBlank()
                || k.getSecretId() == null || k.getSecretId().isBlank()) {
            throw Errors.biz(Errors.DEPENDENCY_UNAVAILABLE, "OpenBao 凭证未配置");
        }
        String body = "{\"role_id\":\"" + esc(k.getRoleId()) + "\",\"secret_id\":\"" + esc(k.getSecretId()) + "\"}";
        JsonNode resp;
        try {
            // 登录请求本身不能再走 token()，否则会递归；这里直接用空 token 调用
            HttpResponse<String> r = send("POST", "/v1/auth/approle/login", body, "");
            if (r.statusCode() / 100 != 2) {
                log.warn("OpenBao AppRole 登录失败: HTTP {}", r.statusCode());
                throw Errors.biz(Errors.DEPENDENCY_UNAVAILABLE, "OpenBao AppRole 登录失败");
            }
            resp = mapper.readTree(r.body());
        } catch (Errors.BizException e) {
            throw e;
        } catch (Exception e) {
            log.warn("OpenBao AppRole 登录异常: {}", e.getClass().getSimpleName());
            throw Errors.biz(Errors.DEPENDENCY_UNAVAILABLE, "OpenBao 不可用");
        }
        String token = resp.path("auth").path("client_token").asText(null);
        if (token == null) throw Errors.biz(Errors.DEPENDENCY_UNAVAILABLE, "OpenBao AppRole 登录未返回 token");
        long lease = resp.path("auth").path("lease_duration").asLong(3600);
        cachedToken = token;
        tokenExpireAt = now + lease * 1000;
        return cachedToken;
    }

    @Override
    public void ensureTenantKey(String tenantId) {
        ensureTransitMounted();
        String body = "{\"type\":\"aes256-gcm96\",\"exportable\":false,\"allow_plaintext_backup\":false}";
        try {
            call("POST", "/v1/" + props.getKms().getMount() + "/keys/" + keyName(tenantId), body, null, true);
            log.info("已创建租户 KEK: tenant={}, key={}", tenantId, keyName(tenantId));
        } catch (Exception ignore) {
            // 已存在
        }
    }

    /** 挂载 transit（已存在或权限不足时忽略，只尝试一次） */
    private void ensureTransitMounted() {
        if (!mountEnsured.compareAndSet(false, true)) return;
        try {
            call("POST", "/v1/sys/mounts/" + props.getKms().getMount(),
                    "{\"type\":\"transit\",\"description\":\"PLM Security KEK\"}", null, true);
        } catch (Exception ignore) {
            // 已挂载 / 受限 token 无 sys/mounts 权限，均属预期
        }
    }

    @Override
    public String wrap(String tenantId, byte[] dek) {
        if (dek == null || dek.length != 32) {
            throw Errors.biz(Errors.BAD_REQUEST, "DEK 必须为 32 字节");
        }
        ensureTenantKey(tenantId);
        String body = "{\"plaintext\":\"" + Base64.getEncoder().encodeToString(dek) + "\"}";
        JsonNode data = call("POST",
                "/v1/" + props.getKms().getMount() + "/encrypt/" + keyName(tenantId),
                body, null, true).path("data");
        String wrapped = data.path("ciphertext").asText(null);
        if (wrapped == null) throw Errors.biz(Errors.DEPENDENCY_UNAVAILABLE, "OpenBao encrypt 响应异常");
        versionCache.put(tenantId, data.path("key_version").asInt(1));
        return wrapped;
    }

    @Override
    public Wrapped newDek(String tenantId) {
        String body = "{\"bits\":256}";
        JsonNode data = call("POST",
                "/v1/" + props.getKms().getMount() + "/datakey/plaintext/" + keyName(tenantId),
                body, null, true).path("data");
        byte[] dek = decode(data.path("plaintext").asText(null));
        String wrapped = data.path("ciphertext").asText(null);
        int version = data.path("key_version").asInt(1);
        if (dek == null || dek.length != 32 || wrapped == null) {
            throw Errors.biz(Errors.DEPENDENCY_UNAVAILABLE, "OpenBao datakey 响应异常");
        }
        versionCache.put(tenantId, version);
        return new Wrapped(dek, wrapped);
    }

    @Override
    public byte[] unwrap(String tenantId, String wrappedDek) {
        if (wrappedDek == null || wrappedDek.isBlank()) {
            throw Errors.biz(Errors.BAD_REQUEST, "缺少 wrappedDek");
        }
        String body = "{\"ciphertext\":\"" + esc(wrappedDek) + "\"}";
        JsonNode data;
        try {
            data = call("POST",
                    "/v1/" + props.getKms().getMount() + "/decrypt/" + keyName(tenantId),
                    body, null, true).path("data");
        } catch (Errors.BizException e) {
            // OpenBao 返回 4xx：KEK 不匹配 / 密文损坏 / 密钥不存在，统一视为解包失败
            if (e.getMessage() != null && e.getMessage().startsWith("OpenBao HTTP")) {
                log.warn("DEK 解包失败: tenant={}, {}", tenantId, e.getMessage());
                throw Errors.biz(Errors.BAD_REQUEST, "DEK 解包失败（租户 KEK 不匹配或密文损坏）");
            }
            throw e;
        }
        byte[] dek = decode(data.path("plaintext").asText(null));
        if (dek == null || dek.length != 32) {
            throw Errors.biz(Errors.BAD_REQUEST, "DEK 解包失败（明文长度异常）");
        }
        return dek;
    }

    /**
     * 读取租户 KEK 的实时状态（版本、创建时间、类型等）。
     * 密钥不存在或不可读时返回 null；OpenBao 不可用时抛依赖异常，避免把故障显示成"密钥不存在"。
     */
    public Map<String, Object> keyState(String tenantId) {
        JsonNode data;
        try {
            data = call("GET", "/v1/" + props.getKms().getMount() + "/keys/" + keyName(tenantId),
                    null, null, true).path("data");
        } catch (Errors.BizException e) {
            if (e.getMessage() != null && e.getMessage().contains("不可用")) throw e;
            return null;
        }
        if (data == null || data.isMissingNode()) return null;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("keyName", keyName(tenantId));
        m.put("mount", props.getKms().getMount());
        m.put("type", data.path("type").asText("aes256-gcm96"));
        m.put("latestVersion", data.path("latest_version").asInt(0));
        m.put("minDecryptionVersion", data.path("min_decryption_version").asInt(0));
        m.put("minEncryptionVersion", data.path("min_encryption_version").asInt(0));
        m.put("exportable", data.path("exportable").asBoolean(false));
        m.put("deletionAllowed", data.path("deletion_allowed").asBoolean(false));
        m.put("createdAt", data.path("creation_time").asText(null));
        return m;
    }

    /**
     * OpenBao 健康信息（sys/health 原始探测）：只返回状态与版本，不含任何凭据。
     * 501=未初始化、503=已封存、429=standby，这些状态也算"服务可达"。
     */
    public Map<String, Object> healthInfo() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("address", props.getKms().getAddress());
        m.put("mount", props.getKms().getMount());
        m.put("authMode", props.getKms().getDevToken() != null && !props.getKms().getDevToken().isBlank()
                ? "TOKEN(dev)" : "APPROLE");
        try {
            HttpResponse<String> r = send("GET", "/v1/sys/health", null, "");
            m.put("reachable", true);
            m.put("httpStatus", r.statusCode());
            JsonNode n = (r.body() == null || r.body().isBlank())
                    ? mapper.createObjectNode() : mapper.readTree(r.body());
            m.put("initialized", n.path("initialized").asBoolean(false));
            m.put("sealed", n.path("sealed").asBoolean(true));
            m.put("standby", n.path("standby").asBoolean(false));
            m.put("version", n.path("version").asText(null));
            m.put("serverTimeUtc", n.path("server_time_utc").asText(null));
        } catch (Exception e) {
            m.put("reachable", false);
            m.put("reason", e.getClass().getSimpleName());
        }
        m.put("checkedAt", java.time.LocalDateTime.now().toString());
        return m;
    }

    /**
     * 租户 KEK 的版本历史（OpenBao transit keys 返回的 keys 映射：版本号 → 创建时间）。
     * 密钥不存在时返回空列表；OpenBao 不可用则抛依赖异常。
     */
    public List<Map<String, Object>> keyVersions(String tenantId) {
        JsonNode data;
        try {
            data = call("GET", "/v1/" + props.getKms().getMount() + "/keys/" + keyName(tenantId),
                    null, null, true).path("data");
        } catch (Errors.BizException e) {
            if (e.getMessage() != null && e.getMessage().contains("不可用")) throw e;
            return List.of();
        }
        JsonNode keys = data == null ? null : data.path("keys");
        List<Map<String, Object>> out = new java.util.ArrayList<>();
        if (keys == null || !keys.isObject()) return out;
        java.util.Iterator<Map.Entry<String, JsonNode>> it = keys.fields();
        while (it.hasNext()) {
            Map.Entry<String, JsonNode> e = it.next();
            Map<String, Object> v = new LinkedHashMap<>();
            try {
                v.put("version", Integer.parseInt(e.getKey()));
            } catch (NumberFormatException ignore) {
                v.put("version", 0);
            }
            v.put("createdAt", e.getValue().path("creation_time").asText(null));
            out.add(v);
        }
        out.sort(java.util.Comparator.comparingInt(o -> (Integer) o.get("version")));
        return out;
    }

    /** Transit 引擎状态（真实探测，不含任何密钥材料） */    public Map<String, Object> transitState(String probeTenantId) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("address", props.getKms().getAddress());
        m.put("mount", props.getKms().getMount());
        m.put("keyPrefix", props.getKms().getKeyPrefix());
        boolean reachable = healthy();
        m.put("reachable", reachable);
        if (!reachable) {
            m.put("mounted", false);
            return m;
        }
        if (probeTenantId != null && !probeTenantId.isBlank()) {
            m.put("mounted", keyState(probeTenantId) != null);
            return m;
        }
        try {
            call("GET", "/v1/" + props.getKms().getMount() + "/keys?list=true", null, null, true);
            m.put("mounted", true);
        } catch (Errors.BizException e) {
            String msg = e.getMessage() == null ? "" : e.getMessage();
            // 空列表返回 404，路由存在即视为已挂载
            m.put("mounted", msg.contains("404"));
        }
        return m;
    }

    @Override
    public String rewrap(String tenantId, String wrappedDek) {
        String body = "{\"ciphertext\":\"" + esc(wrappedDek) + "\"}";
        JsonNode data = call("POST",
                "/v1/" + props.getKms().getMount() + "/rewrap/" + keyName(tenantId),
                body, null, true).path("data");
        String out = data.path("ciphertext").asText(null);
        if (out == null) throw Errors.biz(Errors.DEPENDENCY_UNAVAILABLE, "OpenBao rewrap 响应异常");
        versionCache.put(tenantId, data.path("key_version").asInt(1));
        return out;
    }

    @Override
    public int rotate(String tenantId) {
        call("POST", "/v1/" + props.getKms().getMount() + "/keys/" + keyName(tenantId) + "/rotate",
                "{}", null, true);
        // 必须先清缓存再读，否则重启后缓存的旧版本会导致返回错误版本号
        versionCache.remove(tenantId);
        int v = currentVersion(tenantId);
        versionCache.put(tenantId, v);
        log.info("租户 KEK 已轮换: tenant={}, version={}", tenantId, v);
        return v;
    }

    @Override
    public int currentVersion(String tenantId) {
        Integer cached = versionCache.get(tenantId);
        if (cached != null) return cached;
        JsonNode data = call("GET", "/v1/" + props.getKms().getMount() + "/keys/" + keyName(tenantId),
                null, null, true).path("data");
        int v = data.path("latest_version").asInt(1);
        versionCache.put(tenantId, v);
        return v;
    }

    @Override
    public String backend() {
        return "openbao:" + props.getKms().getAddress() + "/" + props.getKms().getMount();
    }

    @Override
    public boolean healthy() {
        try {
            call("GET", "/v1/sys/health", null, null, false);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** 统一调用；maskLog=true 时不打印响应体（防止密钥材料进日志） */
    /** 内部复用：通用 OpenBao 调用 */
    JsonNode call(String method, String path, String body, String tokenOverride, boolean maskLog) {
        try {
            String tok = tokenOverride != null ? tokenOverride : token();
            HttpResponse<String> resp = send(method, path, body, tok);
            int status = resp.statusCode();
            // 缓存 token 失效（如 OpenBao 重启后重新解封）：清缓存重登一次
            if (status == 403 && tokenOverride == null && !path.startsWith("/v1/auth/approle/login")) {
                cachedToken = null;
                resp = send(method, path, body, token());
                status = resp.statusCode();
            }
            if (status / 100 != 2) {
                // 只记录路径与状态码，绝不记录响应体与 token
                if (path.startsWith("/v1/sys/mounts")) {
                    log.debug("OpenBao 挂载探测被拒（预期）: {} -> HTTP {}", path, status);
                } else {
                    log.warn("OpenBao 调用失败: {} {} -> HTTP {}", method, path, status);
                }
                if (status == 403) throw Errors.biz(Errors.CROSS_TENANT, "OpenBao 拒绝访问（凭证权限不足）");
                throw Errors.biz(Errors.DEPENDENCY_UNAVAILABLE, "OpenBao HTTP " + status);
            }
            if (resp.body() == null || resp.body().isBlank()) return mapper.createObjectNode();
            return mapper.readTree(resp.body());
        } catch (Errors.BizException e) {
            throw e;
        } catch (Exception e) {
            log.warn("OpenBao 不可用: {} {} -> {}", method, path, e.getClass().getSimpleName());
            throw Errors.biz(Errors.DEPENDENCY_UNAVAILABLE, "OpenBao 不可用");
        }
    }

    private HttpResponse<String> send(String method, String path, String body, String tok) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(props.getKms().getAddress() + path))
                .timeout(Duration.ofSeconds(10))
                .header("X-Vault-Token", tok)
                .header("X-Vault-Request", "true")
                .header("Content-Type", "application/json");
        b.method(method, body == null
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static byte[] decode(String b64) {
        if (b64 == null) return null;
        try { return Base64.getDecoder().decode(b64); }
        catch (IllegalArgumentException e) { return null; }
    }

    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
