package com.mileworks.security.console;

import com.mileworks.security.common.Errors;
import com.mileworks.security.common.Ids;
import com.mileworks.security.config.SecurityProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 控制台管理员会话。
 *
 * <p>V1 起控制台需要管理员账号登录（`SEC_CONSOLE_ADMIN_USER` / `SEC_CONSOLE_ADMIN_PASSWORD`），
 * 未配置口令时回退到开发默认口令并打印告警。会话保存在服务端内存（进程重启失效），
 * 不落库、不落日志；租户隔离仍由每次业务查询按 {@code tenant_id} 保证。</p>
 */
@Slf4j
@Service
public class ConsoleSessionService {

    private static final String DEV_FALLBACK_PASSWORD = "admin12345";

    public record ConsoleSession(String token, String userId, String username, String role,
                                 LocalDateTime expiresAt, Set<String> tenantCodes, String clientIp) {}

    private final Map<String, ConsoleSession> sessions = new ConcurrentHashMap<>();
    private final SecurityProperties.Console config;
    private final String password;

    public ConsoleSessionService(SecurityProperties props) {
        this.config = props.getConsole();
        String configured = config.getAdminPassword();
        if (configured == null || configured.isBlank()) {
            this.password = DEV_FALLBACK_PASSWORD;
            log.warn("未配置 SEC_CONSOLE_ADMIN_PASSWORD，控制台使用开发默认口令；生产部署必须显式配置");
        } else {
            this.password = configured;
        }
    }

    /** 校验管理员账号口令（常量时间比较，避免时序侧信道） */
    public boolean authenticate(String username, String rawPassword) {
        String expectedUser = config.getAdminUsername() == null ? "admin" : config.getAdminUsername();
        if (username == null || rawPassword == null) return false;
        boolean userOk = MessageDigest.isEqual(expectedUser.getBytes(StandardCharsets.UTF_8),
                username.getBytes(StandardCharsets.UTF_8));
        boolean pwdOk = MessageDigest.isEqual(password.getBytes(StandardCharsets.UTF_8),
                rawPassword.getBytes(StandardCharsets.UTF_8));
        return userOk && pwdOk;
    }

    /** 创建设备/浏览器会话；租户清单只是 UI 初始快照，每次操作仍以数据库为准 */
    public ConsoleSession issue(String username, String clientIp, Collection<String> tenantCodes) {
        purgeExpired();
        String token = "cs-" + Ids.randomHex(32);
        LocalDateTime expiresAt = LocalDateTime.now().plusMinutes(config.getSessionTtlMinutes());
        ConsoleSession s = new ConsoleSession(token, username, username, "PLATFORM_ADMIN",
                expiresAt, new LinkedHashSet<>(tenantCodes), clientIp);
        sessions.put(token, s);
        log.info("控制台会话已创建: user={}, tenants={}, ttl={}min",
                s.userId(), tenantCodes.size(), config.getSessionTtlMinutes());
        return s;
    }

    public ConsoleSession require(String token) {
        if (token == null || token.isBlank()) {
            throw Errors.biz(Errors.UNAUTHORIZED, "未登录或缺少会话令牌，请重新登录");
        }
        ConsoleSession s = sessions.get(token);
        if (s == null) throw Errors.biz(Errors.UNAUTHORIZED, "会话无效，请重新登录");
        if (s.expiresAt().isBefore(LocalDateTime.now())) {
            sessions.remove(token);
            throw Errors.biz(Errors.UNAUTHORIZED, "会话已过期，请重新登录");
        }
        return s;
    }

    public void revoke(String token) {
        if (token != null) sessions.remove(token);
    }

    /** 会话中登记的租户（仅用于展示，不用于授权判定） */
    public List<String> tenantCodes(ConsoleSession s) {
        return List.copyOf(s.tenantCodes());
    }

    private void purgeExpired() {
        LocalDateTime now = LocalDateTime.now();
        sessions.entrySet().removeIf(e -> e.getValue().expiresAt().isBefore(now));
    }
}
