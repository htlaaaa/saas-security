package com.mileworks.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.Ids;
import com.mileworks.security.config.SecurityProperties;
import com.mileworks.security.entity.SecSession;
import com.mileworks.security.mapper.SecSessionMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.HexFormat;

/** 会话管理：token 只存哈希，明文只返回一次 */
@Slf4j
@Service
public class SessionService {

    private final SecSessionMapper mapper;
    private final StringRedisTemplate redis;
    private final SecurityProperties props;

    public SessionService(SecSessionMapper mapper, StringRedisTemplate redis, SecurityProperties props) {
        this.mapper = mapper;
        this.redis = redis;
        this.props = props;
    }

    public record Session(String token, String sessionId, String tenantId, String userId, String deviceId) {}

    public Session create(String tenantId, String userId, String deviceId, String ip, String ua) {
        String token = "st-" + Ids.randomHex(32);
        String sessionId = Ids.next("s");
        String hash = sha256(token);

        SecSession s = new SecSession();
        s.setId(Ids.next("sess"));
        s.setTenantId(tenantId);
        s.setSessionId(sessionId);
        s.setTokenHash(hash);
        s.setUserId(userId);
        s.setDeviceId(deviceId);
        s.setClientIp(ip);
        s.setUserAgent(ua);
        s.setStatus("ACTIVE");
        s.setExpireTime(LocalDateTime.now().plusMinutes(props.getAuth().getSessionTtlMinutes()));
        s.setLastActiveTime(LocalDateTime.now());
        s.setCreateTime(LocalDateTime.now());
        mapper.insert(s);

        return new Session(token, sessionId, tenantId, userId, deviceId);
    }

    /** 校验会话，返回租户/用户/设备绑定关系 */
    public Session require(String token) {
        if (token == null || token.isBlank()) throw Errors.biz(Errors.UNAUTHORIZED, "缺少会话令牌");
        String hash = sha256(token);
        // 会话、账号、设备和租户一起校验，停用后不再沿用缓存中的旧身份。
        SecSession s = mapper.activeSession(hash);
        if (s == null) throw Errors.biz(Errors.UNAUTHORIZED, "登录已失效，请重新登录或联系管理员");
        return new Session(token, s.getSessionId(), s.getTenantId(), s.getUserId(), s.getDeviceId());
    }

    /** 设备吊销：删除该设备所有会话的 Redis 缓存并置库状态 */
    public void revokeByDevice(String tenantId, String deviceId) {
        var sessions = mapper.selectList(new LambdaQueryWrapper<SecSession>()
                .eq(SecSession::getTenantId, tenantId)
                .eq(SecSession::getDeviceId, deviceId)
                .eq(SecSession::getStatus, "ACTIVE"));
        for (SecSession s : sessions) {
            s.setStatus("REVOKED");
            s.setUpdateTime(LocalDateTime.now());
            mapper.updateById(s);
            redis.delete("sec:session:" + s.getTokenHash());
        }
        redis.opsForValue().set("sec:device:status:" + deviceId, "DISABLED", Duration.ofDays(30));
        log.info("设备会话已吊销: tenant={}, device={}, count={}", tenantId, deviceId, sessions.size());
    }

    public void revoke(String token) {
        String hash = sha256(token);
        SecSession s = mapper.selectOne(new LambdaQueryWrapper<SecSession>()
                .eq(SecSession::getTokenHash, hash));
        if (s != null) {
            s.setStatus("REVOKED");
            mapper.updateById(s);
            redis.delete("sec:session:" + hash);
        }
    }

    private static String sha256(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw Errors.biz(Errors.INTERNAL, "摘要计算失败");
        }
    }
}
