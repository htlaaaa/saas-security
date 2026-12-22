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

        // Redis 缓存加速校验，TTL 与库一致
        redis.opsForValue().set("sec:session:" + hash,
                tenantId + "|" + userId + "|" + deviceId + "|" + sessionId,
                Duration.ofMinutes(props.getAuth().getSessionTtlMinutes()));
        return new Session(token, sessionId, tenantId, userId, deviceId);
    }

    /** 校验会话，返回租户/用户/设备绑定关系 */
    public Session require(String token) {
        if (token == null || token.isBlank()) throw Errors.biz(Errors.UNAUTHORIZED, "缺少会话令牌");
        String hash = sha256(token);
        String cached = redis.opsForValue().get("sec:session:" + hash);
        if (cached != null) {
            String[] p = cached.split("\\|", 4);
            if (p.length == 4) return new Session(token, p[3], p[0], p[1], p[2]);
        }

        SecSession s = mapper.selectOne(new LambdaQueryWrapper<SecSession>()
                .eq(SecSession::getTokenHash, hash).eq(SecSession::getStatus, "ACTIVE"));
        if (s == null || s.getExpireTime().isBefore(LocalDateTime.now())) {
            throw Errors.biz(Errors.UNAUTHORIZED, "会话无效或已过期");
        }
        if ("DISABLED".equals(statusOfDevice(s.getDeviceId()))) {
            revokeByDevice(s.getTenantId(), s.getDeviceId());
            throw Errors.biz(Errors.DEVICE_DISABLED, "设备已禁用");
        }
        return new Session(token, s.getSessionId(), s.getTenantId(), s.getUserId(), s.getDeviceId());
    }

    private String statusOfDevice(String deviceId) {
        try {
            String v = redis.opsForValue().get("sec:device:status:" + deviceId);
            return v == null ? "ACTIVE" : v;
        } catch (Exception e) {
            return "ACTIVE";
        }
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
