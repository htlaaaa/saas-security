package com.mileworks.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.mileworks.security.auth.GrantCrypto;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.Ids;
import com.mileworks.security.config.SecurityProperties;
import com.mileworks.security.crypto.CryptoService;
import com.mileworks.security.entity.*;
import com.mileworks.security.kms.KeyService;
import com.mileworks.security.mapper.*;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.TimeUnit;

/**
 * 授权服务：短时授权 + DEK 安全交付。
 * 校验链见 01-架构设计.md §4，任一失败即拒绝。
 */
@Slf4j
@Service
public class GrantService {

    private final SecGrantMapper grantMapper;
    private final SecDecryptRequestMapper requestMapper;
    private final SecFileMapper fileMapper;
    private final FileService fileService;
    private final DeviceService deviceService;
    private final SessionService sessionService;
    private final CryptoService crypto;
    private final KeyService keyService;
    private final StringRedisTemplate redis;
    private final SecurityProperties props;

    public GrantService(SecGrantMapper grantMapper, SecDecryptRequestMapper requestMapper,
                        SecFileMapper fileMapper, FileService fileService,
                        DeviceService deviceService, SessionService sessionService,
                        CryptoService crypto, KeyService keyService,
                        StringRedisTemplate redis, SecurityProperties props) {
        this.grantMapper = grantMapper;
        this.requestMapper = requestMapper;
        this.fileMapper = fileMapper;
        this.fileService = fileService;
        this.deviceService = deviceService;
        this.sessionService = sessionService;
        this.crypto = crypto;
        this.keyService = keyService;
        this.redis = redis;
        this.props = props;
    }

    public record GrantResult(String grantId, String wrappedDek, String fileId,
                              String plainSha256, long plainSize, int chunkSize,
                              int chunkCount, int formatVersion, long expiresAt) {}

    /** 申请授权：AUTO 模式直接交付；APPROVAL 模式生成待审批单 */
    @Transactional
    public Object request(String token, String fileId, String publicKeyB64,
                          String nonce, long ts, String signatureB64,
                          String reason, String ip, String ua) {
        SessionService.Session session = sessionService.require(token);

        // 1) 设备状态
        SecDevice device = deviceService.requireActive(session.tenantId(), session.deviceId());
        // 2) 租户隔离 + 文件存在
        SecFile file = fileService.require(session.tenantId(), fileId);
        // 3) 解密权限（含撤销检查）
        SecFileAuthorization authz = fileService.requireAuthz(
                session.tenantId(), fileId, session.userId(), true);

        // 4) 公钥解析 + 5) 验签（防公钥替换）
        PublicKey pub = GrantCrypto.parsePublicKey(publicKeyB64);
        if (!GrantCrypto.verify(pub, fileId, nonce, ts, signatureB64)) {
            throw Errors.biz(Errors.BAD_SIGNATURE, "请求签名校验失败");
        }
        // 6) 时间戳窗口
        long now = System.currentTimeMillis();
        long windowMs = props.getAuth().getTimestampWindowSeconds() * 1000;
        if (Math.abs(now - ts) > windowMs) {
            throw Errors.biz(Errors.TS_OUT_OF_WINDOW, "请求时间戳超出窗口");
        }
        // 7) nonce 去重（Redis + 唯一索引双保险）
        String nonceKey = "sec:nonce:" + session.tenantId() + ":" + nonce;
        Boolean first = redis.opsForValue().setIfAbsent(nonceKey, "1",
                Duration.ofSeconds(props.getAuth().getTimestampWindowSeconds() * 2));
        if (!Boolean.TRUE.equals(first)) {
            throw Errors.biz(Errors.NONCE_REPLAY, "nonce 已使用");
        }

        String grantMode = authz.getGrantMode() == null ? "AUTO" : authz.getGrantMode();
        if ("APPROVAL".equals(grantMode)) {
            SecDecryptRequest req = new SecDecryptRequest();
            req.setId(Ids.next("req"));
            req.setTenantId(session.tenantId());
            req.setRequestNo("DR-" + now + "-" + Ids.randomHex(3));
            req.setFileId(fileId);
            req.setUserId(session.userId());
            req.setDeviceId(session.deviceId());
            req.setGrantMode("APPROVAL");
            req.setStatus("PENDING");
            req.setReason(reason);
            req.setCreateTime(LocalDateTime.now());
            req.setDelFlag(0);
            requestMapper.insert(req);
            return new java.util.HashMap<String, Object>() {{
                put("requestNo", req.getRequestNo());
                put("status", "PENDING");
                put("message", "已提交审批");
            }};
        }

        return issue(session, device, file, pub, nonce, ts, null);
    }

    /** 审批通过后换取 DEK */
    @Transactional
    public GrantResult exchange(String token, String requestNo, String publicKeyB64,
                                String nonce, long ts, String signatureB64) {
        SessionService.Session session = sessionService.require(token);
        SecDecryptRequest req = requestMapper.selectOne(new LambdaQueryWrapper<SecDecryptRequest>()
                .eq(SecDecryptRequest::getRequestNo, requestNo)
                .eq(SecDecryptRequest::getTenantId, session.tenantId()));
        if (req == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "申请单不存在");
        if (!"APPROVED".equals(req.getStatus())) {
            throw Errors.biz(Errors.PENDING_APPROVAL, "申请未批准或已拒绝");
        }
        if (req.getExpireTime() != null && req.getExpireTime().isBefore(LocalDateTime.now())) {
            throw Errors.biz(Errors.PENDING_APPROVAL, "申请已过期");
        }
        if (!session.userId().equals(req.getUserId()) || !session.deviceId().equals(req.getDeviceId())) {
            throw Errors.biz(Errors.NO_PERMISSION, "申请与当前会话不匹配");
        }

        SecFile file = fileService.require(session.tenantId(), req.getFileId());
        PublicKey pub = GrantCrypto.parsePublicKey(publicKeyB64);
        if (!GrantCrypto.verify(pub, req.getFileId(), nonce, ts, signatureB64)) {
            throw Errors.biz(Errors.BAD_SIGNATURE, "请求签名校验失败");
        }
        SecDevice device = deviceService.requireActive(session.tenantId(), session.deviceId());
        return issue(session, device, file, pub, nonce, ts, req.getId());
    }

    /** 签发授权并交付 DEK */
    private GrantResult issue(SessionService.Session session, SecDevice device, SecFile file,
                              PublicKey pub, String nonce, long ts, String requestId) {
        // 只有平台托管文件的 DEK 由服务端 KEK 包装，其余模式服务端无法解包
        if (!"SERVER_MANAGED".equals(file.getKeyMode())) {
            if ("SHARED_KEK".equals(file.getKeyMode())) {
                throw Errors.biz(Errors.CONFLICT,
                        "该文件由企业共享密钥加密，服务端没有 KEK，请通过已授权的客户端解密");
            }
            throw Errors.biz(Errors.CONFLICT,
                    "该文件为客户自管密钥，服务端无法解包，请通过客户端反向授权解密");
        }
        String grantId = Ids.next("g");
        LocalDateTime expire = LocalDateTime.now().plusSeconds(props.getAuth().getGrantTtlSeconds());

        SecGrant g = new SecGrant();
        g.setId(Ids.next("grant"));
        g.setTenantId(session.tenantId());
        g.setGrantId(grantId);
        g.setRequestId(requestId);
        g.setFileId(file.getFileId());
        g.setUserId(session.userId());
        g.setDeviceId(session.deviceId());
        g.setSessionId(session.sessionId());
        g.setClientPubkey(java.util.Base64.getEncoder().encodeToString(pub.getEncoded()));
        g.setNonce(nonce);
        g.setReqTs(ts);
        g.setStatus("ISSUED");
        g.setExpireTime(expire);
        g.setCreateTime(LocalDateTime.now());
        grantMapper.insert(g);

        // 解包 DEK → 客户端公钥包裹 → 清零
        byte[] dek = keyService.unwrap(session.tenantId(), file.getWrappedDek());
        String wrappedForClient;
        try {
            wrappedForClient = GrantCrypto.wrapDek(pub, dek);
        } finally {
            Arrays.fill(dek, (byte) 0);
        }

        return new GrantResult(grantId, wrappedForClient, file.getFileId(),
                file.getPlainSha256(), file.getPlainSize(), file.getChunkSize(),
                file.getChunkCount(), file.getFormatVersion(),
                expire.atZone(java.time.ZoneId.systemDefault()).toInstant().toEpochMilli());
    }

    /** 审批人批准 */
    @Transactional
    public void approve(String tenantId, String requestNo, String approver, String comment, int expireMinutes) {
        SecDecryptRequest req = requestMapper.selectOne(new LambdaQueryWrapper<SecDecryptRequest>()
                .eq(SecDecryptRequest::getRequestNo, requestNo).eq(SecDecryptRequest::getTenantId, tenantId));
        if (req == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "申请单不存在");
        if (!"PENDING".equals(req.getStatus())) throw Errors.biz(Errors.CONFLICT, "申请单已处理");
        req.setStatus("APPROVED");
        req.setApproverId(approver);
        req.setApproveTime(LocalDateTime.now());
        req.setApproveComment(comment);
        req.setExpireTime(LocalDateTime.now().plusMinutes(expireMinutes > 0 ? expireMinutes : 30));
        req.setUpdateTime(LocalDateTime.now());
        requestMapper.updateById(req);
    }

    @Transactional
    public void reject(String tenantId, String requestNo, String approver, String reason) {
        SecDecryptRequest req = requestMapper.selectOne(new LambdaQueryWrapper<SecDecryptRequest>()
                .eq(SecDecryptRequest::getRequestNo, requestNo).eq(SecDecryptRequest::getTenantId, tenantId));
        if (req == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "申请单不存在");
        req.setStatus("REJECTED");
        req.setApproverId(approver);
        req.setRejectReason(reason);
        req.setApproveTime(LocalDateTime.now());
        requestMapper.updateById(req);
    }

    public java.util.List<SecDecryptRequest> listRequests(String tenantId, String status) {
        LambdaQueryWrapper<SecDecryptRequest> q = new LambdaQueryWrapper<SecDecryptRequest>()
                .eq(SecDecryptRequest::getTenantId, tenantId);
        if (status != null && !status.isBlank()) q.eq(SecDecryptRequest::getStatus, status);
        q.orderByDesc(SecDecryptRequest::getCreateTime);
        return requestMapper.selectList(q);
    }
}
