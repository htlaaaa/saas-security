package com.mileworks.security.audit;

import com.mileworks.security.common.Ids;
import com.mileworks.security.entity.SecAuditLog;
import com.mileworks.security.mapper.SecAuditLogMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;

/** 审计服务：只追加，绝不记录密钥材料 */
@Slf4j
@Service
public class AuditService {

    private final SecAuditLogMapper mapper;

    public AuditService(SecAuditLogMapper mapper) {
        this.mapper = mapper;
    }

    public void record(String tenantId, String operation, String result,
                       String userId, String username, String deviceId, String deviceName,
                       String fileId, String fileName, String projectId,
                       String requestId, String grantId, String clientIp,
                       String userAgent, String appVersion,
                       String errorCode, String errorMessage) {
        SecAuditLog a = new SecAuditLog();
        a.setId(Ids.next("aud"));
        a.setTenantId(tenantId);
        a.setOperation(operation);
        a.setResult(result);
        a.setUserId(userId);
        a.setUsername(username);
        a.setDeviceId(deviceId);
        a.setDeviceName(deviceName);
        a.setFileId(fileId);
        a.setFileName(fileName);
        a.setProjectId(projectId);
        a.setRequestId(requestId);
        a.setGrantId(grantId);
        a.setClientIp(clientIp);
        a.setUserAgent(userAgent);
        a.setAppVersion(appVersion);
        a.setErrorCode(errorCode);
        a.setErrorMessage(sanitize(errorMessage));
        a.setCreateTime(LocalDateTime.now());
        try {
            mapper.insert(a);
        } catch (Exception e) {
            // 审计失败不能吞掉业务结果，但必须告警
            log.error("审计写入失败: operation={}, tenant={}", operation, tenantId);
        }
    }

    /** 防止误把密钥材料写进审计 */
    private static String sanitize(String s) {
        if (s == null) return null;
        String out = s;
        out = out.replaceAll("vault:v\\d+:[A-Za-z0-9+/=]+", "[REDACTED]");
        out = out.replaceAll("-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z ]*PRIVATE KEY-----", "[REDACTED]");
        return out.length() > 500 ? out.substring(0, 500) : out;
    }
}
