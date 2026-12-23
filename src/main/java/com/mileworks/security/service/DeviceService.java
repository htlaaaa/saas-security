package com.mileworks.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.mileworks.security.auth.GrantCrypto;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.Ids;
import com.mileworks.security.entity.SecDevice;
import com.mileworks.security.entity.SecTenant;
import com.mileworks.security.entity.SecUser;
import com.mileworks.security.mapper.SecDeviceMapper;
import com.mileworks.security.mapper.SecUserMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.security.PublicKey;
import java.time.LocalDateTime;
import java.util.List;

@Slf4j
@Service
public class DeviceService {

    private final SecDeviceMapper deviceMapper;
    private final SecUserMapper userMapper;
    private final TenantService tenantService;

    public DeviceService(SecDeviceMapper deviceMapper, SecUserMapper userMapper,
                         TenantService tenantService) {
        this.deviceMapper = deviceMapper;
        this.userMapper = userMapper;
        this.tenantService = tenantService;
    }

    /** 设备注册：绑定公钥指纹 */
    public SecDevice register(String tenantCode, String username, String deviceName,
                              String osInfo, String appVersion, String publicKeyB64) {
        SecTenant tenant = tenantService.getByCode(tenantCode);
        PublicKey pub = GrantCrypto.parsePublicKey(publicKeyB64);
        String fingerprint = GrantCrypto.fingerprint(pub);

        SecUser user = userMapper.selectOne(new LambdaQueryWrapper<SecUser>()
                .eq(SecUser::getTenantId, tenantCode)
                .eq(SecUser::getUsername, username).eq(SecUser::getDelFlag, 0));
        if (user == null) throw Errors.biz(Errors.NO_PERMISSION, "用户不存在或未同步");
        if ("DISABLED".equals(user.getStatus())) throw Errors.biz(Errors.NO_PERMISSION, "用户已禁用");

        SecDevice existing = deviceMapper.selectOne(new LambdaQueryWrapper<SecDevice>()
                .eq(SecDevice::getTenantId, tenantCode)
                .eq(SecDevice::getFingerprint, fingerprint).eq(SecDevice::getDelFlag, 0));
        if (existing != null) {
            if ("DISABLED".equals(existing.getStatus())) {
                throw Errors.biz(Errors.DEVICE_DISABLED, "设备已禁用");
            }
            if (!user.getId().equals(existing.getUserId())) {
                throw Errors.biz(Errors.DEVICE_MISMATCH, "当前设备身份属于其他账号，请切换 Windows 用户");
            }
            return existing;
        }

        long count = deviceMapper.selectCount(new LambdaQueryWrapper<SecDevice>()
                .eq(SecDevice::getTenantId, tenantCode).eq(SecDevice::getStatus, "ACTIVE"));
        if (count >= tenant.getMaxDevices()) throw Errors.biz(Errors.CONFLICT, "企业设备数已达上限");

        SecDevice d = new SecDevice();
        d.setId(Ids.next("dev"));
        d.setTenantId(tenantCode);
        d.setUserId(user.getId());
        d.setFingerprint(fingerprint);
        d.setPublicKey(publicKeyB64);
        d.setDeviceName(deviceName);
        d.setOsInfo(osInfo);
        d.setAppVersion(appVersion);
        // 成员凭据验证成功后绑定新设备。
        d.setStatus("ACTIVE");
        d.setDelFlag(0);
        d.setCreateTime(LocalDateTime.now());
        deviceMapper.insert(d);
        log.info("设备已注册: id={}, tenant={}, user={}, fp={}", d.getId(), tenantCode, username, fingerprint);
        return d;
    }

    /** 登录时校验设备状态 */
    public SecDevice requireActive(String tenantId, String deviceId) {
        SecDevice d = deviceMapper.selectOne(new LambdaQueryWrapper<SecDevice>()
                .eq(SecDevice::getId, deviceId).eq(SecDevice::getTenantId, tenantId)
                .eq(SecDevice::getDelFlag, 0));
        if (d == null) throw Errors.biz(Errors.NO_PERMISSION, "设备未注册");
        if (!"ACTIVE".equals(d.getStatus())) {
            throw Errors.biz(Errors.DEVICE_DISABLED, "设备状态异常: " + d.getStatus());
        }
        d.setLastSeenTime(LocalDateTime.now());
        deviceMapper.updateById(d);
        return d;
    }

    public SecDevice get(String tenantId, String deviceId) {
        return deviceMapper.selectOne(new LambdaQueryWrapper<SecDevice>()
                .eq(SecDevice::getId, deviceId).eq(SecDevice::getTenantId, tenantId)
                .eq(SecDevice::getDelFlag, 0));
    }

    public void approve(String tenantId, String deviceId, String approver) {
        SecDevice d = get(tenantId, deviceId);
        if (d == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "设备不存在");
        d.setStatus("ACTIVE");
        d.setApprovedBy(approver);
        d.setApprovedTime(LocalDateTime.now());
        d.setUpdateTime(LocalDateTime.now());
        deviceMapper.updateById(d);
    }

    /** 吊销设备：会话立即失效由 SessionService 处理 */
    public void disable(String tenantId, String deviceId, String reason) {
        SecDevice d = get(tenantId, deviceId);
        if (d == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "设备不存在");
        d.setStatus("DISABLED");
        d.setDisabledReason(reason);
        d.setUpdateTime(LocalDateTime.now());
        deviceMapper.updateById(d);
    }

    public void enable(String tenantId, String deviceId) {
        SecDevice d = get(tenantId, deviceId);
        if (d == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "设备不存在");
        d.setStatus("ACTIVE");
        d.setDisabledReason(null);
        d.setUpdateTime(LocalDateTime.now());
        deviceMapper.updateById(d);
    }

    public List<SecDevice> list(String tenantId) {
        return deviceMapper.selectList(new LambdaQueryWrapper<SecDevice>()
                .eq(SecDevice::getTenantId, tenantId).eq(SecDevice::getDelFlag, 0)
                .orderByDesc(SecDevice::getCreateTime));
    }
}
