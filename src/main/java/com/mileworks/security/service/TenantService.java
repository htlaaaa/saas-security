package com.mileworks.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.Ids;
import com.mileworks.security.config.SecurityProperties;
import com.mileworks.security.entity.SecKek;
import com.mileworks.security.entity.SecTenant;
import com.mileworks.security.kms.KeyService;
import com.mileworks.security.mapper.SecKekMapper;
import com.mileworks.security.mapper.SecTenantMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;

@Slf4j
@Service
public class TenantService {

    /** 平台托管密钥：服务端用 OpenBao 加解密，客户端不参与 */
    public static final String SERVER_MANAGED = "SERVER_MANAGED";
    /** 客户自管密钥：仅客户端持有 KEK，服务端取明文必须经客户端授权 */
    public static final String CLIENT_MANAGED = "CLIENT_MANAGED";
    /**
     * 模式二：企业共享 KEK。文件 DEK 由企业共享 KEK 包装，KEK 只存在于成员客户端的密钥包中，
     * 服务端既无 KEK 也无任何成员私钥，密码学上无法解密。
     */
    public static final String SHARED_KEK = "SHARED_KEK";

    private final SecTenantMapper tenantMapper;
    private final SecKekMapper kekMapper;
    private final KeyService keyService;
    private final SecurityProperties props;

    public TenantService(SecTenantMapper tenantMapper, SecKekMapper kekMapper,
                         KeyService keyService, SecurityProperties props) {
        this.tenantMapper = tenantMapper;
        this.kekMapper = kekMapper;
        this.keyService = keyService;
        this.props = props;
    }

    @Transactional
    public SecTenant create(String code, String name, String plmTenantId, String grantMode, int maxDevices) {
        return create(code, name, plmTenantId, grantMode, maxDevices, null);
    }

    @Transactional
    public SecTenant create(String code, String name, String plmTenantId, String grantMode,
                            int maxDevices, String remark) {
        return create(code, name, plmTenantId, grantMode, maxDevices, remark, null);
    }

    @Transactional
    public SecTenant create(String code, String name, String plmTenantId, String grantMode,
                            int maxDevices, String remark, String keyMode) {
        SecTenant existing = tenantMapper.selectOne(new LambdaQueryWrapper<SecTenant>()
                .eq(SecTenant::getTenantCode, code).eq(SecTenant::getDelFlag, 0));
        if (existing != null) throw Errors.biz(Errors.CONFLICT, "企业编码已存在");

        SecTenant t = new SecTenant();
        t.setId(Ids.next("t"));
        t.setTenantCode(code);
        t.setName(name);
        t.setPlmTenantId(plmTenantId);
        t.setGrantMode(grantMode == null ? "AUTO" : grantMode);
        t.setKeyMode(normalizeKeyMode(keyMode));
        t.setMaxDevices(maxDevices > 0 ? maxDevices : 100);
        t.setRemark(remark);
        t.setStatus("ACTIVE");
        t.setDelFlag(0);
        t.setCreateTime(LocalDateTime.now());
        tenantMapper.insert(t);

        // 平台托管模式才创建租户 KEK（在 OpenBao，库中只存引用）；
        // 客户自管模式的 KEK 只存在于 Security Client，服务端不生成、不持有
        if (SERVER_MANAGED.equals(t.getKeyMode())) {
            ensurePlatformKek(code);
        }

        log.info("企业已创建: code={}, keyMode={}", code, t.getKeyMode());
        return t;
    }

    private SecKek ensurePlatformKek(String code) {
        keyService.ensureTenantKey(code);
        SecKek kek = new SecKek();
        kek.setId(Ids.next("kek"));
        kek.setTenantId(code);
        kek.setKeyName(props.getKms().getKeyPrefix() + "-" + code);
        kek.setMount(props.getKms().getMount());
        kek.setAlgorithm("aes256-gcm96");
        kek.setKeyVersion(keyService.currentVersion(code));
        kek.setStatus("ACTIVE");
        kek.setRotateCount(0);
        kek.setDelFlag(0);
        kek.setCreateTime(LocalDateTime.now());
        kekMapper.insert(kek);
        return kek;
    }

    public SecTenant getByCode(String code) {
        SecTenant t = tenantMapper.selectOne(new LambdaQueryWrapper<SecTenant>()
                .eq(SecTenant::getTenantCode, code).eq(SecTenant::getDelFlag, 0));
        if (t == null) throw Errors.biz(Errors.NOT_FOUND_CODE, "企业不存在");
        return t;
    }

    public List<SecTenant> list() {
        return tenantMapper.selectList(new LambdaQueryWrapper<SecTenant>()
                .eq(SecTenant::getDelFlag, 0).orderByDesc(SecTenant::getCreateTime));
    }

    public void setStatus(String code, String status) {
        SecTenant t = getByCode(code);
        t.setStatus(status);
        t.setUpdateTime(LocalDateTime.now());
        tenantMapper.updateById(t);
    }

    /** 租户级密钥托管模式；租户记录缺失时按平台托管处理，保持历史行为 */
    public String keyModeOf(String code) {
        SecTenant t = tenantMapper.selectOne(new LambdaQueryWrapper<SecTenant>()
                .eq(SecTenant::getTenantCode, code).eq(SecTenant::getDelFlag, 0));
        return normalizeKeyMode(t == null ? null : t.getKeyMode());
    }

    /**
     * 切换租户密钥托管模式。
     *
     * <p>只影响切换之后的新上传：已入库文件保留自身实际加密模式，
     * 不会因为租户切换而被重新加密或改变可解密路径。</p>
     */
    public SecTenant setKeyMode(String code, String keyMode) {
        String target = keyMode == null ? "" : keyMode.trim().toUpperCase();
        if (!SERVER_MANAGED.equals(target) && !CLIENT_MANAGED.equals(target)) {
            throw Errors.biz(Errors.BAD_REQUEST, "密钥模式只支持 SERVER_MANAGED / CLIENT_MANAGED");
        }
        SecTenant t = getByCode(code);
        if (target.equals(normalizeKeyMode(t.getKeyMode()))) return t;
        if (SERVER_MANAGED.equals(target)
                && kekMapper.selectOne(new LambdaQueryWrapper<SecKek>()
                .eq(SecKek::getTenantId, code).eq(SecKek::getDelFlag, 0)) == null) {
            ensurePlatformKek(code);
        }
        t.setKeyMode(target);
        t.setUpdateTime(LocalDateTime.now());
        tenantMapper.updateById(t);
        log.info("租户密钥模式已切换: code={}, keyMode={}", code, target);
        return t;
    }

    public static String normalizeKeyMode(String keyMode) {
        return CLIENT_MANAGED.equalsIgnoreCase(keyMode == null ? null : keyMode.trim())
                ? CLIENT_MANAGED : SERVER_MANAGED;
    }

    /** 密钥轮换：OpenBao rotate + 库中版本更新；wrapped DEK 批量重包装由后台任务处理 */
    @Transactional
    public int rotateKey(String tenantId) {
        SecKek kek = kekMapper.selectOne(new LambdaQueryWrapper<SecKek>()
                .eq(SecKek::getTenantId, tenantId).eq(SecKek::getDelFlag, 0));
        if (kek == null) throw Errors.biz(Errors.FILE_NOT_FOUND, "租户 KEK 不存在");
        int newVersion = keyService.rotate(tenantId);
        kek.setKeyVersion(newVersion);
        kek.setRotateCount((kek.getRotateCount() == null ? 0 : kek.getRotateCount()) + 1);
        kek.setLastRotateTime(LocalDateTime.now());
        kek.setUpdateTime(LocalDateTime.now());
        kekMapper.updateById(kek);
        return newVersion;
    }

    public List<SecKek> listKeys() {
        return kekMapper.selectList(new LambdaQueryWrapper<SecKek>()
                .eq(SecKek::getDelFlag, 0).orderByDesc(SecKek::getCreateTime));
    }
}
