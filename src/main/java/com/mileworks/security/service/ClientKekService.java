package com.mileworks.security.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.Ids;
import com.mileworks.security.entity.SecClientKek;
import com.mileworks.security.mapper.SecClientKekMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 客户端 KEK 元数据服务。
 *
 * <p>安全边界：服务端只接收描述信息（编号、版本、算法、状态），
 * 任何密钥材料字段一律拒绝，也不落库、不写日志。</p>
 */
@Slf4j
@Service
public class ClientKekService {

    /** 允许的字段白名单：出现其它字段（例如 kek/keyMaterial/secret）直接拒绝 */
    private static final Set<String> ALLOWED_FIELDS = Set.of(
            "kekId", "kekVersion", "algorithm", "status", "rotatedFromVersion", "remark", "deviceId");

    private static final Set<String> ALLOWED_STATUS = Set.of("ACTIVE", "DISABLED", "RETIRED");

    private final SecClientKekMapper mapper;

    public ClientKekService(SecClientKekMapper mapper) {
        this.mapper = mapper;
    }

    /** 客户端上报 KEK 元数据（本地生成 KEK 后调用；服务端永不接收 KEK 本体） */
    public Map<String, Object> register(String tenantId, String sessionDeviceId, Map<?, ?> body) {
        if (body == null || body.isEmpty()) throw Errors.biz(Errors.BAD_REQUEST, "请求体为空");
        for (Object k : body.keySet()) {
            if (!ALLOWED_FIELDS.contains(String.valueOf(k))) {
                throw Errors.biz(Errors.BAD_REQUEST,
                        "客户端 KEK 只接受元数据，禁止提交字段：" + k);
            }
        }
        String bodyDevice = str(body, "deviceId");
        if (bodyDevice != null && !bodyDevice.equals(sessionDeviceId)) {
            throw Errors.biz(Errors.DEVICE_MISMATCH, "只能为本机设备上报 KEK 元数据");
        }
        String kekId = str(body, "kekId");
        if (kekId == null || !kekId.matches("[A-Za-z0-9._-]{4,64}")) {
            throw Errors.biz(Errors.BAD_REQUEST, "kekId 缺失或格式非法");
        }
        int version = intVal(body, "kekVersion", 1);
        if (version < 1) throw Errors.biz(Errors.BAD_REQUEST, "kekVersion 必须 >= 1");
        String algorithm = str(body, "algorithm");
        if (algorithm == null) algorithm = "AES-256-GCM";
        if (!"AES-256-GCM".equals(algorithm)) {
            // 只登记约定的算法，避免出现无法解释的密钥语义
            throw Errors.biz(Errors.BAD_REQUEST, "仅支持 AES-256-GCM");
        }
        String status = str(body, "status");
        if (status != null && !ALLOWED_STATUS.contains(status)) {
            throw Errors.biz(Errors.BAD_REQUEST, "status 仅支持 ACTIVE / DISABLED / RETIRED");
        }

        SecClientKek existing = mapper.selectOne(new LambdaQueryWrapper<SecClientKek>()
                .eq(SecClientKek::getTenantId, tenantId)
                .eq(SecClientKek::getKekId, kekId)
                .eq(SecClientKek::getKekVersion, version)
                .eq(SecClientKek::getDelFlag, 0));
        boolean isNew = existing == null;
        SecClientKek k = isNew ? new SecClientKek() : existing;
        if (isNew) {
            k.setId(Ids.next("ckek"));
            k.setTenantId(tenantId);
            k.setDeviceId(sessionDeviceId);
            k.setKekId(kekId);
            k.setKekVersion(version);
            k.setDelFlag(0);
            k.setCreateTime(LocalDateTime.now());
            if (status == null) k.setStatus("ACTIVE");
        } else if (!sessionDeviceId.equals(k.getDeviceId())) {
            // 同一 kekId 只属于一个设备，禁止跨设备认领
            throw Errors.biz(Errors.DEVICE_MISMATCH, "该 KEK 已绑定其他设备");
        }
        k.setAlgorithm(algorithm);
        if (status != null) k.setStatus(status);
        Integer from = intVal(body, "rotatedFromVersion", 0);
        if (from > 0) k.setRotatedFromVersion(from);
        String remark = str(body, "remark");
        if (remark != null) k.setRemark(remark.length() > 1000 ? remark.substring(0, 1000) : remark);
        k.setUpdateTime(LocalDateTime.now());
        if (isNew) mapper.insert(k);
        else mapper.updateById(k);

        log.info("客户端 KEK 元数据已登记: tenant={}, device={}, kekId={}, v{}",
                tenantId, sessionDeviceId, kekId, version);
        return view(k);
    }

    public List<Map<String, Object>> list(String tenantId, String deviceId) {
        LambdaQueryWrapper<SecClientKek> q = new LambdaQueryWrapper<SecClientKek>()
                .eq(SecClientKek::getTenantId, tenantId).eq(SecClientKek::getDelFlag, 0);
        if (deviceId != null && !deviceId.isBlank()) q.eq(SecClientKek::getDeviceId, deviceId);
        q.orderByDesc(SecClientKek::getCreateTime);
        return mapper.selectList(q).stream().map(this::view).toList();
    }

    public record KeyRef(String id, Integer version) {}

    /** 文件列表只返回归属提示，不暴露其他设备标识，也不代替解密授权。 */
    public Set<KeyRef> deviceKeys(String tenantId, String deviceId) {
        return mapper.selectList(new LambdaQueryWrapper<SecClientKek>()
                .select(SecClientKek::getKekId, SecClientKek::getKekVersion)
                .eq(SecClientKek::getTenantId, tenantId)
                .eq(SecClientKek::getDeviceId, deviceId)
                .eq(SecClientKek::getDelFlag, 0))
                .stream().map(k -> new KeyRef(k.getKekId(), k.getKekVersion()))
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
    }

    /** 查询当前设备可用（ACTIVE）的 KEK 元数据，供上传时校验 */
    public SecClientKek requireActive(String tenantId, String deviceId, String kekId, int version) {
        SecClientKek k = mapper.selectOne(new LambdaQueryWrapper<SecClientKek>()
                .eq(SecClientKek::getTenantId, tenantId)
                .eq(SecClientKek::getDeviceId, deviceId)
                .eq(SecClientKek::getKekId, kekId)
                .eq(SecClientKek::getKekVersion, version)
                .eq(SecClientKek::getDelFlag, 0));
        if (k == null) throw Errors.biz(Errors.BAD_REQUEST, "未登记的客户端 KEK（请先上报元数据）");
        if (!"ACTIVE".equals(k.getStatus())) {
            throw Errors.biz(Errors.BAD_REQUEST, "客户端 KEK 状态为 " + k.getStatus() + "，不能用于加密");
        }
        return k;
    }

    /** 文件关联的 KEK 属于哪个设备（解密时决定向谁申请授权） */
    public String deviceOf(String tenantId, String kekId, Integer version) {
        LambdaQueryWrapper<SecClientKek> q = new LambdaQueryWrapper<SecClientKek>()
                .eq(SecClientKek::getTenantId, tenantId)
                .eq(SecClientKek::getKekId, kekId)
                .eq(SecClientKek::getDelFlag, 0);
        if (version != null) q.eq(SecClientKek::getKekVersion, version);
        q.orderByDesc(SecClientKek::getKekVersion).last("limit 1");
        SecClientKek k = mapper.selectOne(q);
        if (k == null) {
            throw Errors.biz(Errors.FILE_NOT_FOUND, "文件关联的客户端 KEK 元数据不存在");
        }
        return k.getDeviceId();
    }

    /** 归入文件使用的 KEK 版本（只更新时间戳） */
    public void touch(String tenantId, String deviceId, String kekId, int version) {
        SecClientKek k = mapper.selectOne(new LambdaQueryWrapper<SecClientKek>()
                .eq(SecClientKek::getTenantId, tenantId)
                .eq(SecClientKek::getDeviceId, deviceId)
                .eq(SecClientKek::getKekId, kekId)
                .eq(SecClientKek::getKekVersion, version)
                .eq(SecClientKek::getDelFlag, 0));
        if (k == null) return;
        k.setLastUsedTime(LocalDateTime.now());
        k.setUpdateTime(LocalDateTime.now());
        mapper.updateById(k);
    }

    /** 停用某个 KEK 版本（历史文件仍可按原版本解密） */
    public Map<String, Object> disable(String tenantId, String sessionDeviceId, String kekId,
                                       Integer version) {
        LambdaQueryWrapper<SecClientKek> q = new LambdaQueryWrapper<SecClientKek>()
                .eq(SecClientKek::getTenantId, tenantId)
                .eq(SecClientKek::getDeviceId, sessionDeviceId)
                .eq(SecClientKek::getKekId, kekId)
                .eq(SecClientKek::getDelFlag, 0);
        if (version != null) q.eq(SecClientKek::getKekVersion, version);
        List<SecClientKek> rows = mapper.selectList(q);
        if (rows.isEmpty()) throw Errors.biz(Errors.FILE_NOT_FOUND, "KEK 元数据不存在");
        for (SecClientKek k : rows) {
            k.setStatus("DISABLED");
            k.setUpdateTime(LocalDateTime.now());
            mapper.updateById(k);
        }
        log.info("客户端 KEK 已停用: tenant={}, device={}, kekId={}, count={}",
                tenantId, sessionDeviceId, kekId, rows.size());
        return Map.of("kekId", kekId, "status", "DISABLED", "affected", rows.size());
    }

    private Map<String, Object> view(SecClientKek k) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kekId", k.getKekId());
        m.put("kekVersion", k.getKekVersion());
        m.put("deviceId", k.getDeviceId());
        m.put("algorithm", k.getAlgorithm());
        m.put("status", k.getStatus());
        m.put("rotatedFromVersion", k.getRotatedFromVersion());
        m.put("lastUsedAt", k.getLastUsedTime() == null ? null : k.getLastUsedTime().toString());
        m.put("createdAt", k.getCreateTime() == null ? null : k.getCreateTime().toString());
        m.put("remark", k.getRemark());
        // 绝不包含任何密钥材料
        return m;
    }

    private static String str(Map<?, ?> m, String k) {
        Object v = m.get(k);
        return v == null ? null : String.valueOf(v);
    }

    private static int intVal(Map<?, ?> m, String k, int def) {
        Object v = m.get(k);
        if (v == null) return def;
        try { return Integer.parseInt(String.valueOf(v)); } catch (Exception e) { return def; }
    }
}
