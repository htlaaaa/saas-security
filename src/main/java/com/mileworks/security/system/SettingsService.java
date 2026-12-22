package com.mileworks.security.system;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.mileworks.security.common.Errors;
import com.mileworks.security.common.Ids;
import com.mileworks.security.config.SecurityProperties;
import com.mileworks.security.entity.SecSetting;
import com.mileworks.security.mapper.SecSettingMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 平台运行设置：平台名称、上传大小限制、允许的文件类型、临时目录、临时文件清理策略。
 *
 * <p>设置保存在 {@code sec_setting} 键值表，上传限制与文件类型校验由服务端真实执行，
 * 不是前端约束。存储目录属于部署配置（环境变量），页面只读展示。</p>
 */
@Slf4j
@Service
public class SettingsService {

    public static final String PLATFORM_NAME = "platformName";
    public static final String MAX_UPLOAD_MB = "maxUploadMb";
    public static final String ALLOWED_EXTENSIONS = "allowedExtensions";
    public static final String TEMP_DIR = "tempDir";
    public static final String TEMP_CLEANUP_HOURS = "tempCleanupHours";

    private static final Map<String, String> DEFAULTS = new LinkedHashMap<>();

    static {
        DEFAULTS.put(PLATFORM_NAME, "File Security Platform");
        DEFAULTS.put(MAX_UPLOAD_MB, "200");
        DEFAULTS.put(ALLOWED_EXTENSIONS, "");
        DEFAULTS.put(TEMP_DIR, "");
        DEFAULTS.put(TEMP_CLEANUP_HOURS, "24");
    }

    private final SecSettingMapper mapper;
    private final SecurityProperties props;

    public SettingsService(SecSettingMapper mapper, SecurityProperties props) {
        this.mapper = mapper;
        this.props = props;
    }

    /** 当前生效值（未设置时取默认值） */
    public Map<String, String> values() {
        Map<String, String> out = new LinkedHashMap<>(DEFAULTS);
        for (SecSetting s : mapper.selectList(new LambdaQueryWrapper<SecSetting>())) {
            if (s.getSKey() != null && out.containsKey(s.getSKey()) && s.getSValue() != null) {
                out.put(s.getSKey(), s.getSValue());
            }
        }
        return out;
    }

    /** 设置页视图：可编辑项 + 只读的部署信息 */
    public Map<String, Object> view() {
        Map<String, String> v = values();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("platformName", v.get(PLATFORM_NAME));
        out.put("maxUploadMb", parseInt(v.get(MAX_UPLOAD_MB), 200));
        out.put("allowedExtensions", extensionList(v.get(ALLOWED_EXTENSIONS)));
        out.put("tempDir", v.get(TEMP_DIR));
        out.put("effectiveTempDir", effectiveTempDir().toString());
        out.put("tempCleanupHours", parseInt(v.get(TEMP_CLEANUP_HOURS), 24));
        out.put("storageType", props.getStorage().getType());
        out.put("storageRoot", props.getStorage().getRoot());
        out.put("readonlyNote", "文件存储目录由部署配置（SEC_STORAGE_ROOT）决定，页面不提供在线修改，避免密文迁移风险");
        return out;
    }

    /**
     * 更新设置。只接受白名单键，逐项校验；失败即整体回滚。
     */
    @Transactional
    public Map<String, Object> update(Map<String, ?> patch, String operator) {
        if (patch == null || patch.isEmpty()) {
            throw Errors.biz(Errors.BAD_REQUEST, "没有需要更新的设置项");
        }
        for (Map.Entry<String, ?> e : patch.entrySet()) {
            String key = e.getKey();
            if (!DEFAULTS.containsKey(key)) {
                throw Errors.biz(Errors.BAD_REQUEST, "不支持的设置项：" + key);
            }
            String value = normalize(key, e.getValue() == null ? "" : String.valueOf(e.getValue()));
            upsert(key, value, operator);
        }
        log.info("平台设置已更新: keys={}, operator={}", patch.keySet(), operator);
        return view();
    }

    private String normalize(String key, String raw) {
        String v = raw == null ? "" : raw.trim();
        switch (key) {
            case PLATFORM_NAME -> {
                if (v.isEmpty() || v.length() > 60) {
                    throw Errors.biz(Errors.BAD_REQUEST, "平台名称长度必须为 1-60 个字符");
                }
                return v;
            }
            case MAX_UPLOAD_MB -> {
                int mb = parseInt(v, -1);
                if (mb < 1 || mb > 10240) {
                    throw Errors.biz(Errors.BAD_REQUEST, "单文件上传大小限制必须为 1-10240 MB");
                }
                return String.valueOf(mb);
            }
            case ALLOWED_EXTENSIONS -> {
                List<String> list = parseExtensions(v);
                return String.join(",", list);
            }
            case TEMP_DIR -> {
                if (v.isEmpty()) return "";
                Path p = Paths.get(v);
                try {
                    Files.createDirectories(p);
                } catch (IOException e) {
                    throw Errors.biz(Errors.BAD_REQUEST, "临时目录不可创建：" + e.getClass().getSimpleName());
                }
                if (!Files.isDirectory(p) || !Files.isWritable(p)) {
                    throw Errors.biz(Errors.BAD_REQUEST, "临时目录不可写：" + v);
                }
                return p.toAbsolutePath().normalize().toString();
            }
            case TEMP_CLEANUP_HOURS -> {
                int h = parseInt(v, -1);
                if (h < 0 || h > 8760) {
                    throw Errors.biz(Errors.BAD_REQUEST, "临时文件清理周期必须为 0-8760 小时（0 表示关闭）");
                }
                return String.valueOf(h);
            }
            default -> throw Errors.biz(Errors.BAD_REQUEST, "不支持的设置项：" + key);
        }
    }

    private void upsert(String key, String value, String operator) {
        SecSetting existing = mapper.selectOne(new LambdaQueryWrapper<SecSetting>()
                .eq(SecSetting::getSKey, key));
        if (existing == null) {
            SecSetting s = new SecSetting();
            s.setId(Ids.next("set"));
            s.setSKey(key);
            s.setSValue(value);
            s.setCreateBy(operator);
            s.setCreateTime(LocalDateTime.now());
            s.setUpdateBy(operator);
            s.setUpdateTime(LocalDateTime.now());
            mapper.insert(s);
            return;
        }
        existing.setSValue(value);
        existing.setUpdateBy(operator);
        existing.setUpdateTime(LocalDateTime.now());
        mapper.updateById(existing);
    }

    // ==================== 真实生效的读取入口 ====================

    public String platformName() {
        return values().get(PLATFORM_NAME);
    }

    public int maxUploadMb() {
        return parseInt(values().get(MAX_UPLOAD_MB), 200);
    }

    public long maxUploadBytes() {
        return maxUploadMb() * 1024L * 1024L;
    }

    /** 允许的扩展名（小写、含点）；空列表表示不限制 */
    public List<String> allowedExtensions() {
        return extensionList(values().get(ALLOWED_EXTENSIONS));
    }

    /** 临时文件目录；未配置时使用 JVM 临时目录 */
    public Path effectiveTempDir() {
        String configured = values().get(TEMP_DIR);
        if (configured != null && !configured.isBlank()) {
            Path p = Paths.get(configured);
            try {
                Files.createDirectories(p);
            } catch (IOException e) {
                log.warn("临时目录不可用，回退到系统临时目录: {}", configured);
                return Paths.get(System.getProperty("java.io.tmpdir"));
            }
            return p;
        }
        return Paths.get(System.getProperty("java.io.tmpdir"));
    }

    public int tempCleanupHours() {
        return parseInt(values().get(TEMP_CLEANUP_HOURS), 24);
    }

    // ==================== 内部 ====================

    private static List<String> extensionList(String raw) {
        if (raw == null || raw.isBlank()) return List.of();
        List<String> out = new ArrayList<>();
        for (String s : raw.split(",")) {
            String e = s.trim().toLowerCase();
            if (e.isEmpty()) continue;
            if (!e.startsWith(".")) e = "." + e;
            out.add(e);
        }
        return out;
    }

    private static List<String> parseExtensions(String raw) {
        List<String> out = new ArrayList<>();
        for (String s : raw.split("[,;\\s]+")) {
            String e = s.trim().toLowerCase();
            if (e.isEmpty()) continue;
            if (e.startsWith(".")) e = e.substring(1);
            if (!e.matches("[a-z0-9]{1,16}")) {
                throw Errors.biz(Errors.BAD_REQUEST, "文件类型只允许字母或数字扩展名：" + s.trim());
            }
            String withDot = "." + e;
            if (!out.contains(withDot)) out.add(withDot);
        }
        return out;
    }

    private static int parseInt(String s, int def) {
        try {
            return Integer.parseInt(s == null ? "" : s.trim());
        } catch (Exception e) {
            return def;
        }
    }

    /** 供其他组件读取的扩展名判断 */
    public boolean extensionAllowed(String fileName) {
        List<String> allowed = allowedExtensions();
        if (allowed.isEmpty()) return true;
        String name = fileName == null ? "" : fileName.toLowerCase();
        return allowed.stream().anyMatch(name::endsWith);
    }

    /** 用于前端提示 */
    public String allowedExtensionsText() {
        List<String> list = allowedExtensions();
        return list.isEmpty() ? "不限" : String.join(" ", list);
    }

    public static List<String> knownKeys() {
        return List.copyOf(DEFAULTS.keySet());
    }
}
