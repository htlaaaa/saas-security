package com.mileworks.security.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/** 全部连接配置由环境变量注入，禁止硬编码 */
@Data
@Component
@ConfigurationProperties(prefix = "security")
public class SecurityProperties {
    private Storage storage = new Storage();
    private Kms kms = new Kms();
    private Auth auth = new Auth();
    private Workspace workspace = new Workspace();
    private Console console = new Console();
    private Client client = new Client();

    @Data
    public static class Client {
        /** 反向授权申请有效期（秒）：超时即失效，不允许事后补批 */
        private long authRequestTtlSeconds = 120;
        /** 心跳超时（秒）：超过该时间未收到心跳视为离线 */
        private long heartbeatTimeoutSeconds = 60;
        /** 心跳巡检间隔（秒） */
        private long heartbeatSweepSeconds = 15;
    }

    @Data
    public static class Storage {
        /** local = 本地磁盘密文存储；s3 = MinIO/S3 */
        private String type = "local";
        /** 本地存储根目录（仅 type=local 生效） */
        private String root = "./data/cipher";
        private String endpoint;
        private String accessKey;
        private String secretKey;
        private String bucket;
    }

    @Data
    public static class Console {
        /** 控制台会话有效期（分钟） */
        private long sessionTtlMinutes = 480;
        /** 控制台管理员账号 */
        private String adminUsername = "admin";
        /** 控制台管理员口令；为空时回退到开发默认口令并打印告警 */
        private String adminPassword;
    }

    @Data
    public static class Kms {
        private String address;
        private String mount = "transit";
        private String keyPrefix = "plm-kek";
        private String devToken;
        private String roleId;
        private String secretId;
    }

    @Data
    public static class Auth {
        /** 仅 dev profile 为 true，生产禁用 */
        private boolean devMode = false;
        private long sessionTtlMinutes = 120;
        private long grantTtlSeconds = 60;
        private long timestampWindowSeconds = 300;
        private String hookToken;
    }

    @Data
    public static class Workspace {
        private String root = "./data/workspace";
        private long ttlMinutes = 30;
    }
}
