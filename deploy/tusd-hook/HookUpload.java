package com.mileworks.tusdhook;
import java.net.*;
import java.net.http.*;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;

/** tusd post-finish 钩子调用 Security Server 加密的轻量上传工具（依赖仅 JDK 17） */
public class HookUpload {
    public static void main(String[] args) throws Exception {
        String url = env("PLMSEC_ENCRYPT_URL", "http://security-server:18090/api/v1/files/upload");
        String token = env("PLMSEC_HOOK_TOKEN", "");
        String tenant = env("PLMSEC_TENANT", "default");
        String filePath = args[0];
        String fileId = args[1];
        String fileName = args.length > 2 ? args[2] : fileId;

        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
            .timeout(Duration.ofMinutes(10))
            .header("Authorization", "Bearer " + token)
            .header("X-Tenant-Id", tenant)
            .header("X-File-Id", fileId)
            .header("X-File-Name", fileName)
            .header("Content-Type", "application/octet-stream")
            .POST(HttpRequest.BodyPublishers.ofFile(Paths.get(filePath)))
            .build();
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
        HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString());
        int status = resp.statusCode();
        System.out.println("encrypt HTTP " + status);
        if (status / 100 != 2) {
            // 只打印响应体前 200 字符，且脱敏（防止密钥材料进 tusd 日志）
            String body = resp.body() == null ? "" : resp.body();
            System.err.println(body.substring(0, Math.min(200, body.length()))
                .replaceAll("vault:v\\d+:[A-Za-z0-9+/=]+", "[REDACTED]"));
            System.exit(1);
        }
    }
    static String env(String k, String d) { String v = System.getenv(k); return v == null || v.isBlank() ? d : v; }
}
