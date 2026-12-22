package com.mileworks.security.storage;

import com.mileworks.security.common.Errors;
import com.mileworks.security.config.SecurityProperties;
import io.minio.*;
import io.minio.messages.Item;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** MinIO S3 存储，只保存密文（security.storage.type=s3 时启用） */
@Slf4j
@Service
@ConditionalOnProperty(prefix = "security.storage", name = "type", havingValue = "s3")
public class MinioObjectStore implements ObjectStore {

    private final SecurityProperties props;
    private MinioClient client;
    /** bucket 是否已确认可用；不可用时每次操作重试探测，恢复后自动继续 */
    private volatile boolean ready;
    private volatile String lastError;

    public MinioObjectStore(SecurityProperties props) {
        this.props = props;
    }

    @PostConstruct
    public void init() {
        SecurityProperties.Storage s = props.getStorage();
        this.client = MinioClient.builder()
                .endpoint(s.getEndpoint())
                .credentials(s.getAccessKey(), s.getSecretKey())
                .build();
        try {
            ensureBucket();
        } catch (Exception e) {
            // 启动不阻塞：MinIO 未就绪时服务仍可提供状态页，上传请求会明确返回 503
            lastError = e.getClass().getSimpleName() + ": " + e.getMessage();
            log.warn("对象存储暂不可用，服务继续启动（上传将返回 503）: {}", lastError);
        }
    }

    private void ensureBucket() throws Exception {
        if (ready) return;
        synchronized (this) {
            if (ready) return;
            SecurityProperties.Storage s = props.getStorage();
            boolean found = client.bucketExists(BucketExistsArgs.builder().bucket(s.getBucket()).build());
            if (!found) {
                client.makeBucket(MakeBucketArgs.builder().bucket(s.getBucket()).build());
                log.info("已创建对象存储 bucket: {}", s.getBucket());
            }
            ready = true;
            lastError = null;
        }
    }

    /** 连接测试：真实访问 MinIO 并统计 bucket 使用量 */
    public Map<String, Object> probe() {
        Map<String, Object> m = new LinkedHashMap<>();
        SecurityProperties.Storage s = props.getStorage();
        m.put("endpoint", s.getEndpoint());
        m.put("bucket", s.getBucket());
        long started = System.currentTimeMillis();
        try {
            ensureBucket();
            long objects = 0;
            long bytes = 0;
            for (Result<Item> r : client.listObjects(ListObjectsArgs.builder()
                    .bucket(s.getBucket()).recursive(true).build())) {
                objects++;
                bytes += r.get().size();
            }
            m.put("reachable", true);
            m.put("bucketExists", true);
            m.put("objects", objects);
            m.put("bytes", bytes);
            m.put("lastError", null);
        } catch (Exception e) {
            ready = false;
            lastError = e.getClass().getSimpleName() + ": " + e.getMessage();
            m.put("reachable", false);
            m.put("bucketExists", false);
            m.put("objects", null);
            m.put("bytes", null);
            m.put("lastError", e.getClass().getSimpleName());
        }
        m.put("costMs", System.currentTimeMillis() - started);
        return m;
    }

    @Override
    public void put(String objectKey, InputStream in, long size) {
        try {
            ensureBucket();
            client.putObject(PutObjectArgs.builder()
                    .bucket(props.getStorage().getBucket())
                    .object(objectKey)
                    .stream(in, size, size > 5L * 1024 * 1024 ? 5L * 1024 * 1024 : -1)
                    .contentType("application/octet-stream")
                    .build());
        } catch (Exception e) {
            ready = false;
            lastError = e.getClass().getSimpleName() + ": " + e.getMessage();
            throw Errors.biz(Errors.DEPENDENCY_UNAVAILABLE, "对象存储写入失败（服务不可用）");
        }
    }

    @Override
    public InputStream get(String objectKey) {
        try {
            ensureBucket();
            return client.getObject(GetObjectArgs.builder()
                    .bucket(props.getStorage().getBucket())
                    .object(objectKey).build());
        } catch (io.minio.errors.ErrorResponseException e) {
            throw Errors.biz(Errors.FILE_NOT_FOUND, "密文对象不存在");
        } catch (Exception e) {
            ready = false;
            lastError = e.getClass().getSimpleName() + ": " + e.getMessage();
            throw Errors.biz(Errors.DEPENDENCY_UNAVAILABLE, "对象存储不可用，暂时无法读取密文");
        }
    }

    @Override
    public void delete(String objectKey) {
        try {
            ensureBucket();
            client.removeObject(RemoveObjectArgs.builder()
                    .bucket(props.getStorage().getBucket())
                    .object(objectKey).build());
        } catch (Exception e) {
            log.warn("删除密文对象失败: key={}, err={}", objectKey, e.getClass().getSimpleName());
        }
    }

    @Override
    public boolean exists(String objectKey) {
        try {
            ensureBucket();
            client.statObject(StatObjectArgs.builder()
                    .bucket(props.getStorage().getBucket())
                    .object(objectKey).build());
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public long size(String objectKey) {
        try {
            ensureBucket();
            return client.statObject(StatObjectArgs.builder()
                    .bucket(props.getStorage().getBucket())
                    .object(objectKey).build()).size();
        } catch (Exception e) {
            return -1;
        }
    }

    @Override
    public String backend() {
        return "s3:" + props.getStorage().getEndpoint() + "/" + props.getStorage().getBucket();
    }

    public String lastError() {
        return lastError;
    }

    /** 列出对象（测试与审计用） */
    public List<String> list(String prefix) {
        List<String> out = new ArrayList<>();
        try {
            ensureBucket();
            Iterable<Result<Item>> results = client.listObjects(ListObjectsArgs.builder()
                    .bucket(props.getStorage().getBucket()).prefix(prefix).recursive(true).build());
            for (Result<Item> r : results) out.add(r.get().objectName());
        } catch (Exception e) {
            log.warn("列出对象失败: {}", e.getClass().getSimpleName());
        }
        return out;
    }
}
