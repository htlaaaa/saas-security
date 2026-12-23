package com.mileworks.security.service;

import com.mileworks.security.common.Errors;
import com.mileworks.security.common.Ids;
import com.mileworks.security.config.SecurityProperties;
import com.mileworks.security.entity.SecFile;
import com.mileworks.security.service.SessionService.Session;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** 单次管理台下载。只暂存待处理请求，不将明文存入数据库或对象存储。 */
@Service
public class TeamDeliveryService {
    private record Pending(String id, SecFile file, String actor, long expires, CompletableFuture<byte[]> result) {}
    public record Request(String id, String fileId, String fileName, String actor, long expires) {}

    private final ConcurrentHashMap<String, Pending> pending = new ConcurrentHashMap<>();
    private final JdbcTemplate jdbc;
    private final FileService files;
    private final SharedKeyService keys;
    private final SecurityProperties props;
    private final SessionService sessions;

    public TeamDeliveryService(JdbcTemplate jdbc, FileService files, SharedKeyService keys,
                               SecurityProperties props, SessionService sessions) {
        this.jdbc = jdbc;
        this.files = files;
        this.keys = keys;
        this.props = props;
        this.sessions = sessions;
    }

    public byte[] request(SecFile file, String actor) {
        long ttl = props.getClient().getAuthRequestTtlSeconds();
        Pending item = new Pending(Ids.randomHex(24), file, actor,
                System.currentTimeMillis() + ttl * 1000, new CompletableFuture<>());
        pending.put(item.id(), item);
        try {
            byte[] data = item.result().get(ttl, TimeUnit.SECONDS);
            if (data == null) throw Errors.biz(Errors.AUTH_REJECTED, "企业管理员已拒绝本次下载");
            return data;
        } catch (TimeoutException e) {
            throw Errors.biz(Errors.AUTH_TIMEOUT, "等待企业管理员确认超时，请确认管理员客户端在线");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw Errors.biz(Errors.CONFLICT, "请求已中断");
        } catch (ExecutionException e) {
            throw Errors.biz(Errors.CONFLICT, "文件交付失败");
        } finally {
            pending.remove(item.id(), item);
            item.result().cancel(false);
        }
    }

    private boolean eligible(Pending item, Session s) {
        if (item == null || item.expires() <= System.currentTimeMillis() || item.result().isDone()
                || !s.tenantId().equals(item.file().getTenantId())) return false;
        boolean admin = Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM sec_user WHERE tenant_id=? AND id=? AND role='ADMIN'
                               AND status='ACTIVE' AND del_flag=0)
                """, Boolean.class, s.tenantId(), s.userId()));
        if (!admin) return false;
        try {
            SecFile f = files.requireClientRead(s.tenantId(), item.file().getFileId(), s.userId(), true);
            if (!TenantService.SHARED_KEK.equals(f.getKeyMode()) || !item.file().getId().equals(f.getId())) return false;
            keys.requireActiveEnvelope(s.tenantId(), s.userId(), s.deviceId(), f.getSharedKekId(), f.getSharedKekVersion());
            return true;
        } catch (Errors.BizException e) {
            return false;
        }
    }

    public List<Request> list(Session s) {
        return pending.values().stream().filter(p -> eligible(p, s))
                .map(p -> new Request(p.id(), p.file().getFileId(), p.file().getFileName(), p.actor(), p.expires()))
                .toList();
    }

    public void decide(Session s, String id, String fileId, boolean approve, InputStream body) throws IOException {
        Pending item = pending.get(id);
        if (!eligible(item, s) || !item.file().getFileId().equals(fileId)) {
            throw Errors.biz(Errors.NO_PERMISSION, "申请已结束或当前设备无权处理");
        }
        byte[] data = null;
        if (approve) {
            long size = item.file().getPlainSize();
            if (size < 0 || size >= Integer.MAX_VALUE) throw Errors.biz(Errors.TOO_LARGE, "文件超过单次交付限制");
            data = body.readNBytes((int) size + 1);
            if (data.length != size) throw Errors.biz(Errors.BAD_REQUEST, "文件大小不一致");
        }
        Session current = sessions.require(s.token());
        if (!eligible(item, current) || !item.result().complete(data)) {
            throw Errors.biz(Errors.CONFLICT, "该申请已结束或权限已变化");
        }
    }
}
