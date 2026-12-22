# tusd 上传链路接入加密

## 问题

现有 PLM 的 `/plm/files` 就是 tusd 的 base-path。如果只在安全服务里实现加密 API，而 tusd 仍然把明文直写 MinIO 的 `plm-backend` bucket，那么"正式存储对象是密文"这条验收就不会成立。

## 方案

在 tusd 的 `post-finish` 钩子上接入 Security Server：

```
浏览器 ──tus协议──> tusd（临时明文） ──post-finish──> Security Server 加密
                                                      │
                                                      ├─ MinIO plm-security bucket（TRD1 密文）
                                                      └─ PostgreSQL 元数据 + wrappedDek
                         加密成功后 ──删除 tusd 临时明文
```

**关键点**：
1. tusd 的临时目录只放上传中的明文，生命周期由钩子控制；
2. 只有加密成功后才删除明文；加密失败保留明文供 tusd 重试；
3. 正式存储对象（plm-security bucket）永远是 TRD1 密文；
4. PLM 的 `plm-backend` bucket 不再接收新文件（切换期需双读兼容，属阶段四 PLM 集成）。

## 部署

```bash
docker build -t plmsec-tusd:latest deploy/tusd-hook
docker run -d --name plmsec-tusd \
  -p 1090:1080 \
  -e PLMSEC_ENCRYPT_URL=http://security-server:18090/api/v1/files/upload \
  -e PLMSEC_HOOK_TOKEN=<服务间token> \
  -e PLMSEC_TENANT=t-001 \
  --network plmsec-net \
  plmsec-tusd:latest
```

## 上传链路验收（必须从对象存储直接验证）

```bash
# 1. tus 协议上传明文 PDF
curl -X POST http://localhost:1090/plm/files/ \
  -H 'Tus-Resumable: 1.0.0' -H 'Upload-Length: 6640' \
  -H 'Upload-Metadata: fileId <base64>,tenantId <base64>'
curl -X PATCH http://localhost:1090/plm/files/<uploadId> \
  -H 'Tus-Resumable: 1.0.0' -H 'Content-Type: application/offset+octet-stream' \
  --data-binary @test.pdf

# 2. 直接从对象存储读取正式对象（不经过服务端接口）
mc cat svc/plm-security-test/t-001/2026/12/14/<fileId>.trd1 > /tmp/obj.trd1
head -c 4 /tmp/obj.trd1          # 应为 TRD1
grep -a -c '%PDF-' /tmp/obj.trd1 # 应为 0

# 3. 确认 tusd 临时明文已清理
ls /srv/tusd-data/<uploadId>     # 应不存在
```

## 大文件与断点续传

- tusd 原生支持 `creation-defer-length`、`concatenation`、断点续传；钩子只在 `post-finish` 触发一次；
- 大文件流式加密由 Security Server 的有界缓冲处理，内存占用与文件大小无关；
- 加密失败时 tusd 保留临时文件，客户端可重试 PATCH 续传；
- 服务重启后未完成的 tus 上传由 tusd 自身恢复，Security Server 不保存明文状态。

## 未覆盖

- `pre-create` 阶段把 `tenantId` / `projectId` 写入 `Upload-Metadata` 需要前端配合（阶段四 PLM 集成）；
- 本阶段钩子用环境变量兜底 `PLMSEC_TENANT`，仅用于验证。
