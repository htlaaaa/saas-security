import { useCallback, useEffect, useRef, useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import { Alert, Badge, Empty, Modal, PageHeader, ProgressBar, Spinner } from "../components/ui";
import { api, describeError, onTaskProgress } from "../services/api";
import { download, downloadCipher, exchange, listFiles, newTaskId } from "../services/file";
import {
  formatServerTime,
  formatSize,
  keyModeText,
  stageText,
} from "../services/format";
import type { FileRow, StateInfo, TaskProgress } from "../services/types";

interface PendingDecrypt {
  requestNo: string;
  outPath: string;
  fileName: string;
}

interface Props {
  state: StateInfo;
  onRefresh: () => void;
}

export default function Files({ state, onRefresh }: Props) {
  const [files, setFiles] = useState<FileRow[]>([]);
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [activeId, setActiveId] = useState("");
  const [task, setTask] = useState<TaskProgress | null>(null);
  const [pending, setPending] = useState<Record<string, PendingDecrypt>>({});
  const [detail, setDetail] = useState<Record<string, unknown> | null>(null);
  const [detailBusy, setDetailBusy] = useState(false);
  const taskRef = useRef("");

  const load = useCallback(async (q: string) => {
    setLoading(true);
    setError("");
    try {
      setFiles(await listFiles(q));
    } catch (e) {
      setError(describeError(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load("");
  }, [load]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    (async () => {
      unlisten = await onTaskProgress((p) => {
        if (p.taskId === taskRef.current) setTask(p);
      });
    })();
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  const startCipherDownload = async (f: FileRow) => {
    setError("");
    setNotice("");
    let out = "";
    try {
      out = (await save({ defaultPath: `${f.file_name}.trd1`, title: "保存密文（.trd1）" })) || "";
    } catch (e) {
      setError(describeError(e));
      return;
    }
    if (!out) return;
    setActiveId(f.file_id);
    try {
      const res = await downloadCipher(f.file_id, out);
      setNotice(`已导出密文：${res.out_path}（${res.size} 字节，需本机 KEK 才能解密）`);
      onRefresh();
    } catch (e) {
      setError(describeError(e));
    } finally {
      setActiveId("");
    }
  };

  const startDownload = async (f: FileRow) => {
    setError("");
    setNotice("");
    let out = "";
    try {
      out = (await save({ defaultPath: f.file_name, title: "保存解密后的文件" })) || "";
    } catch (e) {
      setError(describeError(e));
      return;
    }
    if (!out) return;
    const taskId = newTaskId();
    taskRef.current = taskId;
    setActiveId(f.file_id);
    setTask({ taskId, file: f.file_name, stage: "download", done: 0, total: 0 });
    try {
      const res = await download(taskId, f.file_id, out);
      if (res.status === "PENDING") {
        setPending((prev) => ({
          ...prev,
          [f.file_id]: { requestNo: res.request_no, outPath: out, fileName: f.file_name },
        }));
        setNotice(res.message);
      } else {
        const how = f.key_mode === "CLIENT_MANAGED" ? "已完成本地解密" : "已下载（服务端解密）";
        setNotice(
          `${how}：${res.out_path}（SHA-256 ${res.sha256_verified ? "校验通过" : "未校验"}，耗时 ${res.elapsed_ms} ms）`,
        );
        onRefresh();
      }
    } catch (e) {
      setError(describeError(e));
    } finally {
      setActiveId("");
      setTask(null);
    }
  };

  const continueDecrypt = async (f: FileRow) => {
    const p = pending[f.file_id];
    if (!p) return;
    setError("");
    setNotice("");
    const taskId = newTaskId();
    taskRef.current = taskId;
    setActiveId(f.file_id);
    setTask({ taskId, file: p.fileName, stage: "decrypt", done: 0, total: 0 });
    try {
      await exchange(taskId, f.file_id, p.requestNo, p.outPath);
      setPending((prev) => {
        const next = { ...prev };
        delete next[f.file_id];
        return next;
      });
      setNotice(`审批已通过并完成解密：${p.outPath}`);
      onRefresh();
    } catch (e) {
      setError(describeError(e));
    } finally {
      setActiveId("");
      setTask(null);
    }
  };

  const showDetail = async (f: FileRow) => {
    setDetailBusy(true);
    setError("");
    try {
      const data = await api.fileDetail(f.file_id);
      setDetail(data);
    } catch (e) {
      setError(describeError(e));
    } finally {
      setDetailBusy(false);
    }
  };

  return (
    <div className="page">
      <PageHeader
        title="我的文件"
        desc="文件列表以服务端数据为准；客户自管文件在本机 KEK 解密，平台托管文件由服务端解密"
        actions={
          <div className="row-actions">
            <input
              className="search"
              placeholder="搜索文件名或文件 ID"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void load(query);
              }}
            />
            <button className="btn ghost" type="button" onClick={() => void load(query)} disabled={loading}>
              搜索
            </button>
            <button className="btn ghost" type="button" onClick={() => void load("")} disabled={loading}>
              刷新
            </button>
          </div>
        }
      />

      {error ? <Alert tone="fail">{error}</Alert> : null}
      {notice ? <Alert tone="info">{notice}</Alert> : null}
      {task ? (
        <div className="task-bar">
          <span className="muted small">
            {task.file} · {stageText(task.stage)}
          </span>
          <ProgressBar done={task.done} total={task.total} />
        </div>
      ) : null}

      <section className="card">
        {loading ? (
          <Spinner text="加载文件列表" />
        ) : files.length === 0 ? (
          <Empty text="暂无文件，先在“文件加密”页面加密上传" />
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>文件名</th>
                <th>大小</th>
                <th>上传时间</th>
                <th>密钥模式</th>
                <th>状态</th>
                <th className="w280">操作</th>
              </tr>
            </thead>
            <tbody>
              {files.map((f) => {
                const pend = pending[f.file_id];
                const busy = activeId === f.file_id;
                return (
                  <tr key={f.file_id}>
                    <td className="ellipsis" title={f.file_id}>
                      {f.file_name}
                      <div className="muted mono small">{f.file_id}</div>
                    </td>
                    <td>{formatSize(f.plain_size)}</td>
                    <td className="mono small">{formatServerTime(f.created_at)}</td>
                    <td>
                      <Badge tone={f.key_mode === "CUSTOMER" ? "warn" : "info"}>
                        {keyModeText(f.key_mode)}
                      </Badge>
                    </td>
                    <td>
                      {pend ? (
                        <Badge tone="warn">等待审批</Badge>
                      ) : (
                        <Badge tone="ok">已加密</Badge>
                      )}
                    </td>
                    <td>
                      <div className="row-actions">
                        <button
                          className="btn ghost"
                          type="button"
                          disabled={busy}
                          onClick={() => void showDetail(f)}
                        >
                          详情
                        </button>
                        {f.key_mode === "CLIENT_MANAGED" ? (
                          <button
                            className="btn ghost"
                            type="button"
                            disabled={busy}
                            title="只导出密文，不在本机解密"
                            onClick={() => void startCipherDownload(f)}
                          >
                            下载密文
                          </button>
                        ) : null}
                        {pend ? (
                          <button
                            className="btn primary"
                            type="button"
                            disabled={busy}
                            onClick={() => void continueDecrypt(f)}
                          >
                            {busy ? "处理中…" : "继续解密"}
                          </button>
                        ) : (
                          <button
                            className="btn primary"
                            type="button"
                            disabled={busy}
                            onClick={() => void startDownload(f)}
                          >
                            {busy ? "处理中…" : "下载解密"}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </section>

      {pendingApprovals(pending) > 0 ? (
        <p className="muted small">
          当前有 {pendingApprovals(pending)} 个文件等待审批。审批期间客户端会保留密文缓存；审批通过后点击“继续解密”即可，无需重新下载。
          客户端重启后需重新发起申请。
        </p>
      ) : null}

      <p className="muted small">
        当前设备 {state.profile.device_name || "本机"}；解密授权只对当前登录设备生效。
      </p>

      {detailBusy ? <Spinner text="读取文件详情" /> : null}
      {detail ? (
        <Modal title="文件信息" onClose={() => setDetail(null)}>
          <dl className="kv dense">
            {Object.entries(detail).map(([k, v]) => (
              <div key={k}>
                <dt>{fieldText(k)}</dt>
                <dd className="mono small">{String(v ?? "-")}</dd>
              </div>
            ))}
          </dl>
        </Modal>
      ) : null}
    </div>
  );
}

function pendingApprovals(p: Record<string, PendingDecrypt>): number {
  return Object.keys(p).length;
}

function fieldText(key: string): string {
  const map: Record<string, string> = {
    fileId: "文件 ID",
    fileName: "文件名",
    mimeType: "类型",
    plainSize: "明文大小",
    cipherSize: "密文大小",
    plainSha256: "明文 SHA-256",
    algorithm: "算法",
    formatVersion: "格式版本",
    chunkSize: "分块大小",
    chunkCount: "分块数",
    projectId: "项目编号",
    securityLevel: "密级",
    keyVersion: "密钥版本",
    createdAt: "创建时间",
  };
  return map[key] || key;
}
