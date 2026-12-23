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
  onBusy: (value: boolean) => void;
  onRefresh: () => void;
}

export default function Files({ state, onRefresh, onBusy }: Props) {
  const [files, setFiles] = useState<FileRow[]>([]);
  const [mode, setMode] = useState("");
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [activeId, setActiveId] = useState("");
  const [task, setTask] = useState<TaskProgress | null>(null);
  const [pending, setPending] = useState<Record<string, PendingDecrypt>>({});
  const [detail, setDetail] = useState<Record<string, unknown> | null>(null);
  const [action, setAction] = useState<{ file: FileRow; kind: "share" | "request" }>();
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
      setNotice(`已导出密文：${res.out_path}（${res.size} 字节，需原密钥设备解密）`);
      onRefresh();
    } catch (e) {
      setError(describeError(e));
    } finally {
      setActiveId("");
    }
  };

  const changeSharing = async (file: FileRow) => {
    setAction(undefined);
    setError("");
    setNotice("");
    setActiveId(file.file_id);
    try {
      await api.setSharing(file.file_id, !file.tenant_shared);
      setNotice(file.tenant_shared ? "已停止企业共享，单独授权保持不变" : "已向本企业的正式成员共享");
      await load(query);
    } catch (e) {
      setError(describeError(e));
    } finally {
      setActiveId("");
    }
  };

  const startDownload = async (f: FileRow, requestApproval = false) => {
    setAction(undefined);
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
    onBusy(true);
    setTask({ taskId, file: f.file_name, stage: requestApproval ? "approval" : "download", done: 0, total: 0 });
    try {
      const res = await download(taskId, f.file_id, out, requestApproval);
      if (res.status === "PENDING") {
        setPending((prev) => ({
          ...prev,
          [f.file_id]: { requestNo: res.request_no, outPath: out, fileName: f.file_name },
        }));
        setNotice(res.message);
      } else {
        const how = requestApproval ? "客户已批准，下载完成" : f.key_mode === "CLIENT_MANAGED" ? "已完成本地解密" : "已下载（服务端解密）";
        setNotice(
          `${how}：${res.out_path}（SHA-256 ${res.sha256_verified ? "校验通过" : "未校验"}，耗时 ${res.elapsed_ms} ms）`,
        );
        onRefresh();
      }
    } catch (e) {
      setError(describeError(e));
    } finally {
      onBusy(false);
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

  const visible = files.filter(f => !mode || f.key_mode === mode);
  return (
    <div className="page">
      <PageHeader
        title="我的文件"
        desc="默认显示本企业可访问的文件。历史文件保留原有权限。"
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
            <button className="btn ghost" type="button" onClick={() => void load(query)} disabled={loading}>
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
        <div className="card-head">
          <div className="segments">
            {[["", "全部"], ["SHARED_KEK", "团队密钥"], ["CLIENT_MANAGED", "客户自管"], ["SERVER_MANAGED", "平台托管"]].map(([key, label]) => (
              <button key={key} aria-pressed={mode === key} onClick={() => setMode(key)}>{label}</button>
            ))}
          </div>
          <span className="small muted">当前列表 {visible.length} 个 · 最多加载 200 个</span>
          {(query || mode) && <button className="btn link" onClick={() => { setMode(""); setQuery(""); void load(""); }}>清除筛选</button>}
        </div>
        {loading ? (
          <Spinner text="加载文件列表" />
        ) : visible.length === 0 ? (
          <Empty text={mode || query ? "没有匹配的文件，请调整筛选条件" : "暂无文件，可在文件加密页面上传"} />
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
              {visible.map((f) => {
                const otherDevice = f.key_mode === "CLIENT_MANAGED" && f.local_key_owner === false;
                const pend = pending[f.file_id];
                const busy = activeId === f.file_id;
                return (
                  <tr key={f.file_id}>
                    <td className="ellipsis" title={f.file_id}>
                      {f.file_name}
                      <div className="small muted">{f.tenant_shared ? "企业共享" : "按单独授权访问"}</div>
                      {f.uploaded_by_me && <button className="btn link" disabled={!!activeId}
                        onClick={() => setAction({ file: f, kind: "share" })}>
                        {f.tenant_shared ? "停止共享" : "共享给企业"}
                      </button>}
                    </td>
                    <td>{formatSize(f.plain_size)}</td>
                    <td className="mono small">{formatServerTime(f.created_at)}</td>
                    <td>
                      <Badge tone={f.key_mode === "CLIENT_MANAGED" || f.key_mode === "SHARED_KEK" ? "ok" : "info"}>
                        {keyModeText(f.key_mode)}
                      </Badge>
                    </td>
                    <td>
                      {otherDevice ? <Badge tone="warn">需批准</Badge> : pend ? (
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
                          disabled={!!activeId}
                          onClick={() => void showDetail(f)}
                        >
                          详情
                        </button>
                        {(f.key_mode === "CLIENT_MANAGED" || f.key_mode === "SHARED_KEK") && !otherDevice ? (
                          <button
                            className="btn ghost"
                            type="button"
                            disabled={!!activeId}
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
                            disabled={!!activeId}
                            onClick={() => void continueDecrypt(f)}
                          >
                            {busy ? "处理中…" : "继续解密"}
                          </button>
                        ) : (
                          <button
                            className="btn primary"
                            type="button"
                            disabled={!!activeId}
                            onClick={() => otherDevice ? setAction({ file: f, kind: "request" }) : void startDownload(f)}
                          >
                            {busy ? "处理中…" : otherDevice ? "申请下载" : "下载明文"}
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
        当前设备 {state.profile.device_name || "本机"}。
        {visible.some(f => f.key_mode === "CLIENT_MANAGED") && "部分历史文件仍需原设备批准。"}
      </p>

      {action && <Modal title={action.kind === "request" ? "申请下载明文" : action.file.tenant_shared ? "停止企业共享" : "共享给企业"}
        onClose={() => setAction(undefined)}
        footer={<>
          <button className="btn ghost" onClick={() => setAction(undefined)}>取消</button>
          <button className="btn primary" onClick={() => action.kind === "request"
            ? void startDownload(action.file, true) : void changeSharing(action.file)}>
            {action.kind === "request" ? "选择保存位置并申请" : action.file.tenant_shared ? "停止共享" : "确认共享"}
          </button>
        </>}>
        <strong>{action.file.file_name}</strong>
        <p className="mt12">{action.kind === "request"
          ? "客户批准后，平台将解密这份文件并把明文保存到你选择的位置。拒绝、离线或超时都不会下载。"
          : action.file.tenant_shared
            ? "企业成员不再通过共享访问此文件。单独授权和已经下载的副本不受影响。"
            : "当前及以后加入本企业的正式成员均可看到此文件。" + (action.file.key_mode === "CLIENT_MANAGED"
              ? "其他设备仍需原电脑批准。" : action.file.key_mode === "SHARED_KEK" ? "仅持有对应团队密钥包的成员能解密。" : "成员可直接下载明文。")}</p>
      </Modal>}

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
