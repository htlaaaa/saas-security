import { useCallback, useEffect, useRef, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { Alert, Badge, Empty, PageHeader, ProgressBar } from "../components/ui";
import type { PageKey } from "../components/Sidebar";
import { api, describeError, onTaskProgress } from "../services/api";
import { newTaskId, summarize, upload } from "../services/file";
import { formatSize, stageText } from "../services/format";
import type { StateInfo } from "../services/types";

type ItemStatus = "ready" | "running" | "ok" | "fail";

interface Item {
  path: string;
  name: string;
  size: number;
  status: ItemStatus;
  stage: string;
  done: number;
  total: number;
  message: string;
  fileId: string;
}

interface Props {
  state: StateInfo;
  onNavigate: (p: PageKey) => void;
  onRefresh: () => void;
}

export default function Encrypt({ state, onNavigate, onRefresh }: Props) {
  const [items, setItems] = useState<Item[]>([]);
  const [project, setProject] = useState("P-DEFAULT");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [summary, setSummary] = useState("");
  const [dragging, setDragging] = useState(false);
  const [retryBusy, setRetryBusy] = useState("");
  // 密钥模式由租户决定，客户端只读展示，单次上传不可切换
  const tenantMode = state.tenant_mode || state.key_mode;
  const selfManaged = tenantMode === "CLIENT_MANAGED";
  const taskRef = useRef("");
  const pending = state.pending_uploads;

  const addPaths = useCallback(async (paths: string[]) => {
    const list: Item[] = [];
    for (const path of paths) {
      try {
        const s = await api.fileStat(path);
        list.push({
          path,
          name: s.name || path,
          size: s.size,
          status: "ready",
          stage: "",
          done: 0,
          total: 0,
          message: "",
          fileId: "",
        });
      } catch (e) {
        list.push({
          path,
          name: path.split(/[\\/]/).pop() || path,
          size: 0,
          status: "fail",
          stage: "",
          done: 0,
          total: 0,
          message: describeError(e),
          fileId: "",
        });
      }
    }
    setItems((prev) => {
      const known = new Set(prev.map((p) => p.path));
      return [...prev, ...list.filter((i) => !known.has(i.path))];
    });
    setSummary("");
    setError("");
  }, []);

  // 原生拖拽：Tauri 窗口收到的文件路径
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    (async () => {
      try {
        const { getCurrentWebview } = await import("@tauri-apps/api/webview");
        unlisten = await getCurrentWebview().onDragDropEvent((event) => {
          const payload = event.payload;
          if (payload.type === "enter" || payload.type === "over") setDragging(true);
          if (payload.type === "leave") setDragging(false);
          if (payload.type === "drop") {
            setDragging(false);
            void addPaths(payload.paths);
          }
        });
      } catch {
        // 旧版本不支持原生拖拽事件时，仍可通过“选择文件”添加
      }
    })();
    return () => {
      if (unlisten) unlisten();
    };
  }, [addPaths]);

  // 进度事件：只按当前任务与文件名匹配
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    (async () => {
      unlisten = await onTaskProgress((p) => {
        if (p.taskId !== taskRef.current) return;
        setItems((prev) =>
          prev.map((it) =>
            it.name === p.file
              ? { ...it, stage: p.stage, done: p.done, total: p.total }
              : it,
          ),
        );
      });
    })();
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  const pick = async () => {
    try {
      const picked = await open({ multiple: true, title: "选择要加密的文件" });
      if (!picked) return;
      const paths = Array.isArray(picked) ? picked : [picked];
      await addPaths(paths);
    } catch (e) {
      setError(describeError(e));
    }
  };

  const start = async () => {
    const ready = items.filter((i) => i.status === "ready" || i.status === "fail");
    if (ready.length === 0) {
      setError("请先选择要加密的文件");
      return;
    }
    setError("");
    setSummary("");
    setBusy(true);
    const taskId = newTaskId();
    taskRef.current = taskId;
    setItems((prev) =>
      prev.map((i) =>
        ready.some((r) => r.path === i.path)
          ? { ...i, status: "running", stage: "hash", done: 0, total: 0, message: "" }
          : i,
      ),
    );
    try {
      const res = await upload(
        taskId,
        ready.map((r) => r.path),
        project,
      );
      setItems((prev) =>
        prev.map((it) => {
          const r = res.results.find((x) => x.path === it.path);
          if (!r) return it;
          if (r.ok && r.outcome) {
            return {
              ...it,
              status: "ok",
              stage: "",
              done: it.size,
              total: it.size,
              fileId: r.outcome.file_id,
              size: r.outcome.plain_size,
              message: `已上传 · ${
                r.outcome.key_mode === "CLIENT_MANAGED" ? "客户端托管" : "服务端托管"
              }`,
            };
          }
          return {
            ...it,
            status: "fail",
            stage: "",
            message: r.error || "上传失败",
          };
        }),
      );
      const s = summarize(res.results);
      setSummary(
        `本次完成 ${s.ok} 个，失败 ${s.failed} 个${s.failed > 0 ? "（失败文件可点击“重试上传”复用同一密文）" : ""}`,
      );
      onRefresh();
    } catch (e) {
      setError(describeError(e));
      setItems((prev) =>
        prev.map((i) => (i.status === "running" ? { ...i, status: "fail", message: "任务中断" } : i)),
      );
    } finally {
      setBusy(false);
    }
  };

  const retry = async (fileId: string) => {
    setRetryBusy(fileId);
    setError("");
    try {
      const taskId = newTaskId();
      taskRef.current = taskId;
      const outcome = await api.retryUpload(taskId, fileId);
      setSummary(`重试成功：${outcome.file_id}（${formatSize(outcome.plain_size)}）`);
      onRefresh();
    } catch (e) {
      setError(describeError(e));
    } finally {
      setRetryBusy("");
    }
  };

  const clearDone = () => setItems((prev) => prev.filter((i) => i.status !== "ok"));

  return (
    <div className="page">
      <PageHeader
        title="文件加密"
        desc="客户端上传的文件在本机用 AES-256-GCM 加密后再上传；平台不持有本机 KEK，服务端要明文必须请求本客户端授权"
        actions={
          <>
            <label className="inline-field">
              <span>密钥模式</span>
              <Badge tone={selfManaged ? "warn" : "info"}>
                {selfManaged ? "客户端自管（本机 KEK）" : "平台托管"}
              </Badge>
            </label>
            <label className="inline-field">
              <span>项目编号</span>
              <input
                value={project}
                onChange={(e) => setProject(e.target.value)}
                placeholder="P-DEFAULT"
                className="w180"
              />
            </label>
          </>
        }
      />

      {error ? <Alert tone="fail">{error}</Alert> : null}
      {summary ? <Alert tone="ok">{summary}</Alert> : null}

      <section
        className={`dropzone${dragging ? " dragging" : ""}`}
        onClick={() => {
          if (!busy) void pick();
        }}
      >
        <div className="dropzone-icon">⊕</div>
        <p>
          <strong>拖拽文件到此处</strong> 或 <span className="link-text">点击选择文件</span>
        </p>
        <p className="muted small">
          支持多选；每个文件独立 DEK，明文不会写入临时目录
          {selfManaged ? "" : "（由服务端完成加密）"}
        </p>
      </section>

      <section className="card">
        <div className="card-head">
          <h2 className="card-title">
            待加密文件 <span className="muted small">（{items.length}）</span>
          </h2>
          <div className="row-actions">
            <button className="btn ghost" type="button" onClick={clearDone} disabled={busy}>
              清空已完成
            </button>
            <button className="btn primary" type="button" onClick={start} disabled={busy || items.length === 0}>
              {busy ? "加密上传中…" : "开始加密并上传"}
            </button>
          </div>
        </div>

        {items.length === 0 ? (
          <Empty text="还没有选择文件" />
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>文件名</th>
                <th>大小</th>
                <th>状态</th>
                <th className="w260">进度</th>
              </tr>
            </thead>
            <tbody>
              {items.map((it) => (
                <tr key={it.path}>
                  <td className="ellipsis" title={it.path}>
                    {it.name}
                    {it.fileId ? <div className="muted mono small">{it.fileId}</div> : null}
                  </td>
                  <td>{it.size ? formatSize(it.size) : "-"}</td>
                  <td>
                    {it.status === "ready" ? (
                      <Badge tone="info">待加密</Badge>
                    ) : it.status === "running" ? (
                      <Badge tone="warn">处理中</Badge>
                    ) : it.status === "ok" ? (
                      <Badge tone="ok">已加密上传</Badge>
                    ) : (
                      <Badge tone="fail">失败</Badge>
                    )}
                    {it.message ? <div className="muted small">{it.message}</div> : null}
                  </td>
                  <td>
                    {it.status === "running" ? (
                      <ProgressBar done={it.done} total={it.total} label={stageText(it.stage)} />
                    ) : it.status === "ok" ? (
                      <span className="muted small">完成</span>
                    ) : (
                      <span className="muted small">-</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {pending.length > 0 ? (
        <section className="card">
          <div className="card-head">
            <h2 className="card-title">待重试上传（{pending.length}）</h2>
            <span className="muted small">密文与包裹后的 DEK 只在内存中保留，关闭客户端后需重新加密</span>
          </div>
          <table className="table">
            <thead>
              <tr>
                <th>文件名</th>
                <th>大小</th>
                <th>文件 ID</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {pending.map((p) => (
                <tr key={p.file_id}>
                  <td className="ellipsis">{p.file_name}</td>
                  <td>{formatSize(p.size)}</td>
                  <td className="mono small">{p.file_id}</td>
                  <td>
                    <button
                      className="btn ghost"
                      type="button"
                      disabled={busy || retryBusy === p.file_id}
                      onClick={() => void retry(p.file_id)}
                    >
                      {retryBusy === p.file_id ? "重试中…" : "重试上传"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ) : null}

      <div className="page-foot">
        <button className="btn link" type="button" onClick={() => onNavigate("files")}>
          前往“我的文件”查看
        </button>
      </div>
    </div>
  );
}
