import { useCallback, useEffect, useRef, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { Alert, Badge, Empty, PageHeader, ProgressBar } from "../components/ui";
import type { PageKey } from "../components/Sidebar";
import { api, describeError, onTaskProgress } from "../services/api";
import { uploadOne } from "../services/upload";
import { newTaskId } from "../services/file";
import { formatSize, keyModeText, stageText } from "../services/format";
import type { StateInfo, TaskProgress } from "../services/types";

interface Item {
  path: string;
  name: string;
  size?: number;
  status: "ready" | "running" | "ok" | "fail";
  message?: string;
  retryId?: string;
}

interface Props {
  state: StateInfo;
  onNavigate: (p: PageKey) => void;
  onRefresh: () => Promise<void>;
  onBusy: (busy: boolean) => void;
}

export default function Encrypt({ state, onNavigate, onRefresh, onBusy }: Props) {
  const [items, setItems] = useState<Item[]>([]);
  const [project, setProject] = useState("P-DEFAULT");
  const [busy, setBusy] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState("");
  const [summary, setSummary] = useState<{ ok: number; failed: number }>();
  const [progress, setProgress] = useState<TaskProgress>();
  const [position, setPosition] = useState("");
  const [retrying, setRetrying] = useState("");
  const locked = useRef(false);
  const task = useRef("");
  const ready = items.filter(i => i.status === "ready");
  const completed = items.filter(i => i.status === "ok").length;
  const linked = new Set(items.map(i => i.retryId));
  const pending = state.pending_uploads.filter(p => !linked.has(p.file_id));

  const lock = useCallback((value: boolean) => {
    locked.current = value;
    setBusy(value);
    onBusy(value);
  }, [onBusy]);

  const addPaths = useCallback(async (paths: string[]) => {
    if (locked.current) return;
    lock(true);
    setError("");
    setSummary(undefined);
    setPosition("读取文件信息…");
    try {
      const list: Item[] = [];
      for (const path of new Set(paths)) {
        try {
          const s = await api.fileStat(path);
          list.push({ path, name: s.name || path, size: s.size, status: "ready" });
        } catch (e) {
          list.push({ path, name: path.split(/[\\/]/).pop() || path, status: "fail", message: describeError(e) });
        }
      }
      setItems(prev => {
        const known = new Set(prev.map(i => i.path));
        return [...prev, ...list.filter(i => !known.has(i.path))];
      });
    } finally {
      lock(false);
    }
  }, [lock]);

  useEffect(() => {
    let disposed = false;
    const drag = import("@tauri-apps/api/webview").then(({ getCurrentWebview }) =>
      getCurrentWebview().onDragDropEvent(({ payload }) => {
        if (disposed || locked.current) return;
        setDragging(payload.type === "enter" || payload.type === "over");
        if (payload.type === "drop") void addPaths(payload.paths);
      }),
    );
    const events = onTaskProgress(p => {
      if (!disposed && p.taskId === task.current) setProgress(p);
    });
    void drag.catch(() => { if (!disposed) setError("拖放不可用，请点击选择文件"); });
    void events.catch(() => { if (!disposed) setError("无法显示实时进度，仍可上传文件"); });
    return () => {
      disposed = true;
      for (const listener of [drag, events]) void listener.then(stop => stop(), () => {});
    };
  }, [addPaths]);

  async function pick() {
    try {
      const paths = await open({ multiple: true, title: "选择要加密的文件" });
      if (paths) await addPaths(Array.isArray(paths) ? paths : [paths]);
    } catch (e) {
      setError(describeError(e));
    }
  }

  function update(path: string, patch: Partial<Item>) {
    setItems(prev => prev.map(i => i.path === path ? { ...i, ...patch } : i));
  }

  // 每个文件独立任务，进度无需按文件名猜测。重试始终复用原项目与密文。
  async function run(queue: Item[]) {
    if (locked.current || !queue.length) return;
    lock(true);
    setDragging(false);
    setSummary(undefined);
    setError("");
    let ok = 0;
    try {
      for (const [index, item] of queue.entries()) {
        const id = newTaskId();
        task.current = id;
        setProgress(undefined);
        setPosition(`处理中 ${index + 1} / ${queue.length}`);
        setRetrying(item.retryId || "");
        update(item.path, { status: "running", message: "" });
        const result = await uploadOne(api, id, item, project);
        task.current = "";
        if (result.ok) {
          const { plain_size, file_id, key_mode } = result.outcome;
          update(item.path, { status: "ok", size: plain_size, message: `${keyModeText(key_mode)} · ${file_id}`, retryId: undefined });
          ok++;
        } else {
          const message = describeError(result.error);
          if (!item.path) setError(message);
          update(item.path, { status: "fail", message, retryId: result.retryId });
        }
      }
      setPosition("刷新上传记录…");
      await onRefresh();
      setSummary({ ok, failed: queue.length - ok });
    } finally {
      setRetrying("");
      lock(false);
    }
  }

  const meter = <ProgressBar done={progress?.done ?? 0} total={progress?.total ?? 0}
    label={progress ? stageText(progress.stage) : "准备中"} />;

  const hosted = state.tenant_mode === "SERVER_MANAGED";
  const blocked = !hosted && !(state.shared?.enrolled && ["MATCH", "CREATED"].includes(state.shared.identityState));

  return (
    <div className="page">
      <PageHeader title="加密上传" desc="上传不会改动原文件。加密完成后，文件会出现在「我的文件」。" />
      <section className="card">
        <h2 className="card-title">仅限本企业 · {state.profile.tenant_code}</h2>
        {hosted ? <p className="muted small">
          平台接收原文件并加密保存。本企业成员登录后即可下载，换电脑也无需审批。
        </p> : blocked ? <Alert tone="warn">
          {state.shared?.enrolled ? "请先在这台电脑恢复个人密钥。" : "此设备还未获准加入企业。请让管理员或本人已授权的电脑确认。"}
          <button className="btn link" type="button" onClick={() => onNavigate("teamkeys")}>查看加入进度</button>
        </Alert> : <p className="muted small">文件在本机加密。企业内已开通加密服务的成员可在本地解密。</p>}
        <details className="connection-details mt12">
          <summary>项目编号（选填）</summary>
          <input aria-label="项目编号" value={project} disabled={busy} onChange={e => setProject(e.target.value)}
            placeholder="P-DEFAULT" className="w180" />
        </details>
      </section>

      {error && <Alert tone="fail">{error}</Alert>}
      {summary && <div role="status">
        <Alert tone={!summary.failed ? "ok" : summary.ok ? "warn" : "fail"}>
          本次成功 {summary.ok} 个，失败 {summary.failed} 个
          {summary.failed > 0 && "。请查看失败原因，有缓存的文件可复用原密文和原项目重试。"}
        </Alert>
      </div>}

      <button type="button" className={`dropzone${dragging ? " dragging" : ""}`} disabled={busy} onClick={pick}>
        <span className="dropzone-icon" aria-hidden="true">⊕</span>
        <strong>拖拽文件到此处，或点击选择文件</strong>
        <span className="muted small">支持多选，同一路径只添加一次</span>
      </button>

      <section className="card upload-card">
        <div className="card-head">
          <h2 className="card-title">上传队列 <span className="muted small">
            待上传 {ready.length} 个 · {formatSize(ready.reduce((sum, i) => sum + (i.size ?? 0), 0))}
          </span></h2>
          <div className="row-actions">
            <button className="btn ghost" disabled={busy || !completed} onClick={() => {
              setItems(prev => prev.filter(i => i.status !== "ok"));
              setSummary(undefined);
            }}>清空已完成</button>
            <button className="btn primary" disabled={busy || !ready.length || blocked} onClick={() => run(ready)}>
              {busy ? position : "本机加密并上传"}
            </button>
          </div>
        </div>
        {!items.length ? <Empty text="还没有选择文件" /> : (
          <table className="table">
            <thead><tr><th>文件名</th><th>大小</th><th>状态</th><th>进度或结果</th><th>操作</th></tr></thead>
            <tbody>{items.map(i => (
              <tr key={i.path}>
                <td className="ellipsis" title={i.path}>{i.name}</td>
                <td>{i.size === undefined ? "—" : formatSize(i.size)}</td>
                <td>{i.status === "running" ? <Badge tone="warn">处理中</Badge>
                  : i.status === "ready" ? <Badge tone="info">待加密</Badge>
                  : i.status === "ok" ? <Badge tone="ok">已上传</Badge>
                  : <Badge tone="fail">{i.retryId ? "待重试" : "失败"}</Badge>}</td>
                <td className="upload-result">{i.status === "running" ? meter :
                  <span className="small">{i.message || "—"}</span>}</td>
                <td>
                  {i.status === "fail" && <button className="btn link" disabled={busy || (blocked && !i.retryId)}
                    onClick={() => run([i])}>{i.retryId ? "重试原密文" : "重新加密"}</button>}
                  {!i.retryId && <button className="btn link" disabled={busy} aria-label={`移除 ${i.name}`}
                    onClick={() => {
                      setItems(prev => prev.filter(row => row.path !== i.path));
                      setSummary(undefined);
                    }}>移除</button>}
                </td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </section>

      {pending.length > 0 && <section className="card upload-card">
        <div className="card-head">
          <h2 className="card-title">待重试上传（{pending.length}）</h2>
          <span className="muted small">重试使用原密文与原项目，退出客户端后需重新加密</span>
        </div>
        <table className="table">
          <thead><tr><th>文件名</th><th>大小</th><th>文件 ID</th><th>操作</th></tr></thead>
          <tbody>{pending.map(p => (
            <tr key={p.file_id}>
              <td className="ellipsis">{p.file_name}</td>
              <td>{formatSize(p.size)}</td>
              <td className="mono small">{p.file_id}</td>
              <td>{retrying === p.file_id ? meter : <button className="btn ghost" disabled={busy}
                onClick={() => run([{ path: "", name: p.file_name, status: "fail", retryId: p.file_id }])}>
                重试上传
              </button>}</td>
            </tr>
          ))}</tbody>
        </table>
      </section>}
      <div className="page-foot">
        <button className="btn link" disabled={busy} onClick={() => onNavigate("files")}>前往“我的文件”查看</button>
      </div>
    </div>
  );
}
