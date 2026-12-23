import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { Alert, Modal, PageHeader, Spinner, ProgressBar } from "../components/ui";
import type { PageKey } from "../components/Sidebar";
import { api, describeError, onTaskProgress } from "../services/api";
import type { StateInfo, TaskProgress } from "../services/types";

interface Props {
  state: StateInfo;
  approvals: boolean;
  navigate: (page: PageKey) => void;
  refresh: () => Promise<void>;
  onBusy: (busy: boolean) => void;
}

export default function Portable({ state, approvals, navigate, refresh, onBusy }: Props) {
  const [src, setSrc] = useState("");
  const [result, setResult] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [drag, setDrag] = useState(false);
  const [review, setReview] = useState("");
  const s = state.shared;
  const [progress, setProgress] = useState<TaskProgress>();
  const items = [
    ...(s?.deliveries ?? []).map(r => ({ ...r, source: "管理台", purpose: "DOWNLOAD" })),
    ...(s?.plmRequests ?? []).map(r => ({ ...r, source: "PLM" })),
  ].sort((a,b) => a.expires - b.expires);
  const waiting = s?.requests?.length ?? 0;
  const retry = s?.deviceStatus === "REJECTED" || s?.deviceStatus === "REVOKED";
  const hasKey = !!s?.shared?.kekId;
  const canSetup = !!s && !hasKey && s.role === "ADMIN";
  useEffect(() => {
    const listen = onTaskProgress(p => { if (p.taskId === "portable") setProgress(p); });
    return () => { void listen.then(stop => stop(), () => {}); };
  }, []);
  const current = items.find(r => r.id === review);
  const decrypt = /\.plmenc$/i.test(src);
  const label = decrypt ? "解密" : "加密";
  const name = src.split(/[\\/]/).pop();
  const lock = (value: boolean) => { if (value) { setError(""); setNotice(""); } setBusy(value); onBusy(value); };

  function select(file: string) {
    setSrc(file); setError(""); setResult("");
  }

  useEffect(() => {
    setError(""); setReview(""); setNotice("");
  }, [approvals]);

  useEffect(() => {
    if (approvals || busy || !s?.enrolled) return;
    let disposed = false;
    const listener = getCurrentWebview().onDragDropEvent(({ payload }) => {
      if (disposed) return;
      setDrag(payload.type === "enter" || payload.type === "over");
      if (payload.type === "drop") {
        if (payload.paths.length === 1) select(payload.paths[0]);
        else setError("请一次选择一个文件。");
      }
    });
    return () => { disposed = true; void listener.then(stop => stop(), () => {}); };
  }, [approvals, busy, s?.enrolled]);

  async function pick() {
    try {
      const path = await open({ multiple: false, title: "选择原文件或 .plmenc 文件" });
      if (path) select(path);
    } catch (e) { setError(describeError(e)); }
  }

  async function processFile() {
    lock(true);
    setProgress(undefined);
    try {
      const dest = await save({
        title: decrypt ? "另存为原文件" : "保存加密文件",
        defaultPath: decrypt ? src.replace(/\.plmenc$/i, "").replace(/(\.[^./\\]+)?$/, "（已解密）$1") : src + ".plmenc",
        filters: decrypt ? undefined : [{ name: "PLM 加密文件", extensions: ["plmenc"] }],
      });
      if (!dest) return;
      await api.portableFile(src, dest, decrypt);
      setResult(dest);
    } catch (e) { setError(describeError(e)); }
    finally { lock(false); }
  }

  async function decide(id: string, fileId: string, allow: boolean) {
    lock(true);
    try {
      const item = items.find(r => r.id === id && r.fileId === fileId);
      if (!item) throw new Error("申请已结束，请刷新。");
      if (item.source === "管理台") await api.deliver(id, fileId, allow);
      else await api.decidePlm(id, fileId, allow);
      setNotice(allow ? "已交付本次明文，下次访问需重新申请。" : "已拒绝，未交付文件。");
      await refresh();
    } catch (e) { setError(describeError(e)); }
    finally { setReview(""); lock(false); }
  }

  const feedback = <>{error && <Alert tone="fail">{error}</Alert>}{notice && <Alert tone="ok">{notice}</Alert>}</>;
  if (approvals) return <div className="page">
    <PageHeader title="明文申请" desc="核对来源和文件后再批准。每次只允许获取一份原件。"
      actions={<button className="btn ghost" disabled={busy} onClick={refresh}>刷新</button>} />
    {feedback}
    {!s ? <Alert tone="warn">连接中断，暂时无法确认是否有待办。</Alert> : !items.length && <section className="card local-empty"><h2>暂无申请</h2>
      <p className="muted">保持登录。当有人请求原文件时，你可以在这里同意或拒绝。</p></section>}
    {items.map(r => <section key={r.id} className="card">
      <div className="card-head"><strong>{r.source} · {r.actor} 申请{r.purpose === "PREVIEW" ? "预览" : "下载"}</strong>
        <span className="small muted">{new Date(r.expires).toLocaleTimeString()} 到期</span></div>
      <h2 className="card-title local-path">{r.fileName}</h2>
      <div className="row-actions mt12">
        <button className="btn ghost" disabled={busy} onClick={() => decide(r.id, r.fileId, false)}>拒绝</button>
        <button className="btn primary" disabled={busy} onClick={() => setReview(r.id)}>查看并授权</button>
      </div>
    </section>)}
    {current && <Modal title={"允许" + current.source + "获取本次明文？"} onClose={() => !busy && setReview("")}
      footer={<><button className="btn ghost" disabled={busy} onClick={() => setReview("")}>取消</button>
        <button className="btn primary" disabled={busy} onClick={() => decide(current.id, current.fileId, true)}>仅允许这一次</button></>}>
      <p className="local-path">{current.actor} 申请{current.purpose === "PREVIEW" ? "预览" : "下载"}「{current.fileName}」。</p>
      <p>本机会解密完整文件，通过平台交给{current.source}。对方可以保留原件，已交付的副本无法收回。</p>
    </Modal>}
  </div>;

  return <div className="page">
    <PageHeader title="本地加解密" desc="只在这台电脑上处理文件，原件保持不变。"
      actions={<span className="local-state">{s?.enrolled ? "本机已授权" : s ? "尚未授权" : "连接中断"}</span>} />
    {waiting > 0 && <div className="work-strip"><strong>{waiting} 台新电脑等待确认</strong>
      <button className="btn primary" disabled={busy} onClick={() => navigate("teamkeys")}>核对设备</button></div>}
    {items.length > 0 && <div className="work-strip"><strong>有 {items.length} 条明文申请等待确认</strong>
      <button className="btn primary" disabled={busy} onClick={() => navigate("plm")}>查看申请</button></div>}
    {feedback}
    {!s?.enrolled ? <section className="card local-empty">
      <h2>{!s ? "暂时无法连接授权服务" : retry ? "需要重新申请授权" : hasKey ? "请确认这台电脑" : "首次设置企业加密"}</h2>
      {!s ? <><p>检查网络连接后重试，登录过期请重新登录。</p><button className="btn primary" onClick={refresh}>重试</button></> :
       !hasKey ? <><p>{canSetup ? "设置一次恢复口令，就可以开始加密。之后同事登录时，在这里确认新设备。" :
         "请先联系企业管理员，在安全助手中启用企业自管。"}</p>
         <button className="btn primary" onClick={() => canSetup ? navigate("teamkeys") : refresh()}>{canSetup ? "设置企业加密" : "刷新状态"}</button></> :
       retry ? <><p>上次申请已被拒绝或授权已撤销。</p><button className="btn primary" disabled={busy} onClick={async () => {
         lock(true);
         try { await api.joinTeam(); await refresh(); } catch(e) { setError(describeError(e)); } finally { lock(false); }
       }}>重新申请</button></> :
       <><p>{state.profile.username} · {state.profile.device_name || "本机"}</p>
         <strong className="device-code">{s.localFingerprint.slice(0,8).toUpperCase()}</strong>
         <p>请让管理员或本人旧电脑打开「企业与设备」，当面或电话核对上方 8 位码。<br/>确认通过后，本页自动更新。</p>
         <button className="btn ghost" onClick={refresh}>刷新状态</button>
         {s.hasBackup && <button className="btn link" onClick={() => navigate("teamkeys")}>使用恢复口令</button>}</>}
    </section> : result ? <section className="card local-empty">
      <h2>{label}完成</h2>
      <p className="local-path">{result}</p>
      <p>{decrypt ? "原密文已保留，请妥善保管解密后的文件。" : "已生成独立的 .plmenc 密文。分享时只发送该文件。"}</p>
      <button className="btn primary" onClick={() => select("")}>处理下一个文件</button>
    </section> : <section className="card">
      <button className={"local-drop" + (drag ? " over" : "")} disabled={busy} onClick={pick}>
        <svg width="52" height="52" viewBox="0 0 48 48" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinejoin="round">
          <rect x="9" y="20" width="30" height="23" rx="5"/><path d="M15 20v-7a9 9 0 0 1 18 0v7M24 29v6"/>
        </svg>
        <strong className="local-path">{name || "选择文件，或拖到这里"}</strong>
        <span>{src ? "点击更换文件" : "选择原件可加密，选择 .plmenc 文件可解密"}</span>
      </button>
      {busy && progress && <ProgressBar done={progress.done} total={progress.total}
        label={progress.stage === "hashing" ? "校验原件" : label + "中"} />}
      <div className="local-footer"><span className="muted small">{src ? (decrypt ? "另存为原文件，保留密文" : "生成 .plmenc 密文，保留原件") : "支持大文件，处理前需联网确认权限"}</span>
        <button className="btn primary" disabled={!src || busy} onClick={processFile}>
          {busy ? <Spinner text="处理中" /> : label + "并另存为"}</button></div>
    </section>}
  </div>;
}
