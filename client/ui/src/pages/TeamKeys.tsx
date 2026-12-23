import { useEffect, useState } from "react";
import { Alert, Badge, Empty, Modal, PageHeader, Spinner } from "../components/ui";
import { api, describeError } from "../services/api";
import type { JoinRequest, SharedMember, StateInfo } from "../services/types";

interface Props { state: StateInfo; onRefresh: () => void }
type Action = "setup" | "backup" | "restore" | "rotate" | "revoke" | "approve";
const code = (fp: string) => fp.slice(0, 8).toUpperCase();

export default function TeamKeys({ state, onRefresh }: Props) {
  const s = state.shared;
  const [members, setMembers] = useState<SharedMember[]>([]);
  const [modal, setModal] = useState<Action>();
  const [request, setRequest] = useState<JoinRequest>();
  const [target, setTarget] = useState<SharedMember>();
  const [pass, setPass] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const admin = s?.role === "ADMIN";
  const enabled = !!s?.shared?.kekId;
  const active = !!s?.enrolled;
  const pending = s?.requests ?? [];
  const managed = s?.tenantMode === "SERVER_MANAGED";

  useEffect(() => {
    if (!admin || !active) return;
    let disposed = false;
    api.sharedKeyMembers().then(res => { if (!disposed) setMembers(res.records); })
      .catch(e => { if (!disposed) setError(describeError(e)); });
    return () => { disposed = true; };
  }, [admin, active, pending.length, notice]);

  function reset() { setPass(""); setConfirm(""); setModal(undefined); setError(""); }
  async function run(fn: () => Promise<string>) {
    setBusy(true); setError(""); setNotice("");
    try { const message = await fn(); reset(); setNotice(message); onRefresh(); }
    catch (e) { setError(describeError(e)); }
    finally { setBusy(false); }
  }
  function open(action: Action) { reset(); setModal(action); setNotice(""); }

  if (!s) return <div className="page"><PageHeader title="企业与设备" />
    <Alert tone="warn">无法读取企业状态，请检查服务连接或重新登录。</Alert>
    <button className="btn ghost" onClick={onRefresh}>重新连接</button></div>;

  const needsConfirm = (modal === "setup" && !s.hasBackup) || modal === "backup";
  const needsPass = modal === "restore" || needsConfirm;
  const title = { setup:"启用企业自管", backup:"保存恢复凭据", restore:"恢复管理员身份",
    approve:"确认设备身份", revoke:"撤销成员授权", rotate:"更新企业密钥" };

  const submit = () => run(async () => {
    if (needsConfirm && (pass.trim().length < 12 || pass !== confirm))
      throw new Error("请设置至少 12 位独立恢复口令，并确保两次输入相同。");
    switch (modal) {
      case "setup":
        if (!s.hasBackup) await api.identityBackup(pass);
        await api.sharedKeyEnable();
        return "企业自管已启用。其他成员登录后，请在此确认他们的设备。";
      case "backup": await api.identityBackup(pass); return "已保存加密备份，请妥善保管恢复口令。";
      case "restore": await api.identityRestore(pass); return "已恢复原身份。";
      case "approve":
        if (!request) throw new Error("申请已失效");
        await api.decideTeam(request.requestId, request.fingerprint, true);
        return "新设备已获授权，可独立加解密。";
      case "rotate": await api.sharedKeyRotate(); return "新密钥已分发给仍获授权的设备。";
      case "revoke":
        if (!target) throw new Error("请选择成员");
        await api.sharedKeyRevoke(target.userId);
        return "已撤销该成员所有设备的授权。离职人员请同时停用账号。";
      default: throw new Error("请重新选择操作");
    }
  });

  return <div className="page">
    <PageHeader title="企业与设备" desc={state.profile.tenant_code + " · " + state.profile.username}
      actions={<button className="btn ghost" disabled={busy} onClick={onRefresh}>刷新</button>} />
    {error && !modal && <Alert tone="fail">{error}</Alert>}
    {notice && <Alert tone="ok">{notice}</Alert>}
    {admin && (!enabled || (active && managed)) && <section className="card">
      <h2 className="card-title">{enabled ? "已有企业密钥" : "首次启用本地加密"}</h2>
      <p className="muted">{enabled ? "本机可直接加解密。若将平台新上传的文件也改为企业自管，将沿用已有密钥。" :
        "设置一次恢复口令。员工首次登录时，请在这里确认他们的电脑。已有文件保持原样。"}</p>
      <button className="btn primary" disabled={busy || s.identityState === "MISMATCH"}
        onClick={() => open("setup")}>{enabled ? "将新上传切换为企业自管" : "启用企业自管"}</button>
      {s.identityState === "MISMATCH" && <p>请使用原管理员电脑或下方的恢复口令恢复身份。</p>}
    </section>}
    {(enabled || !admin) && <section className="card">
      <div className="card-head"><h2 className="card-title">{state.profile.device_name || "本机"}</h2>
        <Badge tone={active ? "ok" : "warn"}>{active ? "已授权" : "尚未授权"}</Badge></div>
      {active ? <p>可在本机加解密企业文件。其他电脑需单独确认。</p> :
       !enabled ? <p>请企业管理员登录客户端完成首次设置。</p> :
       <div>
         <p>设备 · {state.profile.device_name || "本机"}</p>
         <p>本机核对码 <strong className="mono">{code(s.localFingerprint)}</strong></p>
         {["REJECTED", "REVOKED"].includes(s.deviceStatus) ?
           <><Alert tone="warn">{s.deviceStatus === "REVOKED" ? "管理员已撤销授权。" : "申请已被拒绝。"}</Alert>
             <button className="btn primary" disabled={busy} onClick={() => run(async () => {
               await api.joinTeam(); return "已重新申请。";
             })}>重新申请</button></> :
           <p>请在本人已授权的电脑或管理员客户端打开「企业与设备」，核对设备名称和核对码后同意。通过后本页自动更新。</p>}
       </div>}
    </section>}

    {active && pending.length > 0 && <section className="card">
      <h2 className="card-title">设备申请 · {pending.length}</h2>
      {!pending.length ? <Empty text="暂无待确认的设备" /> : pending.map(r =>
        <div className="work-strip" key={r.requestId}>
          <div><strong>{r.username} · {r.deviceName}</strong>
            <p className="muted small">{r.requestedAt.slice(0, 19)} · 核对码 {code(r.fingerprint)}</p></div>
          <div className="row-actions">
            <button className="btn ghost" disabled={busy} onClick={() => run(async () => {
              await api.decideTeam(r.requestId, r.fingerprint, false); return "已拒绝本次申请。";
            })}>拒绝</button>
            <button className="btn primary" disabled={busy} onClick={() => { setRequest(r); open("approve"); }}>核对并同意</button>
          </div>
        </div>)}
    </section>}

    {admin && active && <details className="card"><summary>管理企业成员与密钥</summary>
      <div className="card-head"><h2 className="card-title">企业成员</h2>
        <button className="btn ghost" disabled={busy} onClick={() => open("rotate")}>更新企业密钥</button></div>
      <table className="table"><thead><tr><th>成员</th><th>身份</th><th>访问状态</th><th>操作</th></tr></thead>
        <tbody>{members.map(m => <tr key={m.userId}><td>{m.username}</td><td>{m.role === "ADMIN" ? "管理员" : "成员"}</td>
          <td>{m.status !== "ACTIVE" ? "已停用" : m.hasEnvelope ? "已授权" : "未授权"}</td>
          <td>{m.hasEnvelope && m.userId !== s.userId && <button className="btn link" disabled={busy}
            onClick={() => { setTarget(m); open("revoke"); }}>撤销授权</button>}</td></tr>)}</tbody>
      </table>
    </details>}

    {admin && (enabled || s.hasBackup) && <section className="card">
      <div className="card-head"><h2 className="card-title">应急恢复</h2>
        <Badge tone={s.hasBackup ? "ok" : "warn"}>{s.hasBackup ? "已有加密备份" : "尚未备份"}</Badge></div>
      <p className="small muted">换机优先用旧电脑确认。所有设备均不可用时，使用原管理员账号和独立恢复口令恢复。</p>
      {s.localFingerprint === s.serverFingerprint && !s.hasBackup && <button className="btn ghost" disabled={busy} onClick={() => open("backup")}>保存恢复凭据</button>}
      {s.hasBackup && !active && <button className="btn ghost" disabled={busy} onClick={() => open("restore")}>使用恢复口令</button>}
    </section>}

    {modal && <Modal title={title[modal]} onClose={() => { if (!busy) reset(); }} footer={<>
      <button className="btn ghost" disabled={busy} onClick={reset}>取消</button>
      <button className="btn primary" disabled={busy || (needsPass && !pass)} onClick={submit}>
        {busy ? <Spinner text="处理中" /> : modal === "approve" ? "核对一致，授权此设备" : title[modal]}</button></>}>
      {error && <Alert tone="fail">{error}</Alert>}
      {modal === "approve" && request && <><p>请与 {request.username} 通过可信方式核对设备 {request.deviceName} 的核对码。</p>
        <h2 className="mono">{code(request.fingerprint)}</h2>
        <p>该设备将能解密此账号有权访问的企业文件，包括本机可分发的历史版本。只批准本人或已核实的成员。</p></>}
      {modal === "rotate" && <p>新文件使用新密钥。已有文件仍使用旧版本，已经保存的明文和密钥不能远程收回。</p>}
      {modal === "revoke" && <p>撤销 {target?.username} 所有设备的企业密钥授权。已保存的副本不受影响。</p>}
      {modal === "setup" && !needsPass && <p>检测到已有恢复备份。确认启用后，本企业新文件将在电脑上加密，成员首次使用时需确认设备。</p>}
      {needsPass && <><p>{needsConfirm ? "请设置独立恢复口令并保存在企业密码库。加密备份保存在平台，平台不保存口令。丢失所有授权设备和恢复口令后，可能无法找回文件。" :
        "请输入首次启用时保存的恢复口令。本机会恢复原管理员的加密身份。"}</p>
        <input className="mt12 w280" type="password" autoComplete="off" placeholder={needsConfirm ? "独立恢复口令，至少 12 位" : "恢复口令"} value={pass} onChange={e => setPass(e.target.value)} />
        {needsConfirm && <input className="mt12 w280" type="password" autoComplete="off" placeholder="再次输入恢复口令" value={confirm} onChange={e => setConfirm(e.target.value)} />}</>}
    </Modal>}
  </div>;
}
