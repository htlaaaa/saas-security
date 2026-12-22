import { useCallback, useEffect, useState } from "react";
import { Alert, Badge, Empty, PageHeader } from "../components/ui";
import { api, describeError } from "../services/api";
import { authResultText, formatTime, opText } from "../services/format";
import type { AuthPolicy, ChannelStatus, StateInfo } from "../services/types";

interface Props {
  state: StateInfo;
  onRefresh: () => void;
}

/** 授权中心：服务端反向申请的解密授权（自动批准规则 + 人工审批）。 */
export default function Authorization({ onRefresh }: Props) {
  const [status, setStatus] = useState<ChannelStatus | null>(null);
  const [policy, setPolicy] = useState<AuthPolicy | null>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const load = useCallback(async () => {
    try {
      const s = await api.channelStatus();
      setStatus(s);
      setPolicy(await api.policyGet());
    } catch (e) {
      setError(describeError(e));
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), 3000);
    return () => window.clearInterval(timer);
  }, [load]);

  const decide = async (requestId: string, approve: boolean) => {
    setBusy(requestId);
    setError("");
    setNotice("");
    try {
      await api.authDecide(requestId, approve, approve ? "用户批准" : "用户拒绝");
      setNotice(approve ? "已批准本次解密（仅对本次申请有效）" : "已拒绝本次解密申请");
      await load();
      onRefresh();
    } catch (e) {
      setError(describeError(e));
    } finally {
      setBusy("");
    }
  };

  const savePolicy = async () => {
    if (!policy) return;
    setBusy("policy");
    setError("");
    setNotice("");
    try {
      await api.policySet(policy);
      setNotice("授权策略已保存");
      await load();
    } catch (e) {
      setError(describeError(e));
    } finally {
      setBusy("");
    }
  };

  const toggle = (list: string[], value: string) =>
    list.includes(value) ? list.filter((x) => x !== value) : [...list, value];

  const pending = status?.pending ?? [];

  return (
    <div className="page">
      <PageHeader
        title="授权中心"
        desc="服务端请求解密时，由本客户端决定是否放行；离线即拒绝，不提供绕过路径"
        actions={
          <span className="muted small">
            {status?.connected ? <Badge tone="ok">通道在线</Badge> : <Badge tone="fail">通道离线</Badge>}
          </span>
        }
      />

      {error ? <Alert tone="fail">{error}</Alert> : null}
      {notice ? <Alert tone="ok">{notice}</Alert> : null}
      {status && !status.connected ? (
        <Alert tone="warn">
          与服务端的授权通道未连接{status.last_error ? `（${status.last_error}）` : ""}
          ：此时服务端无法获得任何客户端托管文件的解密授权。
        </Alert>
      ) : null}

      <section className="card">
        <div className="card-head">
          <h2 className="card-title">
            待审批申请 <span className="muted small">（{pending.length}）</span>
          </h2>
          <button className="btn ghost" type="button" onClick={() => void load()}>
            刷新
          </button>
        </div>
        {pending.length === 0 ? (
          <Empty text="当前没有等待审批的解密申请" />
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>申请系统</th>
                <th>文件</th>
                <th>操作</th>
                <th>原因</th>
                <th>有效期</th>
                <th className="w180">决定</th>
              </tr>
            </thead>
            <tbody>
              {pending.map((p) => (
                <tr key={p.request_id}>
                  <td>{p.requester || "-"}</td>
                  <td className="ellipsis" title={p.file_id}>
                    {p.file_name || p.file_id}
                    <div className="muted mono small">{p.file_id}</div>
                  </td>
                  <td>{opText(p.op_type)}</td>
                  <td className="muted small">{p.reason || "-"}</td>
                  <td className="mono small">{p.expires_at?.replace("T", " ").slice(0, 19) || "-"}</td>
                  <td>
                    <div className="row-actions">
                      <button
                        className="btn primary"
                        type="button"
                        disabled={busy === p.request_id}
                        onClick={() => void decide(p.request_id, true)}
                      >
                        批准
                      </button>
                      <button
                        className="btn ghost"
                        type="button"
                        disabled={busy === p.request_id}
                        onClick={() => void decide(p.request_id, false)}
                      >
                        拒绝
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <p className="muted small mt12">批准只对当前申请有效，不会授予长期解密权限。</p>
      </section>

      {policy ? (
        <section className="card">
          <h2 className="card-title">授权策略</h2>
          <dl className="kv">
            <div>
              <dt>允许的申请来源</dt>
              <dd>
                <input
                  className="w260"
                  value={policy.allowed_sources.join(",")}
                  onChange={(e) =>
                    setPolicy({
                      ...policy,
                      allowed_sources: e.target.value
                        .split(",")
                        .map((x) => x.trim())
                        .filter(Boolean),
                    })
                  }
                />
                <div className="muted small">不在列表中的来源直接拒绝（不接受人工放行）</div>
              </dd>
            </div>
            <div>
              <dt>自动批准的操作</dt>
              <dd>
                {["PREVIEW", "DOWNLOAD", "EXPORT"].map((op) => (
                  <label key={op} className="inline-field">
                    <input
                      type="checkbox"
                      checked={policy.auto_ops.includes(op)}
                      onChange={() => setPolicy({ ...policy, auto_ops: toggle(policy.auto_ops, op) })}
                    />
                    <span>{opText(op)}</span>
                  </label>
                ))}
              </dd>
            </div>
            <div>
              <dt>需要人工审批的操作</dt>
              <dd>
                {["PREVIEW", "DOWNLOAD", "EXPORT"].map((op) => (
                  <label key={op} className="inline-field">
                    <input
                      type="checkbox"
                      checked={policy.manual_ops.includes(op)}
                      onChange={() => setPolicy({ ...policy, manual_ops: toggle(policy.manual_ops, op) })}
                    />
                    <span>{opText(op)}</span>
                  </label>
                ))}
              </dd>
            </div>
            <div>
              <dt>未命中规则的默认动作</dt>
              <dd>
                <select
                  value={policy.default_action}
                  onChange={(e) => setPolicy({ ...policy, default_action: e.target.value })}
                >
                  <option value="MANUAL">人工审批</option>
                  <option value="DENY">直接拒绝</option>
                  <option value="AUTO">自动批准（不推荐）</option>
                </select>
              </dd>
            </div>
            <div>
              <dt>文件范围</dt>
              <dd className="muted small">全部文件（当前版本仅支持全部）</dd>
            </div>
          </dl>
          <div className="row-actions mt12">
            <button className="btn primary" type="button" onClick={() => void savePolicy()} disabled={busy === "policy"}>
              保存策略
            </button>
          </div>
        </section>
      ) : null}

      <section className="card">
        <h2 className="card-title">授权记录</h2>
        {(status?.recent ?? []).length === 0 ? (
          <Empty text="暂无授权记录" />
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>时间</th>
                <th>来源</th>
                <th>文件</th>
                <th>操作</th>
                <th>结果</th>
                <th>说明</th>
              </tr>
            </thead>
            <tbody>
              {(status?.recent ?? []).map((h) => (
                <tr key={`${h.request_id}-${h.at_ms}`}>
                  <td className="mono small">{formatTime(h.at_ms)}</td>
                  <td>{h.requester || "-"}</td>
                  <td className="ellipsis" title={h.file_id}>
                    {h.file_name || h.file_id}
                  </td>
                  <td>{opText(h.op_type)}</td>
                  <td>
                    {h.result.includes("APPROVED") ? (
                      <Badge tone="ok">{authResultText(h.result)}</Badge>
                    ) : h.result === "PENDING" ? (
                      <Badge tone="warn">{authResultText(h.result)}</Badge>
                    ) : (
                      <Badge tone="fail">{authResultText(h.result)}</Badge>
                    )}
                  </td>
                  <td className="muted small">{h.message || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
