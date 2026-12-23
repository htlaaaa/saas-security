import { useCallback, useEffect, useState } from "react";
import { Alert, Badge, Empty, PageHeader, Spinner } from "../components/ui";
import type { PageKey } from "../components/Sidebar";
import { api, describeError } from "../services/api";
import { formatSize, formatTime, kindText, resultText } from "../services/format";
import type { FileRow, Operation, StateInfo } from "../services/types";

interface Props {
  state: StateInfo;
  onRefresh: () => void;
  onNavigate: (p: PageKey) => void;
}

export default function Dashboard({ state, onRefresh, onNavigate }: Props) {
  const [files, setFiles] = useState<FileRow[]>([]);
  const [ops, setOps] = useState<Operation[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [f, o] = await Promise.all([api.listFiles(1, 200, ""), api.operations(8)]);
      setFiles(f);
      setOps(o);
    } catch (e) {
      setError(describeError(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const p = state.profile;
  const totalSize = files.reduce((s, f) => s + f.plain_size, 0);

  return (
    <div className="page">
      <PageHeader
        title="文件工作台"
        desc={`${p.tenant_code} · ${p.username} · ${p.device_name || "本机"}`}
        actions={
          <div className="row-actions">
          <button className="btn primary" onClick={() => onNavigate("encrypt")}>加密上传</button>
          <button className="btn ghost" onClick={() => onNavigate("files")}>查找文件</button>
          <button
            className="btn ghost"
            type="button"
            onClick={() => {
              void load();
              onRefresh();
            }}
            disabled={loading}
          >
            {loading ? "刷新中…" : "刷新"}
          </button>
          </div>
        }
      />

      {error ? <Alert tone="fail">{error}</Alert> : null}

      {!!state.shared?.deliveries?.length && <section className="card work-strip">
        <strong>管理台申请下载明文 · {state.shared.deliveries.length}</strong>
        <button className="btn primary" onClick={() => onNavigate("teamkeys")}>查看申请</button>
      </section>}
      {!!state.shared?.requests?.length && <section className="card work-strip">
        <strong>有 {state.shared.requests.length} 台设备申请加入</strong>
        <button className="btn primary" onClick={() => onNavigate("teamkeys")}>核对申请</button>
      </section>}
      {state.tenant_mode !== "SERVER_MANAGED" && !state.shared?.enrolled && <section className="card work-strip">
        <div><strong>本机尚未加入企业加密</strong>
          <p className="muted small">请在已授权的电脑上确认，或请企业管理员处理。</p></div>
        <button className="btn primary" onClick={() => onNavigate("teamkeys")}>查看进度</button>
      </section>}
      {state.tenant_mode === "SERVER_MANAGED" && state.shared?.role === "ADMIN" && <section className="card work-strip">
        <div><strong>企业由平台托管</strong><p className="muted small">如需在员工电脑上完成加解密，可启用企业自管。</p></div>
        <button className="btn ghost" onClick={() => onNavigate("teamkeys")}>管理保护方式</button>
      </section>}

      <section className="card work-strip">
        <div>
          <strong>当前企业 · {state.profile.tenant_code}</strong>
          <p className="small muted">{state.tenant_mode === "SERVER_MANAGED"
            ? "新文件默认企业内共享，其他企业不可访问。换电脑登录即可下载。"
            : "新文件在本机加密，限本企业已开通加密服务的成员访问。"}</p>
        </div>
        <div className="row-actions">
          {state.pending_approvals > 0 && <button className="btn ghost" onClick={() => onNavigate("authz")}>历史文件待审批 {state.pending_approvals} ›</button>}
          {state.pending_uploads.length > 0 && <button className="btn ghost" onClick={() => onNavigate("encrypt")}>待重试 {state.pending_uploads.length} ›</button>}
        </div>
      </section>

      <section className="cards">
        <div className="card stat">
          <span className="stat-label">已加载文件</span>
          <strong className="stat-value">{files.length}</strong>
          <span className="muted small">{formatSize(totalSize)} · 最多 200 个</span>
        </div>
        <div className="card stat">
          <span className="stat-label">今日加密</span>
          <strong className="stat-value">{state.stats.today_uploads}</strong>
          <span className="muted small">累计成功 {state.stats.total_uploads}</span>
        </div>
        <div className="card stat">
          <span className="stat-label">今日解密</span>
          <strong className="stat-value">{state.stats.today_downloads}</strong>
          <span className="muted small">累计成功 {state.stats.total_downloads}</span>
        </div>
        <div className="card stat">
          <span className="stat-label">企业共享文件</span>
          <strong className="stat-value">{files.filter(f => f.tenant_shared).length}</strong>
          <span className="muted small">当前已加载的文件中</span>
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <h2 className="card-title">最近操作</h2>
          <button className="btn link" type="button" onClick={() => onNavigate("files")}>
            查看我的文件
          </button>
        </div>
        {loading ? (
          <Spinner text="加载中" />
        ) : ops.length === 0 ? (
          <Empty text="暂无操作记录，先在“文件加密”页面上传一个文件吧" />
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>时间</th>
                <th>操作</th>
                <th>文件</th>
                <th>大小</th>
                <th>结果</th>
              </tr>
            </thead>
            <tbody>
              {ops.map((o) => (
                <tr key={o.id}>
                  <td className="mono small">{formatTime(o.created_at_ms)}</td>
                  <td>{kindText(o.kind)}</td>
                  <td className="ellipsis" title={o.file_name || o.file_id}>
                    {o.file_name || o.file_id || "-"}
                  </td>
                  <td>{o.size ? formatSize(o.size) : "-"}</td>
                  <td>
                    {o.result === "OK" ? (
                      <Badge tone="ok">{resultText(o.result)}</Badge>
                    ) : o.result === "PENDING" ? (
                      <Badge tone="warn">{resultText(o.result)}</Badge>
                    ) : (
                      <Badge tone="fail">{resultText(o.result)}</Badge>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <details className="card connection-details">
        <summary>账号、设备与连接详情</summary>
        <dl className="kv">
          <div>
            <dt>当前用户</dt>
            <dd>
              {p.username} <span className="muted">（{p.tenant_code}）</span>
            </dd>
          </div>
          <div>
            <dt>当前设备</dt>
            <dd>
              {p.device_name || "本机"} <span className="muted mono small">{p.device_id}</span>
            </dd>
          </div>
          <div>
            <dt>Security Server</dt>
            <dd className="mono">{p.server_url}</dd>
          </div>
          <div>
            <dt>文件保护</dt>
            <dd>{state.tenant_mode === "SERVER_MANAGED" ? "企业统一托管" : "客户自管"}</dd>
          </div>
          <div>
            <dt>设备私钥保护</dt>
            <dd>{state.device_protected_by_os ? "Windows DPAPI" : "未启用系统保护"}</dd>
          </div>
        </dl>
      </details>

    </div>
  );
}
