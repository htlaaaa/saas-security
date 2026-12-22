import { useCallback, useEffect, useState } from "react";
import { Alert, Badge, Empty, PageHeader, Spinner } from "../components/ui";
import type { PageKey } from "../components/Sidebar";
import { api, describeError } from "../services/api";
import { formatSize, formatTime, kindText, keyModeText, resultText } from "../services/format";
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
        title="首页"
        desc="当前账号、设备与服务端连接概览"
        actions={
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
        }
      />

      {error ? <Alert tone="fail">{error}</Alert> : null}

      <section className="cards">
        <div className="card stat">
          <span className="stat-label">文件总数</span>
          <strong className="stat-value">{files.length}</strong>
          <span className="muted small">合计明文 {formatSize(totalSize)}</span>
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
          <span className="stat-label">待处理</span>
          <strong className="stat-value">{state.pending_approvals + state.pending_uploads.length}</strong>
          <span className="muted small">
            审批 {state.pending_approvals} · 待重试上传 {state.pending_uploads.length}
          </span>
        </div>
      </section>

      <section className="card">
        <h2 className="card-title">连接信息</h2>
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
            <dt>密钥模式</dt>
            <dd>
              <Badge tone="info">{keyModeText(state.key_mode)}</Badge>
            </dd>
          </div>
          <div>
            <dt>设备私钥保护</dt>
            <dd>{state.device_protected_by_os ? "Windows DPAPI" : "未启用系统保护"}</dd>
          </div>
        </dl>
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
    </div>
  );
}
