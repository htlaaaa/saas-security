import { useCallback, useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import { Alert, Badge, Empty, PageHeader, Spinner } from "../components/ui";
import { api, describeError } from "../services/api";
import { formatTime } from "../services/format";
import type { KekInfo, StateInfo } from "../services/types";

interface Props {
  state: StateInfo;
  onRefresh: () => void;
}

/** 本机客户端 KEK：只在客户侧生成与保管，服务端仅能看到元数据。 */
export default function KeyManagement({ state, onRefresh }: Props) {
  const [info, setInfo] = useState<KekInfo | null>(state.client_kek ?? null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [remote, setRemote] = useState<Record<string, unknown> | null>(null);

  const load = useCallback(async () => {
    try {
      setInfo(await api.clientKekInfo());
    } catch (e) {
      setError(describeError(e));
    }
    try {
      setRemote(await api.serverClientKeks());
    } catch {
      setRemote(null);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const run = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    setError("");
    setNotice("");
    try {
      await fn();
      await load();
      onRefresh();
    } catch (e) {
      setError(describeError(e));
    } finally {
      setBusy("");
    }
  };

  const rotate = () =>
    run("rotate", async () => {
      const r = await api.clientKekRotate();
      setNotice(`已轮换到 KEK 版本 v${r.activeVersion}：新文件使用新版本，历史文件仍用旧版本解密`);
    });

  const disable = (version: number) =>
    run(`disable-${version}`, async () => {
      await api.clientKekDisable(version);
      setNotice(`KEK v${version} 已停用：该版本加密的历史文件将无法再解包`);
    });

  const backup = () =>
    run("backup", async () => {
      const dest = await save({
        title: "选择 KEK 备份保存位置",
        defaultPath: "clientkek.backup.bin",
      });
      if (!dest) return;
      const r = await api.clientKekBackup(dest);
      setNotice(`KEK 已备份到 ${r.path}（DPAPI 密文，只能由当前 Windows 用户恢复）`);
    });

  const restore = () =>
    run("restore", async () => {
      const picked = await open({ multiple: false, title: "选择 KEK 备份文件" });
      if (!picked || Array.isArray(picked)) return;
      const r = await api.clientKekRestore(picked);
      setInfo(r.info);
      setNotice("KEK 已从备份恢复");
    });

  if (!info) {
    return (
      <div className="page">
        <PageHeader title="密钥管理" desc="客户端自管 KEK" />
        {error ? <Alert tone="fail">{error}</Alert> : <Spinner text="正在读取本机 KEK 状态" />}
      </div>
    );
  }

  return (
    <div className="page">
      <PageHeader
        title="密钥管理"
        desc="KEK 只在客户本机生成与保管，服务端只能看到元数据，无法读取或使用它"
        actions={
          <div className="row-actions">
            <button className="btn ghost" type="button" onClick={() => void backup()} disabled={!!busy}>
              备份 KEK
            </button>
            <button className="btn ghost" type="button" onClick={() => void restore()} disabled={!!busy}>
              从备份恢复
            </button>
            <button className="btn primary" type="button" onClick={() => void rotate()} disabled={!!busy}>
              {busy === "rotate" ? "轮换中…" : "轮换 KEK"}
            </button>
          </div>
        }
      />

      {error ? <Alert tone="fail">{error}</Alert> : null}
      {notice ? <Alert tone="ok">{notice}</Alert> : null}

      <section className="card">
        <h2 className="card-title">本机密钥</h2>
        <dl className="kv">
          <div>
            <dt>KEK 编号</dt>
            <dd className="mono">{info.kek_id}</dd>
          </div>
          <div>
            <dt>当前版本</dt>
            <dd>
              v{info.active_version} <Badge tone="ok">活动</Badge>
            </dd>
          </div>
          <div>
            <dt>算法</dt>
            <dd>{info.algorithm}</dd>
          </div>
          <div>
            <dt>本地保护</dt>
            <dd>
              {info.protected_by_os ? (
                <Badge tone="ok">Windows DPAPI</Badge>
              ) : (
                <Badge tone="warn">非系统保护（开发环境）</Badge>
              )}
            </dd>
          </div>
          <div>
            <dt>服务端可见信息</dt>
            <dd className="muted small">仅编号、版本、算法与状态；不含任何密钥材料</dd>
          </div>
        </dl>
      </section>

      <section className="card">
        <h2 className="card-title">版本链</h2>
        {info.versions.length === 0 ? (
          <Empty text="尚无 KEK 版本" />
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>版本</th>
                <th>状态</th>
                <th>创建时间</th>
                <th>来源版本</th>
                <th className="w180">操作</th>
              </tr>
            </thead>
            <tbody>
              {[...info.versions]
                .sort((a, b) => b.version - a.version)
                .map((v) => (
                  <tr key={v.version}>
                    <td className="mono">v{v.version}</td>
                    <td>
                      {v.status === "ACTIVE" ? (
                        <Badge tone="ok">活动</Badge>
                      ) : v.status === "RETIRED" ? (
                        <Badge tone="info">历史（只读）</Badge>
                      ) : (
                        <Badge tone="fail">已停用</Badge>
                      )}
                    </td>
                    <td>{formatTime(v.created_at_ms)}</td>
                    <td>{v.rotated_from ? `v${v.rotated_from}` : "-"}</td>
                    <td>
                      {v.status === "RETIRED" ? (
                        <button
                          className="btn ghost"
                          type="button"
                          disabled={!!busy}
                          onClick={() => void disable(v.version)}
                        >
                          停用
                        </button>
                      ) : (
                        <span className="muted small">-</span>
                      )}
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        )}
        <p className="muted small mt12">
          轮换后旧版本仍然保留，用于解密历史文件；停用旧版本会导致对应历史文件永久无法解密。
        </p>
      </section>

      <section className="card">
        <h2 className="card-title">服务端登记的元数据</h2>
        {remote ? (
          <pre className="mono small">{JSON.stringify(remote, null, 2)}</pre>
        ) : (
          <Empty text="未连接服务端或暂无登记记录" />
        )}
      </section>
    </div>
  );
}
