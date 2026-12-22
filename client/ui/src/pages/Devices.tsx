import { useCallback, useEffect, useState } from "react";
import { Alert, Badge, Empty, Modal, PageHeader, Spinner } from "../components/ui";
import { describeError } from "../services/api";
import { disable, list, rename, statusText } from "../services/device";
import { formatServerTime } from "../services/format";
import type { DeviceRow, StateInfo } from "../services/types";

interface Props {
  state: StateInfo;
  onRefresh: () => void;
}

export default function Devices({ state, onRefresh }: Props) {
  const [rows, setRows] = useState<DeviceRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [name, setName] = useState(state.profile.device_name);
  const [renaming, setRenaming] = useState(false);
  const [target, setTarget] = useState<DeviceRow | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setRows(await list());
    } catch (e) {
      setError(describeError(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const doRename = async () => {
    setError("");
    setNotice("");
    setRenaming(true);
    try {
      await rename(name);
      setNotice("设备显示名称已更新（本地生效，下次设备注册时同步到服务端）");
      onRefresh();
      void load();
    } catch (e) {
      setError(describeError(e));
    } finally {
      setRenaming(false);
    }
  };

  const doDisable = async () => {
    if (!target) return;
    setError("");
    setNotice("");
    try {
      await disable(target.device_id);
      setNotice(`设备 ${target.device_name || target.device_id} 已吊销，将无法再申请解密授权`);
      setTarget(null);
      void load();
      onRefresh();
    } catch (e) {
      setError(describeError(e));
      setTarget(null);
    }
  };

  const p = state.profile;

  return (
    <div className="page">
      <PageHeader
        title="设备管理"
        desc="每台安装客户端的电脑就是一台设备。设备用本机私钥证明身份，服务端只认已注册的设备；吊销等于把这台电脑拉黑，之后它既不能登录，也不能代表你审批解密"
        actions={
          <button className="btn ghost" type="button" onClick={() => void load()} disabled={loading}>
            刷新
          </button>
        }
      />

      {error ? <Alert tone="fail">{error}</Alert> : null}
      {notice ? <Alert tone="ok">{notice}</Alert> : null}

      <section className="card">
        <h2 className="card-title">当前设备</h2>
        <dl className="kv">
          <div>
            <dt>设备名称</dt>
            <dd>{p.device_name || "本机"}</dd>
          </div>
          <div>
            <dt>设备 ID</dt>
            <dd className="mono small">{p.device_id}</dd>
          </div>
          <div>
            <dt>设备指纹</dt>
            <dd className="mono small">{state.device_fingerprint || "-"}</dd>
          </div>
          <div>
            <dt>私钥保护</dt>
            <dd>{state.device_protected_by_os ? "Windows DPAPI（当前用户）" : "未启用系统保护"}</dd>
          </div>
          <div>
            <dt>本机 KeyAgent</dt>
            <dd className="mono small">
              {state.agent_key_id || "-"}
              {state.agent_protected_by_os ? "（DPAPI）" : ""}
            </dd>
          </div>
        </dl>
        <div className="row-actions mt12">
          <input
            className="w220"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="设备显示名称"
          />
          <button className="btn ghost" type="button" onClick={() => void doRename()} disabled={renaming}>
            {renaming ? "保存中…" : "修改设备名称"}
          </button>
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <h2 className="card-title">本账号下的设备（{rows.length}）</h2>
          <span className="muted small">服务端记录，决定哪台电脑能登录与审批解密</span>
        </div>
        {loading ? (
          <Spinner text="加载设备列表" />
        ) : rows.length === 0 ? (
          <Empty text="暂无设备记录" />
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>设备名称</th>
                <th>系统</th>
                <th>状态</th>
                <th>注册时间</th>
                <th>最近在线</th>
                <th className="w120">操作</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((d) => (
                <tr key={d.device_id}>
                  <td>
                    {d.device_name || "-"}
                    {d.current ? <Badge tone="info">本机</Badge> : null}
                    <div className="muted mono small">{d.device_id}</div>
                  </td>
                  <td className="small">{d.os_info || "-"}</td>
                  <td>
                    <Badge tone={d.status === "ACTIVE" ? "ok" : d.status === "PENDING" ? "warn" : "fail"}>
                      {statusText(d.status)}
                    </Badge>
                  </td>
                  <td className="mono small">{formatServerTime(d.create_time)}</td>
                  <td className="mono small">{formatServerTime(d.last_seen_time)}</td>
                  <td>
                    <button
                      className="btn ghost danger"
                      type="button"
                      disabled={d.status === "DISABLED" || d.current}
                      title={d.current ? "不能吊销正在使用的本机，请到另一台设备或管理控制台操作" : ""}
                      onClick={() => setTarget(d)}
                    >
                      {d.current ? "本机" : d.status === "DISABLED" ? "已吊销" : "吊销"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {target ? (
        <Modal
          title="吊销设备"
          onClose={() => setTarget(null)}
          footer={
            <>
              <button className="btn ghost" type="button" onClick={() => setTarget(null)}>
                取消
              </button>
              <button className="btn danger" type="button" onClick={() => void doDisable()}>
                确认吊销
              </button>
            </>
          }
        >
          <p>
            确认吊销设备 <strong>{target.device_name || target.device_id}</strong>？
          </p>
          <p className="muted small">
            吊销后该设备无法再申请解密授权；如果吊销的是当前设备，本机需要重新注册后才能继续使用。
          </p>
        </Modal>
      ) : null}

      <p className="muted small">
        提示：密钥保险箱条目 {state.agent_key_id ? "已启用" : "未启用"}；设备指纹用于服务端识别设备身份。
      </p>
    </div>
  );
}
