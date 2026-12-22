import { useState } from "react";
import { Alert, Spinner } from "../components/ui";
import { checkHealth, login } from "../services/auth";
import { describeError } from "../services/api";
import type { StateInfo } from "../services/types";

interface Props {
  state: StateInfo;
  onDone: () => void;
}

export default function Login({ state, onDone }: Props) {
  const p = state.profile;
  const [server, setServer] = useState(p.server_url || "http://localhost:18090");
  const [tenant, setTenant] = useState(p.tenant_code || "");
  const [username, setUsername] = useState(p.username || "");
  const [password, setPassword] = useState("");
  const [deviceName, setDeviceName] = useState(p.device_name || "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [health, setHealth] = useState("");

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      await login({ server, tenant, username, password, deviceName });
      setPassword("");
      onDone();
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  };

  const probe = async () => {
    setHealth("检测中…");
    const r = await checkHealth();
    setHealth(r.text);
  };

  return (
    <div className="login-page">
      <form className="login-card" onSubmit={submit}>
        <div className="login-head">
          <div className="brand-mark large">PLM</div>
          <div>
            <h1>PLM 文件安全客户端</h1>
            <p className="muted">本地加密 · 授权解密 · 设备绑定</p>
          </div>
        </div>

        {error ? <Alert tone="fail">{error}</Alert> : null}

        <label className="field">
          <span>Security Server 地址</span>
          <input
            value={server}
            onChange={(e) => setServer(e.target.value)}
            placeholder="http://localhost:18090"
            autoComplete="off"
          />
        </label>

        <div className="field-row">
          <label className="field">
            <span>企业编码</span>
            <input value={tenant} onChange={(e) => setTenant(e.target.value)} placeholder="tenant-A" />
          </label>
          <label className="field">
            <span>设备名称</span>
            <input
              value={deviceName}
              onChange={(e) => setDeviceName(e.target.value)}
              placeholder="默认使用计算机名"
            />
          </label>
        </div>

        <label className="field">
          <span>用户名</span>
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            placeholder="登录账号"
          />
        </label>

        <label className="field">
          <span>密码</span>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            placeholder="登录密码"
          />
        </label>

        <div className="login-actions">
          <button className="btn primary" type="submit" disabled={busy}>
            {busy ? <Spinner text="登录中" /> : "登录"}
          </button>
          <button className="btn ghost" type="button" onClick={probe} disabled={busy}>
            测试连接
          </button>
        </div>

        {health ? <div className="muted small">{health}</div> : null}

        <p className="hint">
          首次登录会自动在本机生成设备密钥并注册设备；私钥使用 Windows DPAPI 保护，不会上传到服务端。
          {p.device_id ? ` 当前本机已注册设备 ${p.device_id}。` : ""}
        </p>
      </form>
    </div>
  );
}
