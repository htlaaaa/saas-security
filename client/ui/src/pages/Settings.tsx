import { useCallback, useEffect, useState } from "react";
import { Alert, Badge, PageHeader, Spinner } from "../components/ui";
import { api, describeError } from "../services/api";
import { rename } from "../services/device";
import { formatSize } from "../services/format";
import type { CacheInfo, StateInfo } from "../services/types";

interface Props {
  state: StateInfo;
  onRefresh: () => void;
  onLogout: () => void;
}

export default function Settings({ state, onRefresh, onLogout }: Props) {
  const [cache, setCache] = useState<CacheInfo | null>(null);
  const [name, setName] = useState(state.profile.device_name);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const loadCache = useCallback(async () => {
    try {
      setCache(await api.cacheInfo());
    } catch (e) {
      setError(describeError(e));
    }
  }, []);

  useEffect(() => {
    void loadCache();
  }, [loadCache]);

  const saveName = async () => {
    setBusy("name");
    setError("");
    setNotice("");
    try {
      await rename(name);
      setNotice("设备名称已保存（本地生效，下次设备注册时同步到服务端）");
      onRefresh();
    } catch (e) {
      setError(describeError(e));
    } finally {
      setBusy("");
    }
  };

  const clearCache = async () => {
    setBusy("cache");
    setError("");
    setNotice("");
    try {
      const n = await api.clearCache();
      setNotice(`已清理 ${n} 个临时密文文件`);
      await loadCache();
    } catch (e) {
      setError(describeError(e));
    } finally {
      setBusy("");
    }
  };

  return (
    <div className="page">
      <PageHeader title="设置" desc="连接、设备与本地数据管理" />

      {error ? <Alert tone="fail">{error}</Alert> : null}
      {notice ? <Alert tone="ok">{notice}</Alert> : null}

      <section className="card">
        <h2 className="card-title">Security Server</h2>
        <dl className="kv">
          <div>
            <dt>服务端地址</dt>
            <dd className="mono">{state.profile.server_url}</dd>
          </div>
          <div>
            <dt>企业编码</dt>
            <dd className="mono">{state.profile.tenant_code}</dd>
          </div>
          <div>
            <dt>登录用户</dt>
            <dd>{state.profile.username}</dd>
          </div>
        </dl>
        <p className="muted small mt12">服务端地址在登录页修改；修改后需要重新登录。</p>
      </section>

      <section className="card">
        <h2 className="card-title">设备</h2>
        <div className="row-actions">
          <input
            className="w220"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="设备显示名称"
          />
          <button className="btn ghost" type="button" onClick={() => void saveName()} disabled={busy === "name"}>
            {busy === "name" ? "保存中…" : "保存设备名称"}
          </button>
        </div>
        <p className="muted small mt12">
          设备 ID：<span className="mono">{state.profile.device_id || "-"}</span>
        </p>
      </section>

      <section className="card">
        <h2 className="card-title">密钥归属</h2>
        <div className="kv">
          <div>
            <dt>本端上传</dt>
            <dd>
              <Badge tone="warn">客户自管（本机 KEK）</Badge>
              <div className="muted small">
                加密模式由文件使用的 KEK 决定：客户端上传恒用本机 KEK，平台托管文件由服务端 KEK 加解密。
              </div>
            </dd>
          </div>
          <div>
            <dt>执行端</dt>
            <dd>
              <div className="muted small">
                客户自管文件：上传前在本机加密，服务端取明文需经本机授权。
                平台托管文件：由服务端加密与解密，本机只下载明文。
              </div>
            </dd>
          </div>
        </div>
      </section>

      <section className="card">
        <h2 className="card-title">本地数据</h2>
        {cache ? (
          <dl className="kv">
            <div>
              <dt>数据目录</dt>
              <dd className="mono small">{cache.home}</dd>
            </div>
            <div>
              <dt>临时密文缓存</dt>
              <dd>{formatSize(cache.cache_bytes)}</dd>
            </div>
            <div>
              <dt>操作记录库</dt>
              <dd>{formatSize(cache.db_bytes)}</dd>
            </div>
          </dl>
        ) : (
          <Spinner text="读取本地数据信息" />
        )}
        <div className="row-actions mt12">
          <button className="btn ghost" type="button" onClick={() => void clearCache()} disabled={busy === "cache"}>
            {busy === "cache" ? "清理中…" : "清理临时密文缓存"}
          </button>
          <button className="btn ghost" type="button" onClick={() => void loadCache()}>
            重新统计
          </button>
        </div>
        <p className="muted small mt12">
          操作记录只保存文件 ID、名称、大小与结果，不保存 Token、私钥或任何密钥材料。
        </p>
      </section>

      <section className="card">
        <h2 className="card-title">会话</h2>
        <div className="row-actions">
          <button className="btn danger" type="button" onClick={onLogout}>
            退出登录
          </button>
        </div>
        <p className="muted small mt12">
          退出登录会清除本机会话令牌（DPAPI 保护），已注册设备与本地密钥保险箱保留。
        </p>
      </section>

      <section className="card">
        <h2 className="card-title">关于</h2>
        <dl className="kv">
          <div>
            <dt>客户端版本</dt>
            <dd className="mono">{state.version}</dd>
          </div>
          <div>
            <dt>加密格式</dt>
            <dd>TRD1 · AES-256-GCM（64KB 分块）</dd>
          </div>
          <div>
            <dt>本机密钥保护</dt>
            <dd>
              设备私钥 {state.device_protected_by_os ? "DPAPI" : "未启用"} · KeyAgent{" "}
              {state.agent_protected_by_os ? "DPAPI" : "未启用"}
            </dd>
          </div>
        </dl>
      </section>
    </div>
  );
}
