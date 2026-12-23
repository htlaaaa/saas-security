import { useCallback, useEffect, useState } from "react";
import Sidebar, { type PageKey } from "./components/Sidebar";
import { Alert, Spinner } from "./components/ui";
import Portable from "./pages/Portable";
import Devices from "./pages/Devices";

import Files from "./pages/Files";
import Authorization from "./pages/Authorization";
import KeyManagement from "./pages/KeyManagement";
import Login from "./pages/Login";
import Settings from "./pages/Settings";
import TeamKeys from "./pages/TeamKeys";
import { api, describeError } from "./services/api";
import { loadState, logout } from "./services/auth";
import type { StateInfo } from "./services/types";

export default function App() {
  const [state, setState] = useState<StateInfo | null>(null);
  const [uploadBusy, setUploadBusy] = useState(false);
  const [page, setPage] = useState<PageKey>("home");
  const [error, setError] = useState("");

  const refresh = useCallback(async () => {
    try {
      setState(await loadState());
      setError("");
    } catch (e) {
      setError(describeError(e));
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // 只更新授权通道，避免刷新整个工作台、覆盖正在编辑的内容。
  useEffect(() => {
    if (!state?.connected || uploadBusy || page === "authz") return;
    let disposed = false;
    let updating = false;
    const timer = window.setInterval(async () => {
      if (updating) return;
      updating = true;
      try {
        const shared = await api.sharedKeyStatus();
        if (!disposed) setState(prev => prev && { ...prev, shared, tenant_mode: shared.tenantMode });
        const channel = await api.channelStatus().catch(() => null);
        if (!disposed) setState(prev => prev && { ...prev, channel, pending_approvals: channel?.pending.length ?? 0 });
      } catch {
        if (!disposed) setState(prev => prev && { ...prev, shared: null, channel: null });
      } finally {
        updating = false;
      }
    }, 5000);
    return () => {
      disposed = true;
      window.clearInterval(timer);
    };
  }, [state?.connected, state?.profile.device_id, uploadBusy, page]);

  const onLogout = async () => {
    try {
      await logout();
    } catch (e) {
      setError(describeError(e));
    }
    setPage("home");
    await refresh();
  };

  if (!state) {
    return (
      <div className="boot">
        <Spinner text="正在启动客户端" />
        {error ? <Alert tone="fail">{error}</Alert> : null}
      </div>
    );
  }

  if (!state.connected) {
    return <Login state={state} onDone={() => void refresh()} />;
  }

  const selected = page;

  return (
    <div className="app">
      <Sidebar
        page={selected}
        locked={uploadBusy}
        tenant={state.profile.tenant_code}
        connected={!!state.shared}
        inbox={(state.shared?.plmRequests?.length || 0) + (state.shared?.deliveries?.length || 0)}
        approvals={state.pending_approvals}
        joins={state.shared?.requests?.length || 0}
        onSelect={setPage}
        username={state.profile.username}
        server={state.profile.server_url}
        onLogout={() => void onLogout()}
      />
      <main className="main">
        {error ? <Alert tone="fail">{error}</Alert> : null}
        {selected === "home" || selected === "plm" ? (
          <Portable state={state} approvals={selected === "plm"} navigate={setPage} refresh={refresh} onBusy={setUploadBusy} />
        ) : null}
        {selected === "files" ? <Files onBusy={setUploadBusy} state={state} onRefresh={() => void refresh()} /> : null}
        {selected === "teamkeys" ? (
          <TeamKeys state={state} onRefresh={() => void refresh()} />
        ) : null}
        {selected === "keys" ? (
          <KeyManagement state={state} onRefresh={() => void refresh()} />
        ) : null}
        {selected === "authz" ? (
          <Authorization state={state} onRefresh={() => void refresh()} />
        ) : null}
        {selected === "devices" ? <Devices state={state} onRefresh={() => void refresh()} /> : null}
        {selected === "settings" ? (
          <Settings state={state} onRefresh={() => void refresh()} onLogout={() => void onLogout()} />
        ) : null}
      </main>
    </div>
  );
}
