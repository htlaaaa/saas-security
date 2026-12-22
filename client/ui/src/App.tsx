import { useCallback, useEffect, useState } from "react";
import Sidebar, { type PageKey } from "./components/Sidebar";
import { Alert, Spinner } from "./components/ui";
import Dashboard from "./pages/Dashboard";
import Devices from "./pages/Devices";
import Encrypt from "./pages/Encrypt";
import Files from "./pages/Files";
import Authorization from "./pages/Authorization";
import KeyManagement from "./pages/KeyManagement";
import Login from "./pages/Login";
import Settings from "./pages/Settings";
import { describeError } from "./services/api";
import { loadState, logout } from "./services/auth";
import type { StateInfo } from "./services/types";

export default function App() {
  const [state, setState] = useState<StateInfo | null>(null);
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

  // 平台托管租户下不存在客户端密钥与反向授权，页面不可进入
  const selected: PageKey =
    state.tenant_mode && state.tenant_mode !== "CLIENT_MANAGED"
      && (page === "keys" || page === "authz")
      ? "home"
      : page;

  return (
    <div className="app">
      <Sidebar
        page={selected}
        onSelect={setPage}
        username={state.profile.username}
        server={state.profile.server_url}
        tenantMode={state.tenant_mode || state.key_mode}
        onLogout={() => void onLogout()}
      />
      <main className="main">
        {error ? <Alert tone="fail">{error}</Alert> : null}
        {selected === "home" ? (
          <Dashboard state={state} onRefresh={() => void refresh()} onNavigate={setPage} />
        ) : null}
        {selected === "encrypt" ? (
          <Encrypt state={state} onNavigate={setPage} onRefresh={() => void refresh()} />
        ) : null}
        {selected === "files" ? <Files state={state} onRefresh={() => void refresh()} /> : null}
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
