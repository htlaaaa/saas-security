import type { ReactNode } from "react";

export type PageKey =
  | "home"
  | "encrypt"
  | "files"
  | "keys"
  | "authz"
  | "devices"
  | "settings";

const NAV: { key: PageKey; label: string; icon: string }[] = [
  { key: "home", label: "首页", icon: "⌂" },
  { key: "encrypt", label: "文件加密", icon: "⊕" },
  { key: "files", label: "我的文件", icon: "▤" },
  { key: "keys", label: "密钥管理", icon: "⚿" },
  { key: "authz", label: "授权中心", icon: "✓" },
  { key: "devices", label: "设备管理", icon: "◈" },
  { key: "settings", label: "设置", icon: "⚙" },
];

interface Props {
  page: PageKey;
  onSelect: (p: PageKey) => void;
  username: string;
  server: string;
  /** 租户密钥模式：托管模式下不存在客户端密钥与反向授权 */
  tenantMode?: string;
  onLogout?: () => void;
  footer?: ReactNode;
}

export default function Sidebar({ page, onSelect, username, server, tenantMode, onLogout, footer }: Props) {
  const selfManaged = tenantMode === "CLIENT_MANAGED";
  const nav = NAV.filter((item) =>
    selfManaged ? true : item.key !== "keys" && item.key !== "authz",
  );
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-mark">PLM</div>
        <div className="brand-text">
          <strong>文件安全客户端</strong>
          <span>Security Client</span>
        </div>
      </div>

      <nav className="nav">
        {nav.map((item) => (
          <button
            key={item.key}
            className={`nav-item${page === item.key ? " active" : ""}`}
            onClick={() => onSelect(item.key)}
            type="button"
          >
            <span className="nav-icon">{item.icon}</span>
            {item.label}
          </button>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div className="user-line" title={username}>
          <span className="dot ok" />
          <span className="ellipsis">{username || "未登录"}</span>
        </div>
        <div className="server-line ellipsis" title={server}>
          {server || "未连接服务端"}
        </div>
        {tenantMode ? (
          <div className="muted small">
            {tenantMode === "CLIENT_MANAGED" ? "客户端自管密钥" : "服务端托管密钥"}
          </div>
        ) : null}
        {footer}
        {onLogout ? (
          <button className="btn ghost sidebar-logout" type="button" onClick={onLogout}>
            退出登录 / 切换账号
          </button>
        ) : null}
      </div>
    </aside>
  );
}
