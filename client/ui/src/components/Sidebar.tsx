import type { ReactNode } from "react";

export type PageKey =
  | "home"
  | "plm"
  | "encrypt"
  | "files"
  | "keys"
  | "teamkeys"
  | "authz"
  | "devices"
  | "settings";

const NAV: { key: PageKey; label: string; icon: string }[] = [
  { key: "home", label: "本地加解密", icon: "M3 10 12 3l9 7v11h-6v-7H9v7H3z" },
  { key: "plm", label: "明文申请", icon: "M12 2 3 6v6q1 7 9 10 8-3 9-10V6z M8 12l3 3 5-6" },
  { key: "files", label: "平台文件", icon: "M3 6V4h7l2 3h9v13H3z M3 10h18" },
  { key: "teamkeys", label: "企业与设备", icon: "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2 M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8 M19 8v6 M22 11h-6" },
  { key: "keys", label: "旧文件密钥", icon: "M14 14a6 6 0 1 0-4-4L3 17v4h4v-3h3z M16 8h.1" },
  { key: "authz", label: "旧文件审批", icon: "M12 2 3 6v6q1 7 9 10 8-3 9-10V6z M8 12l3 3 5-6" },
  { key: "devices", label: "设备管理", icon: "M3 4h18v13H3z M12 17v4m-5 0h10" },
  { key: "settings", label: "设置", icon: "M3 7h4m4 0h10M3 17h10m4 0h4 M7 5h4v4H7z M13 15h4v4h-4z" },
];

interface Props {
  page: PageKey;
  locked?: boolean;
  approvals: number;
  joins: number;
  inbox: number;
  connected: boolean;
  tenant: string;
  onSelect: (p: PageKey) => void;
  username: string;
  server: string;
  /** 租户密钥模式：托管模式下不存在客户端密钥与反向授权 */
  onLogout?: () => void;
  footer?: ReactNode;
}

export default function Sidebar({ approvals, joins, inbox, connected, tenant, locked, page, onSelect, username, server, onLogout, footer }: Props) {
  const advanced = new Set<PageKey>(["keys", "authz", "devices", "files", "settings"]);
  const navButton = (item: (typeof NAV)[number]) => (
          <button
            key={item.key}
            disabled={locked}
            aria-current={page === item.key ? "page" : undefined}
            className={`nav-item${page === item.key ? " active" : ""}`}
            onClick={() => onSelect(item.key)}
            type="button"
          >
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor"
              strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d={item.icon} />
            </svg>
            {item.label}
            {item.key === "plm" && inbox > 0 && <span className="nav-count">{inbox}</span>}
            {item.key === "teamkeys" && joins > 0 && <span className="nav-count">{joins}</span>}
            {item.key === "authz" && approvals > 0 && <span className="nav-count">{approvals}</span>}
          </button>
  );
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-mark">盾</div>
        <div className="brand-text">
          <strong>文件安全助手</strong>
          <span>{tenant}</span>
        </div>
      </div>

      <nav className="nav">
        {NAV.filter(item => !advanced.has(item.key)).map(navButton)}
        <details className="advanced-nav" open={advanced.has(page) || approvals > 0 || undefined}>
          <summary>更多工具{approvals > 0 ? ` · ${approvals} 待审批` : ""}</summary>
          {NAV.filter(item => advanced.has(item.key)).map(navButton)}
        </details>
      </nav>

      <div className="sidebar-footer">
        <div className="user-line" title={username}>
          <span className={connected ? "dot ok" : "dot"} />
          <span className="ellipsis">{username || "未登录"}</span>
        </div>
        <div className="server-line ellipsis" title={server}>
          {connected ? "已连接授权服务" : "无法确认连接"}
        </div>
        {locked && <span className="small">文件处理中，完成后可切换页面</span>}
        {footer}
        {onLogout ? (
          <button className="btn ghost sidebar-logout" type="button" disabled={locked} onClick={onLogout}>
            退出登录 / 切换账号
          </button>
        ) : null}
      </div>
    </aside>
  );
}
