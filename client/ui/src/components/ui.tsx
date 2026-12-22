import type { ReactNode } from "react";

export function PageHeader({
  title,
  desc,
  actions,
}: {
  title: string;
  desc?: string;
  actions?: ReactNode;
}) {
  return (
    <header className="page-header">
      <div>
        <h1>{title}</h1>
        {desc ? <p className="muted">{desc}</p> : null}
      </div>
      {actions ? <div className="header-actions">{actions}</div> : null}
    </header>
  );
}

export function Badge({ tone, children }: { tone: "ok" | "warn" | "fail" | "info"; children: ReactNode }) {
  return <span className={`badge ${tone}`}>{children}</span>;
}

export function ProgressBar({
  done,
  total,
  label,
}: {
  done: number;
  total: number;
  label?: string;
}) {
  const percent = total > 0 ? Math.min(100, Math.round((done / total) * 100)) : 0;
  const indeterminate = total === 0;
  return (
    <div className="progress-wrap">
      <div className={`progress${indeterminate ? " indeterminate" : ""}`}>
        <div className="progress-inner" style={{ width: indeterminate ? "100%" : `${percent}%` }} />
      </div>
      <span className="progress-text">
        {label ? `${label} ` : ""}
        {indeterminate ? "" : `${percent}%`}
      </span>
    </div>
  );
}

export function Modal({
  title,
  children,
  onClose,
  footer,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
  footer?: ReactNode;
}) {
  return (
    <div className="modal-mask" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <h3>{title}</h3>
          <button className="icon-btn" onClick={onClose} type="button" aria-label="关闭">
            ×
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer ? <div className="modal-foot">{footer}</div> : null}
      </div>
    </div>
  );
}

export function Alert({ tone, children }: { tone: "ok" | "fail" | "info" | "warn"; children: ReactNode }) {
  return <div className={`alert ${tone}`}>{children}</div>;
}

export function Empty({ text }: { text: string }) {
  return <div className="empty">{text}</div>;
}

export function Spinner({ text }: { text?: string }) {
  return (
    <span className="spinner-wrap">
      <span className="spinner" />
      {text ? <span className="muted">{text}</span> : null}
    </span>
  );
}
