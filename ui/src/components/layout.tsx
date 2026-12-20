import { Component, type ErrorInfo, type ReactNode } from "react";
import { Link } from "react-router";

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="page-header">
      <div>
        <h1>{title}</h1>
        {subtitle && <p className="page-sub">{subtitle}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  );
}

export function Card({
  title,
  subtitle,
  actions,
  children,
  className = "",
  id,
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  id?: string;
}) {
  return (
    <section className={`card ${className}`} id={id} data-card={id}>
      {(title || actions) && (
        <header className="card-head">
          <div>
            {title && <h2>{title}</h2>}
            {subtitle && <p className="card-sub">{subtitle}</p>}
          </div>
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function Metric({
  label,
  value,
  sub,
  tone,
  to,
  hint,
  id,
  text = false,
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  tone?: "critical" | "high" | "medium" | "low" | "ok" | "warn";
  to?: string;
  hint?: string;
  id?: string;
  /** A word or a name rather than a count: drawn smaller so it stays on one line. */
  text?: boolean;
}) {
  const body = (
    <>
      <span className="metric-label">{label}</span>
      <span className={`metric-value${text ? " metric-value-text" : ""}${tone ? ` tone-${tone}` : ""}`}>{value}</span>
      {sub && <span className="metric-sub">{sub}</span>}
    </>
  );
  return to ? (
    <Link to={to} className="metric metric-link" title={hint} data-metric={id ?? label}>
      {body}
    </Link>
  ) : (
    <div className="metric" title={hint} data-metric={id ?? label}>
      {body}
    </div>
  );
}

export function MetricGrid({ children }: { children: ReactNode }) {
  return <div className="metric-grid">{children}</div>;
}

export function EmptyState({
  title,
  children,
  action,
}: {
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="empty" role="status" data-empty="true">
      <h3>{title}</h3>
      {children && <div className="empty-body">{children}</div>}
      {action && <div className="empty-action">{action}</div>}
    </div>
  );
}

export function Loading({ what = "data" }: { what?: string }) {
  return (
    <div className="loading" role="status" aria-live="polite" data-loading="true">
      <span className="spinner" aria-hidden="true" />
      Loading {what}…
    </div>
  );
}

export function ErrorNote({ error, onRetry }: { error: Error; onRetry?: () => void }) {
  return (
    <div className="error-note" role="alert" data-error="true">
      <strong>Could not load this page.</strong>
      <span className="text">{error.message}</span>
      {onRetry && (
        <button type="button" className="btn" onClick={onRetry}>
          Try again
        </button>
      )}
    </div>
  );
}

interface BoundaryState {
  error: Error | null;
}

/** A page that throws shows what happened instead of a blank window. */
export class ErrorBoundary extends Component<{ children: ReactNode; resetKey?: string }, BoundaryState> {
  override state: BoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): BoundaryState {
    return { error };
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("page error:", error, info.componentStack);
  }

  override componentDidUpdate(previous: { resetKey?: string }): void {
    if (this.state.error && previous.resetKey !== this.props.resetKey) this.setState({ error: null });
  }

  override render(): ReactNode {
    if (this.state.error) {
      return (
        <div className="error-note" role="alert" data-error="true">
          <strong>This page failed to draw.</strong>
          <span className="text">{this.state.error.message}</span>
          <button type="button" className="btn" onClick={() => this.setState({ error: null })}>
            Try again
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

/** Waits for an API answer, then draws it. */
export function Async<T>({
  state,
  what,
  children,
}: {
  state: { data: T | null; error: Error | null; loading: boolean; reload: () => void };
  what: string;
  children: (data: T) => ReactNode;
}) {
  if (state.error && !state.data) return <ErrorNote error={state.error} onRetry={state.reload} />;
  if (!state.data) return <Loading what={what} />;
  return <>{children(state.data)}</>;
}
