import type { ComponentChildren, JSX } from "preact";
import { useEffect, useRef } from "preact/hooks";
import type { Severity } from "./api";
import { describeError } from "./api";
import { ago, dayAndClock, fullTime, STATUS_LABEL } from "./format";
import { IconRefresh } from "./icons";
import { linkClick } from "./lib";

export function Link(props: { href: string; class?: string; children: ComponentChildren; title?: string }) {
  return (
    <a href={props.href} class={props.class} title={props.title} onClick={(e) => linkClick(e as unknown as MouseEvent, props.href)}>
      {props.children}
    </a>
  );
}

const SEV_LABEL: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

export function SeverityPill({ severity }: { severity: Severity }) {
  return <span class={`sev sev-${severity}`}>{SEV_LABEL[severity] ?? severity}</span>;
}

export function SeverityWord({ severity }: { severity: Severity }) {
  return <span class={`sev-word sev-text-${severity}`}>{SEV_LABEL[severity] ?? severity}</span>;
}

export function StatusText({ status }: { status: string }) {
  return <span class={`status status-${status}`}>{STATUS_LABEL[status] ?? status}</span>;
}

export function Time({ iso, now, relative = false }: { iso: string | null | undefined; now?: number; relative?: boolean }) {
  if (!iso) return <span class="muted">Not yet</span>;
  return (
    <time class="num" dateTime={iso} title={fullTime(iso)}>
      {relative ? ago(iso, now) : dayAndClock(iso)}
    </time>
  );
}

export function Button(
  props: JSX.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "secondary" | "danger"; busy?: boolean },
) {
  const { variant = "secondary", busy, class: cls, disabled, children, ...rest } = props;
  return (
    <button
      type="button"
      {...rest}
      class={`btn btn-${variant} ${cls ?? ""}`}
      disabled={disabled || busy}
      aria-busy={busy ? "true" : undefined}
    >
      {children}
    </button>
  );
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  return (
    <div class="state state-error" role="alert">
      <p>{describeError(error)}</p>
      {onRetry && (
        <Button onClick={onRetry} variant="secondary">
          Retry
        </Button>
      )}
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ComponentChildren }) {
  return (
    <div class="state">
      <p class="state-title">{title}</p>
      {children && <div class="state-body">{children}</div>}
    </div>
  );
}

export function SkeletonRows({ rows = 6 }: { rows?: number }) {
  return (
    <div class="skeleton" aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <div class="skeleton-row" key={i}>
          <span style={{ width: "12%" }} />
          <span style={{ width: `${38 + ((i * 17) % 30)}%` }} />
          <span style={{ width: "14%" }} />
        </div>
      ))}
    </div>
  );
}

export function Updated({ at, loading, onRefresh }: { at: number | undefined; loading: boolean; onRefresh: () => void }) {
  return (
    <div class="updated">
      <span class="muted num">{at ? `Updated ${dayAndClock(new Date(at).toISOString())}` : loading ? "Loading" : ""}</span>
      <button type="button" class="icon-btn" onClick={onRefresh} disabled={loading} aria-label="Refresh" title="Refresh">
        <IconRefresh />
      </button>
    </div>
  );
}

export function Dialog(props: {
  open: boolean;
  onClose: () => void;
  title: string;
  children: ComponentChildren;
  footer: ComponentChildren;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (props.open && !d.open) d.showModal();
    if (!props.open && d.open) d.close();
  }, [props.open]);
  return (
    <dialog
      ref={ref}
      class="dialog"
      onCancel={(e) => {
        e.preventDefault();
        props.onClose();
      }}
      aria-labelledby="dialog-title"
    >
      {props.open && (
        <form
          method="dialog"
          onSubmit={(e) => e.preventDefault()}
          class="dialog-inner"
        >
          <h2 id="dialog-title" class="dialog-title">
            {props.title}
          </h2>
          <div class="dialog-body">{props.children}</div>
          <div class="dialog-footer">{props.footer}</div>
        </form>
      )}
    </dialog>
  );
}

export function Fact({ label, children, mono, wide }: { label: string; children: ComponentChildren; mono?: boolean; wide?: boolean }) {
  return (
    <div class={wide ? "fact fact-wide" : "fact"}>
      <dt>{label}</dt>
      <dd class={mono ? "mono" : undefined}>{children}</dd>
    </div>
  );
}

export function PageHead({ title, sub, actions }: { title: ComponentChildren; sub?: ComponentChildren; actions?: ComponentChildren }) {
  return (
    <header class="page-head">
      <div class="page-head-text">
        <h1>{title}</h1>
        {sub && <p class="page-sub">{sub}</p>}
      </div>
      {actions && <div class="page-actions">{actions}</div>}
    </header>
  );
}
