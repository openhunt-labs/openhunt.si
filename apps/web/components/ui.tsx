"use client";

import { useState, type ButtonHTMLAttributes, type ReactNode, type TextareaHTMLAttributes, type InputHTMLAttributes, type SelectHTMLAttributes } from "react";
import type { Severity } from "@openhunt/rules-core";
import { cx } from "@/lib/cx";

export { cx };

type Variant = "primary" | "secondary" | "ghost" | "danger" | "yellow";

export function Button({ variant = "secondary", size = "md", className, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; size?: "sm" | "md" | "lg" }) {
  return <button {...rest} className={cx("btn", `btn-${variant}`, size === "sm" && "btn-sm", size === "lg" && "btn-lg", className)} />;
}

export function Card({ children, className, title, actions }: { children: ReactNode; className?: string; title?: ReactNode; actions?: ReactNode }) {
  return (
    <section className={cx("card-flat min-w-0", className)}>
      {(title || actions) && (
        <header className="flex min-h-11 flex-wrap items-center justify-between gap-x-3 gap-y-1.5 border-b-2 border-ink px-4 py-2">
          <div className="label text-ink">{title}</div>
          <div className="flex flex-wrap items-center gap-1.5">{actions}</div>
        </header>
      )}
      {children}
    </section>
  );
}

export function Badge({ children, className, tone = "neutral" }: { children: ReactNode; className?: string; tone?: "neutral" | "signal" | "warn" | "crit" }) {
  return (
    <span
      className={cx(
        "mono inline-flex items-center gap-1 rounded-[3px] border-[1.5px] px-1.5 py-0.5 text-[10.5px] leading-none font-semibold uppercase tracking-[0.03em]",
        tone === "neutral" && "border-ink-3 text-ink-2",
        tone === "signal" && "border-signal bg-signal-soft text-signal",
        tone === "warn" && "border-med text-med",
        tone === "crit" && "border-crit bg-[var(--danger-soft)] text-crit",
        className,
      )}
    >
      {children}
    </span>
  );
}

const SEV_STYLE: Record<Severity, string> = {
  critical: "bg-crit text-white border-crit",
  high: "bg-orange text-[#141413] border-ink",
  medium: "bg-yellow text-[#141413] border-ink",
  low: "bg-blue text-[#141413] border-ink",
  info: "bg-transparent text-ink-3 border-ink-4",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={cx("mono inline-flex w-[70px] shrink-0 justify-center rounded-[3px] border-[1.5px] px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-[0.04em]", SEV_STYLE[severity])}>{severity}</span>;
}

export function TextArea({ className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea spellCheck={false} autoComplete="off" autoCorrect="off" autoCapitalize="off" {...rest} className={cx("field code-area block w-full resize-y p-3", className)} />;
}

export function Input({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return <input spellCheck={false} autoComplete="off" {...rest} className={cx("field h-9 w-full px-3 text-sm", className)} />;
}

export function Select({ className, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select {...rest} className={cx("field h-9 px-2 text-sm font-semibold", className)}>
      {children}
    </select>
  );
}

export function Label({ children, hint }: { children: ReactNode; hint?: ReactNode }) {
  return (
    <div className="mb-1.5 flex items-baseline justify-between gap-2">
      <span className="label">{children}</span>
      {hint && <span className="text-[11px] text-ink-3">{hint}</span>}
    </div>
  );
}

export function Tabs<T extends string>({ value, onChange, items, className }: { value: T; onChange: (v: T) => void; items: Array<{ id: T; label: ReactNode }>; className?: string }) {
  return (
    <div className={cx("inline-flex flex-wrap gap-1.5", className)} role="tablist">
      {items.map((it) => (
        <button key={it.id} role="tab" aria-selected={value === it.id} onClick={() => onChange(it.id)} className={cx("chip", value === it.id && "chip-on")}>
          {it.label}
        </button>
      ))}
    </div>
  );
}

export function CopyButton({ text, label = "Copy", className }: { text: string | (() => string); label?: string; className?: string }) {
  const [done, setDone] = useState(false);
  return (
    <Button
      size="sm"
      variant="ghost"
      className={className}
      onClick={async () => {
        await navigator.clipboard.writeText(typeof text === "function" ? text() : text);
        setDone(true);
        setTimeout(() => setDone(false), 1200);
      }}
    >
      {done ? "Copied" : label}
    </Button>
  );
}

export function Toggle({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label: ReactNode }) {
  return (
    <label className="inline-flex cursor-pointer items-center gap-2 text-[13px] font-medium text-ink-2 select-none" onClick={() => onChange(!checked)}>
      <span
        role="switch"
        aria-checked={checked}
        tabIndex={0}
        onKeyDown={(e) => (e.key === " " || e.key === "Enter") && (e.preventDefault(), onChange(!checked))}
        className={cx("relative h-[22px] w-10 shrink-0 rounded-[var(--r)] border-2 border-ink transition-colors", checked ? "bg-accent" : "bg-field")}
      >
        <span className={cx("absolute top-[2px] size-3.5 rounded-[3px] border-2 border-ink transition-all", checked ? "left-[20px] bg-ink" : "left-[2px] bg-surface")} />
      </span>
      {label}
    </label>
  );
}

export function KV({ rows, className }: { rows: Array<[ReactNode, ReactNode]>; className?: string }) {
  return (
    <dl className={cx("grid grid-cols-[minmax(110px,max-content)_1fr] gap-x-4 gap-y-1.5 text-sm", className)}>
      {rows.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="label pt-0.5 text-ink-3">{k}</dt>
          <dd className="min-w-0 break-words mono text-[12.5px]">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="flex min-h-28 items-center justify-center rounded-[var(--r-lg)] border-2 border-dashed border-ink-4 px-4 py-8 text-center text-sm text-ink-3">{children}</div>;
}

export function Spinner() {
  return <span className="inline-block size-3.5 animate-spin rounded-full border-2 border-ink-4 border-t-ink" aria-label="Loading" />;
}

export function ErrorNote({ children }: { children: ReactNode }) {
  return <div className="rounded-[var(--r)] border-2 border-crit bg-[var(--danger-soft)] px-3 py-2 text-sm font-medium text-crit">{children}</div>;
}

export function Note({ children, tone = "neutral" }: { children: ReactNode; tone?: "neutral" | "signal" }) {
  return (
    <div className={cx("rounded-[var(--r)] border-2 px-3 py-2 text-[12.5px] leading-relaxed", tone === "signal" ? "border-signal bg-signal-soft text-ink" : "border-line bg-surface-2/50 text-ink-2")}>
      {children}
    </div>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="kbd">{children}</kbd>;
}

export function SectionHead({ children, action, className }: { children: ReactNode; action?: ReactNode; className?: string }) {
  return (
    <div className={cx("mb-4 flex items-center gap-4", className)}>
      <h2 className="shrink-0 text-[19px] leading-none font-bold tracking-[-0.025em]">{children}</h2>
      <div className="h-0.5 flex-1 bg-ink" />
      {action}
    </div>
  );
}

export function PageHead({ label, title, children }: { label: ReactNode; title: ReactNode; children?: ReactNode; cat?: string }) {
  return (
    <header className="mb-10">
      <div className="label mb-3 flex items-center gap-2">
        <span className="size-2 bg-accent" />
        {label}
      </div>
      <h1 className="text-[clamp(32px,4.4vw,48px)] leading-[1.02] font-extrabold tracking-[-0.045em] text-balance">{title}</h1>
      {children && <div className="mt-4 max-w-2xl text-[16px] leading-relaxed text-ink-2">{children}</div>}
    </header>
  );
}
