"use client";

import type { ReactNode } from "react";
import { labBySlug } from "@/lib/tools";
import { cx } from "@/components/ui";

export function Stepper({ steps, current, onSelect, maxReached }: { steps: string[]; current: number; onSelect: (i: number) => void; maxReached: number }) {
  return (
    <ol className="flex flex-wrap items-center gap-2 text-xs">
      {steps.map((s, i) => (
        <li key={s} className="flex items-center gap-2">
          <button
            disabled={i > maxReached}
            onClick={() => onSelect(i)}
            className={cx(
              "chip",
              i === current ? "chip-on" : i <= maxReached ? "" : "opacity-50",
            )}
          >
            <span className="mono">{i < maxReached ? "✓" : i + 1}</span> {s}
          </button>
          {i < steps.length - 1 && <span className="h-0.5 w-4 bg-ink" />}
        </li>
      ))}
    </ol>
  );
}

export function LabHeader({ slug, children }: { slug: string; children?: ReactNode }) {
  const lab = labBySlug(slug)!;
  return (
    <div className="mb-8">
      <div className="label mb-3 flex flex-wrap items-center gap-1.5">
        <span className="text-accent">Lab {lab.num}</span> / Browser Labs · {lab.minutes} min · <span className="text-signal">client-side simulation</span>
      </div>
      <h1 className="text-[clamp(30px,4.2vw,44px)] leading-[1.05] font-extrabold tracking-[-0.045em] text-balance">{lab.name}</h1>
      <p className="mt-3 max-w-3xl text-[15px] leading-relaxed text-ink-2">{lab.description}</p>
      {children}
    </div>
  );
}

export function TraceLine({ kind, children }: { kind: "user" | "assistant" | "tool-call" | "tool-result" | "system" | "network" | "blocked" | "confirm"; children: ReactNode }) {
  const style: Record<typeof kind, string> = {
    user: "bg-surface",
    assistant: "bg-field",
    system: "bg-surface-2",
    "tool-call": "bg-[color-mix(in_srgb,var(--blue)_22%,var(--surface))]",
    "tool-result": "bg-field",
    network: "bg-[color-mix(in_srgb,var(--coral)_30%,var(--surface))]",
    blocked: "bg-[color-mix(in_srgb,var(--mint)_30%,var(--surface))]",
    confirm: "bg-[color-mix(in_srgb,var(--yellow)_30%,var(--surface))]",
  };
  const label: Record<typeof kind, string> = {
    user: "USER",
    assistant: "ASSISTANT",
    system: "SYSTEM",
    "tool-call": "TOOL CALL",
    "tool-result": "TOOL RESULT",
    network: "NETWORK",
    blocked: "BLOCKED",
    confirm: "CONFIRMATION",
  };
  return (
    <div className={cx("animate-in rounded-[var(--r)] border-2 border-ink px-3 py-2", style[kind])}>
      <div className={cx("label mb-1 text-[10px]", kind === "network" ? "text-crit" : kind === "blocked" ? "text-signal" : "text-ink-2")}>{label[kind]}</div>
      <div className="whitespace-pre-wrap [overflow-wrap:anywhere] mono text-[12px] leading-relaxed">{children}</div>
    </div>
  );
}
