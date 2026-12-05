"use client";

import { useEffect, useMemo, useRef } from "react";
import type { Finding, Severity } from "@openhunt/rules-core";
import { cx } from "./ui";

const LINE_TONE: Record<Severity, string> = {
  critical: "bg-coral/35 border-l-crit",
  high: "bg-orange/35 border-l-high",
  medium: "bg-yellow/40 border-l-med",
  low: "bg-blue/20 border-l-low",
  info: "bg-bg-3 border-l-line-2",
};
const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export function CodeView({ code, findings, focusLine, maxHeight = 520 }: { code: string; findings: Finding[]; focusLine?: number; maxHeight?: number }) {
  const lines = useMemo(() => code.split("\n"), [code]);
  const byLine = useMemo(() => {
    const m = new Map<number, Severity>();
    for (const f of findings) if (f.line && (!m.has(f.line) || RANK[f.severity] < RANK[m.get(f.line)!])) m.set(f.line, f.severity);
    return m;
  }, [findings]);
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!focusLine || !box.current) return;
    const el = box.current.querySelector<HTMLElement>(`[data-line="${focusLine}"]`);
    if (el) box.current.scrollTo({ top: el.offsetTop - 80, behavior: "smooth" });
  }, [focusLine]);

  return (
    <div ref={box} className="code-area relative overflow-auto rounded-[var(--r)] border-2 border-ink bg-field" style={{ maxHeight }}>
      <table className="w-full border-collapse">
        <tbody>
          {lines.map((l, i) => {
            const sev = byLine.get(i + 1);
            return (
              <tr key={i} data-line={i + 1} className={cx("border-l-4", sev ? LINE_TONE[sev] : "border-l-transparent", focusLine === i + 1 && "outline outline-1 outline-ink-3")}>
                <td className="w-10 select-none pr-3 pl-2 text-right align-top text-[11px] text-ink-3">{i + 1}</td>
                <td className="whitespace-pre pr-4">{l || " "}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
