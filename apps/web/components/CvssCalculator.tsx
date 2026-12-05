"use client";

import { useMemo, useState } from "react";
import { CVSS31_METRICS, CVSS40_METRICS, cvss31Score, cvss31VectorString, cvss40VectorString, parseCvss31, type Cvss31Vector } from "@openhunt/rules-core";
import { CopyButton, Input, Tabs, cx } from "./ui";

const DEFAULT31: Cvss31Vector = { AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "H", I: "H", A: "H" };
const DEFAULT40: Record<string, string> = { AV: "N", AC: "L", AT: "N", PR: "N", UI: "N", VC: "H", VI: "H", VA: "H", SC: "N", SI: "N", SA: "N" };

function ratingTone(r: string) {
  return r === "Critical" ? "border-2 border-ink bg-coral text-[#141413]" : r === "High" ? "border-2 border-ink bg-orange text-[#141413]" : r === "Medium" ? "border-2 border-ink bg-yellow text-[#141413]" : r === "Low" ? "border-2 border-ink bg-blue text-[#141413]" : "border-2 border-ink bg-surface-2 text-ink-3";
}

export function CvssCalculator({ onChange }: { onChange?: (vector: string, score?: number) => void }) {
  const [ver, setVer] = useState<"3.1" | "4.0">("3.1");
  const [v31, setV31] = useState<Cvss31Vector>(DEFAULT31);
  const [v40, setV40] = useState(DEFAULT40);
  const [paste, setPaste] = useState("");
  const s31 = useMemo(() => cvss31Score(v31), [v31]);
  const vector = ver === "3.1" ? cvss31VectorString(v31) : cvss40VectorString(v40);

  const set31 = (k: keyof Cvss31Vector, val: string) => {
    const next = { ...v31, [k]: val };
    setV31(next);
    const s = cvss31Score(next);
    onChange?.(cvss31VectorString(next), s.score);
  };
  const set40 = (k: string, val: string) => {
    const next = { ...v40, [k]: val };
    setV40(next);
    onChange?.(cvss40VectorString(next));
  };

  const metrics = ver === "3.1" ? CVSS31_METRICS : CVSS40_METRICS;
  const cur = (ver === "3.1" ? v31 : v40) as Record<string, string>;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Tabs
          value={ver}
          onChange={setVer}
          items={[
            { id: "3.1", label: "CVSS v3.1" },
            { id: "4.0", label: "CVSS v4.0" },
          ]}
        />
        <Input
          value={paste}
          placeholder="Paste a CVSS:3.1/… vector"
          className="h-7 w-72 text-xs mono"
          onChange={(e) => {
            setPaste(e.target.value);
            const p = parseCvss31(e.target.value);
            if (p) {
              setVer("3.1");
              setV31(p);
              onChange?.(cvss31VectorString(p), cvss31Score(p).score);
            }
          }}
        />
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        {metrics.map((m) => (
          <div key={m.key}>
            <div className="mb-1 text-[11px] text-ink-3">
              {m.label} <span className="mono">({m.key})</span>
            </div>
            <div className="flex flex-wrap gap-1">
              {m.options.map((o) => (
                <button
                  key={o.v}
                  onClick={() => (ver === "3.1" ? set31(m.key as keyof Cvss31Vector, o.v) : set40(m.key, o.v))}
                  className={cx("chip min-h-7 px-2", cur[m.key] === o.v && "chip-on")}
                >
                  {o.label}
                </button>
              ))}
            </div>
          </div>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-3 rounded-md border border-line bg-bg-2 px-3 py-2">
        {ver === "3.1" ? (
          <>
            <span className={cx("rounded px-2 py-1 mono text-sm font-semibold", ratingTone(s31.rating))}>{s31.score.toFixed(1)}</span>
            <span className="text-sm font-medium">{s31.rating}</span>
            <span className="text-xs text-ink-3">
              Impact {s31.impact} · Exploitability {s31.exploitability}
            </span>
          </>
        ) : (
          <span className="text-xs text-ink-3">v4.0 vector builder, score with the FIRST reference calculator (link below) until the v4 MacroVector table ships here.</span>
        )}
        <code className="ml-auto mono text-xs">{vector}</code>
        <CopyButton text={vector} />
      </div>
      {ver === "4.0" && (
        <a className="text-xs underline underline-offset-2 text-ink-3" href={`https://www.first.org/cvss/calculator/4.0#${vector}`} target="_blank" rel="noopener noreferrer">
          Open this vector in the FIRST CVSS 4.0 calculator ↗
        </a>
      )}
    </div>
  );
}
