"use client";

import { useMemo, useState } from "react";
import { countBySeverity, findingsToSarif, sortFindings, type Finding, type Severity } from "@openhunt/rules-core";
import { Button, Empty, SeverityBadge, cx } from "./ui";
import { downloadText } from "@/lib/download";

const ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export function SeveritySummary({ findings }: { findings: Array<{ severity: Severity }> }) {
  const c = countBySeverity(findings);
  return (
    <div className="flex flex-wrap items-center gap-3 text-xs">
      {ORDER.map((s) => (
        <span key={s} className={cx("inline-flex items-center gap-1.5", c[s] ? "text-ink" : "text-ink-3")}>
          <span className={cx("size-2.5 rounded-full border-[1.5px] border-ink", s === "critical" ? "bg-crit" : s === "high" ? "bg-orange" : s === "medium" ? "bg-yellow" : s === "low" ? "bg-blue" : "bg-surface-2")} />
          <span className="mono font-bold">{c[s]}</span>
          <span className="capitalize text-ink-3">{s}</span>
        </span>
      ))}
    </div>
  );
}

export function FindingsList({
  findings,
  onSelect,
  emptyText = "No issues found.",
  exportName,
  hideInfo: hideInfoDefault = false,
}: {
  findings: Finding[];
  onSelect?: (f: Finding) => void;
  emptyText?: string;
  exportName?: string;
  hideInfo?: boolean;
}) {
  const [hideInfo, setHideInfo] = useState(hideInfoDefault);
  const [open, setOpen] = useState<number | null>(null);
  const sorted = useMemo(() => sortFindings(findings).filter((f) => !hideInfo || f.severity !== "info"), [findings, hideInfo]);
  const infoCount = findings.filter((f) => f.severity === "info").length;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <SeveritySummary findings={findings} />
        <div className="flex items-center gap-1">
          {infoCount > 0 && (
            <Button size="sm" variant="ghost" onClick={() => setHideInfo(!hideInfo)}>
              {hideInfo ? `Show ${infoCount} info` : "Hide info"}
            </Button>
          )}
          {exportName && findings.length > 0 && (
            <>
              <Button size="sm" variant="ghost" onClick={() => downloadText(`${exportName}.sarif`, findingsToSarif(findings, "OpenHunt", exportName), "application/json")}>
                SARIF
              </Button>
              <Button size="sm" variant="ghost" onClick={() => downloadText(`${exportName}.md`, findingsToMarkdown(findings, exportName), "text/markdown")}>
                Markdown
              </Button>
            </>
          )}
        </div>
      </div>
      {sorted.length === 0 ? (
        <Empty>{emptyText}</Empty>
      ) : (
        <ul className="card-flat divide-y-2 divide-ink overflow-hidden">
          {sorted.map((f, i) => (
            <li key={`${f.ruleId}-${f.line}-${i}`} className="animate-in">
              <button
                className="flex w-full items-start gap-3 px-3 py-2.5 text-left hover:bg-hover"
                onClick={() => {
                  setOpen(open === i ? null : i);
                  onSelect?.(f);
                }}
              >
                <SeverityBadge severity={f.severity} />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-baseline gap-x-2">
                    <span className="text-[14px] font-bold">{f.title}</span>
                    {f.line !== undefined && <span className="mono text-[11px] text-ink-3">L{f.line}</span>}
                    {f.cwe && <span className="mono text-[11px] text-ink-3">{f.cwe}</span>}
                  </div>
                  {f.snippet && <div className="mt-1 truncate mono text-[12px] text-ink-2">{f.snippet}</div>}
                </div>
                <span className="mono text-[10px] text-ink-3 hidden sm:block">{f.ruleId}</span>
              </button>
              {open === i && (
                <div className="space-y-2 border-t-2 border-ink bg-field px-3 py-3 text-sm sm:pl-[96px]">
                  {f.message && <p className="text-ink-2">{f.message}</p>}
                  {f.fix && (
                    <p>
                      <span className="font-semibold text-signal">Fix: </span>
                      <span className="text-ink-2">{f.fix}</span>
                    </p>
                  )}
                  {f.snippet && <pre className="overflow-x-auto rounded-[var(--r)] border-2 border-ink bg-surface p-2 mono text-[12px]">{f.snippet}</pre>}
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function findingsToMarkdown(findings: Finding[], title: string): string {
  const rows = sortFindings(findings).map((f) => `| ${f.severity.toUpperCase()} | ${f.title.replace(/\|/g, "\\|")} | ${f.line ?? ""} | ${f.cwe ?? ""} | \`${f.ruleId}\` |`);
  const details = sortFindings(findings)
    .map((f) => `### ${f.title}\n- **Severity:** ${f.severity}${f.line ? `\n- **Line:** ${f.line}` : ""}${f.cwe ? `\n- **CWE:** ${f.cwe}` : ""}${f.message ? `\n\n${f.message}` : ""}${f.snippet ? `\n\n\`\`\`\n${f.snippet}\n\`\`\`` : ""}${f.fix ? `\n\n**Fix:** ${f.fix}` : ""}`)
    .join("\n\n");
  return `# OpenHunt report: ${title}\n\n_Generated locally at openhunt.si on ${new Date().toISOString()}. 0 bytes uploaded._\n\n| Severity | Finding | Line | CWE | Rule |\n|---|---|---|---|---|\n${rows.join("\n")}\n\n${details}\n`;
}
