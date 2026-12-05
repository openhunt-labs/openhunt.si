"use client";

import { useMemo, useState } from "react";
import { buildAdvisory, parseSarif, type AdvisoryInput, type SarifResultRow, type Severity } from "@openhunt/rules-core";
import { SourceInput } from "@/components/SourceInput";
import { SeveritySummary } from "@/components/Findings";
import { CvssCalculator } from "@/components/CvssCalculator";
import { CoffeeBanner } from "@/components/Promo";
import { Button, Card, CopyButton, Empty, ErrorNote, Input, Label, Select, SeverityBadge, Tabs, TextArea, cx } from "@/components/ui";
import { useHandoff } from "@/lib/use-handoff";
import { downloadText } from "@/lib/download";

type Status = "open" | "confirmed" | "false-positive" | "wont-fix";

export default function SarifViewer() {
  const [text, setText] = useState("");
  const [filename, setFilename] = useState<string | undefined>();
  const [sev, setSev] = useState<Severity | "all">("all");
  const [tool, setTool] = useState("all");
  const [q, setQ] = useState("");
  const [sel, setSel] = useState<SarifResultRow | null>(null);
  const [status, setStatus] = useState<Record<string, Status>>({});
  const [mode, setMode] = useState<"triage" | "advisory">("triage");

  useHandoff("sarif-viewer", (h) => {
    if (h.text) {
      setText(h.text);
      setFilename(h.filename);
    }
  });

  const parsed = useMemo(() => {
    if (!text.trim()) return { rows: [] as SarifResultRow[], error: "" };
    try {
      return { rows: parseSarif(text), error: "" };
    } catch (e) {
      return { rows: [] as SarifResultRow[], error: (e as Error).message };
    }
  }, [text]);
  const tools = [...new Set(parsed.rows.map((r) => r.tool))];
  const rows = parsed.rows.filter(
    (r) => (sev === "all" || r.severity === sev) && (tool === "all" || r.tool === tool) && (!q || `${r.ruleId} ${r.message} ${r.file}`.toLowerCase().includes(q.toLowerCase())),
  );

  const exportTriage = () => {
    const lines = parsed.rows.map((r) => `| ${r.severity} | ${status[r.id] ?? "open"} | \`${r.ruleId}\` | ${r.file ?? ""}:${r.startLine ?? ""} | ${r.message.replace(/\|/g, "\\|").slice(0, 140)} |`);
    downloadText("triage.md", `# SARIF triage: ${filename ?? "report"}\n\n| Severity | Status | Rule | Location | Message |\n|---|---|---|---|---|\n${lines.join("\n")}\n`, "text/markdown");
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <Tabs
          value={mode}
          onChange={setMode}
          items={[
            { id: "triage", label: "SARIF triage" },
            { id: "advisory", label: "CVSS & advisory builder" },
          ]}
        />
      </div>
      {mode === "triage" ? (
        <>
          <SourceInput label=".sarif file" value={text} filename={filename} onChange={(v, n) => (setText(v), setFilename(n), setSel(null))} rows={6} accept=".sarif,.json" placeholder="Drop a .sarif file from Semgrep, CodeQL, Snyk, Trivy, Checkov, gitleaks or OpenHunt" />
          {parsed.error && <ErrorNote>{parsed.error}</ErrorNote>}
          {parsed.rows.length > 0 && (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <SeveritySummary findings={parsed.rows} />
                <div className="ml-auto flex flex-wrap items-center gap-2">
                  <Select value={sev} onChange={(e) => setSev(e.target.value as Severity | "all")} className="h-8 text-xs">
                    <option value="all">All severities</option>
                    {["critical", "high", "medium", "low", "info"].map((s) => (
                      <option key={s}>{s}</option>
                    ))}
                  </Select>
                  {tools.length > 1 && (
                    <Select value={tool} onChange={(e) => setTool(e.target.value)} className="h-8 text-xs">
                      <option value="all">All tools</option>
                      {tools.map((t) => (
                        <option key={t}>{t}</option>
                      ))}
                    </Select>
                  )}
                  <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search…" className="h-8 w-48 text-xs" />
                  <Button size="sm" onClick={exportTriage}>
                    Export triage
                  </Button>
                </div>
              </div>
              <div className="grid gap-6 lg:grid-cols-[1fr_420px]">
                <ul className="max-h-[640px] divide-y divide-line overflow-auto rounded-md border border-line">
                  {rows.map((r) => (
                    <li key={r.id}>
                      <button onClick={() => setSel(r)} className={cx("flex w-full items-start gap-3 px-3 py-2.5 text-left hover:bg-bg-2", sel?.id === r.id && "bg-bg-2", status[r.id] === "false-positive" && "opacity-50")}>
                        <SeverityBadge severity={r.severity} />
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-sm font-medium">{r.ruleName ?? r.ruleId}</div>
                          <div className="truncate mono text-[11.5px] text-ink-3">
                            {r.file}
                            {r.startLine ? `:${r.startLine}` : ""}
                          </div>
                        </div>
                        {status[r.id] && status[r.id] !== "open" && <span className="mono text-[10px] text-ink-3">{status[r.id]}</span>}
                      </button>
                    </li>
                  ))}
                  {rows.length === 0 && <li className="p-6 text-center text-sm text-ink-3">No results match the filters.</li>}
                </ul>
                <Card title="Detail">
                  {sel ? (
                    <div className="space-y-3 p-4 text-sm">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={sel.severity} />
                        {sel.securitySeverity !== undefined && <span className="mono text-xs text-ink-3">security-severity {sel.securitySeverity}</span>}
                      </div>
                      <div className="mono text-xs break-all">{sel.ruleId}</div>
                      <p className="text-ink-2">{sel.message}</p>
                      {sel.snippet && <pre className="overflow-auto rounded border border-line bg-bg-2 p-2 mono text-xs">{sel.snippet}</pre>}
                      {sel.cwe.length > 0 && <div className="text-xs text-ink-3">{sel.cwe.join(", ")}</div>}
                      {sel.help && <p className="max-h-48 overflow-auto whitespace-pre-wrap text-xs text-ink-3">{sel.help}</p>}
                      {sel.helpUri && (
                        <a href={sel.helpUri} target="_blank" rel="noopener noreferrer" className="text-xs underline underline-offset-2">
                          Rule documentation ↗
                        </a>
                      )}
                      <div>
                        <Label>Triage status</Label>
                        <Select value={status[sel.id] ?? "open"} onChange={(e) => setStatus({ ...status, [sel.id]: e.target.value as Status })} className="w-full">
                          <option value="open">Open</option>
                          <option value="confirmed">Confirmed</option>
                          <option value="false-positive">False positive</option>
                          <option value="wont-fix">Won&apos;t fix</option>
                        </Select>
                      </div>
                    </div>
                  ) : (
                    <div className="p-4">
                      <Empty>Select a result</Empty>
                    </div>
                  )}
                </Card>
              </div>
              <CoffeeBanner />
            </>
          )}
        </>
      ) : (
        <AdvisoryBuilder seed={sel} />
      )}
    </div>
  );
}

function AdvisoryBuilder({ seed }: { seed: SarifResultRow | null }) {
  const [a, setA] = useState<AdvisoryInput>({
    title: seed?.ruleName ?? "",
    description: seed?.message ?? "",
    cwe: seed?.cwe[0] ?? "",
    format: "github",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cvssScore: 9.8,
  });
  const md = buildAdvisory(a);
  const set = (k: keyof AdvisoryInput) => (e: { target: { value: string } }) => setA({ ...a, [k]: e.target.value });

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <div className="space-y-5">
        <Card title="CVSS">
          <div className="p-4">
            <CvssCalculator onChange={(vector, score) => setA((x) => ({ ...x, cvssVector: vector, cvssScore: score }))} />
          </div>
        </Card>
        <Card title="Details">
          <div className="grid gap-3 p-4">
            <div>
              <Label>Title</Label>
              <Input value={a.title} onChange={set("title")} placeholder="SQL injection in /api/users" />
            </div>
            <div className="grid grid-cols-3 gap-2">
              <div>
                <Label>Package</Label>
                <Input value={a.package ?? ""} onChange={set("package")} placeholder="npm:acme-api" />
              </div>
              <div>
                <Label>Affected</Label>
                <Input value={a.affected ?? ""} onChange={set("affected")} placeholder="< 2.4.1" />
              </div>
              <div>
                <Label>Patched</Label>
                <Input value={a.patched ?? ""} onChange={set("patched")} placeholder="2.4.1" />
              </div>
            </div>
            <div>
              <Label>CWE</Label>
              <Input value={a.cwe ?? ""} onChange={set("cwe")} placeholder="CWE-89" />
            </div>
            <div>
              <Label>Description</Label>
              <TextArea rows={4} value={a.description} onChange={set("description")} className="font-sans text-sm" />
            </div>
            <div>
              <Label>Impact</Label>
              <TextArea rows={3} value={a.impact ?? ""} onChange={set("impact")} className="font-sans text-sm" />
            </div>
            <div>
              <Label>Proof of concept</Label>
              <TextArea rows={4} value={a.poc ?? ""} onChange={set("poc")} />
            </div>
            <div>
              <Label>Remediation</Label>
              <TextArea rows={2} value={a.remediation ?? ""} onChange={set("remediation")} className="font-sans text-sm" />
            </div>
            <div>
              <Label hint="one per line">References</Label>
              <TextArea rows={2} value={(a.references ?? []).join("\n")} onChange={(e) => setA({ ...a, references: e.target.value.split("\n").filter(Boolean) })} />
            </div>
          </div>
        </Card>
      </div>
      <Card
        title="Export"
        actions={
          <>
            <Tabs
              value={a.format}
              onChange={(f) => setA({ ...a, format: f })}
              items={[
                { id: "github", label: "GitHub Advisory" },
                { id: "hackerone", label: "HackerOne" },
                { id: "jira", label: "Jira" },
              ]}
            />
            <CopyButton text={md} />
          </>
        }
        className="h-fit lg:sticky lg:top-20"
      >
        <pre className="max-h-[720px] overflow-auto whitespace-pre-wrap p-4 mono text-[12px] leading-relaxed">{md}</pre>
      </Card>
    </div>
  );
}
