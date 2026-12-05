"use client";

import { useState } from "react";
import { analyzeEml, defang, type EmlAnalysis } from "@openhunt/rules-core";
import { SourceInput } from "@/components/SourceInput";
import { FindingsList } from "@/components/Findings";
import { CoffeeBanner } from "@/components/Promo";
import { Button, Card, CopyButton, KV, Tabs, cx } from "@/components/ui";
import { useHandoff } from "@/lib/use-handoff";
import { formatBytes } from "@/lib/download";

function AuthPill({ label, v }: { label: string; v?: string }) {
  const tone = !v ? "border-line text-ink-3" : v === "pass" ? "border-signal/40 text-signal bg-signal-soft" : "border-crit/40 text-crit bg-crit/5";
  return (
    <div className={cx("rounded-md border px-3 py-2", tone)}>
      <div className="mono text-[10px] uppercase tracking-wider opacity-70">{label}</div>
      <div className="text-sm font-semibold">{v ?? "-"}</div>
    </div>
  );
}

export default function EmlAnalyzer() {
  const [text, setText] = useState("");
  const [filename, setFilename] = useState<string | undefined>();
  const [res, setRes] = useState<EmlAnalysis | null>(null);
  const [tab, setTab] = useState<"overview" | "headers" | "body">("overview");

  const run = async (t = text) => setRes(await analyzeEml(t));
  useHandoff("eml-analyzer", (h) => {
    if (h.text) {
      setText(h.text);
      setFilename(h.filename);
      run(h.text);
    }
  });

  return (
    <div className="space-y-6">
      <SourceInput label=".eml file or raw headers" value={text} filename={filename} onChange={(v, n) => (setText(v), setFilename(n))} examples={["eml"]} rows={10} accept=".eml,.txt,message/rfc822" placeholder="Drop a .eml (Outlook: File → Save As; Gmail: ⋮ → Download message) or paste 'Show original' headers" />
      <Button variant="primary" disabled={!text.trim()} onClick={() => run()}>
        Analyze email
      </Button>
      {res && (
        <div className="space-y-6">
          <div className="grid grid-cols-3 gap-3 sm:max-w-md">
            <AuthPill label="SPF" v={res.auth.spf} />
            <AuthPill label="DKIM" v={res.auth.dkim} />
            <AuthPill label="DMARC" v={res.auth.dmarc} />
          </div>
          <Tabs
            value={tab}
            onChange={setTab}
            items={[
              { id: "overview", label: "Overview" },
              { id: "headers", label: `Headers (${res.headers.length})` },
              { id: "body", label: "Body" },
            ]}
          />
          {tab === "overview" && (
            <div className="grid gap-6 lg:grid-cols-2">
              <div className="space-y-6">
                <Card title="Message">
                  <div className="p-4">
                    <KV
                      rows={[
                        ["Subject", res.subject ?? "-"],
                        ["From", res.from ?? "-"],
                        ["Reply-To", res.replyTo ?? "-"],
                        ["Return-Path", res.returnPath ?? "-"],
                        ["To", res.to ?? "-"],
                        ["Date", res.date ?? "-"],
                        ["Message-ID", res.messageId ?? "-"],
                      ]}
                    />
                  </div>
                </Card>
                <Card title={`SMTP hops (${res.hops.length}), oldest first`}>
                  <ol className="relative space-y-0 p-4">
                    {res.hops.map((h) => (
                      <li key={h.index} className="relative border-l border-line pb-4 pl-5 last:pb-0">
                        <span className="absolute -left-[5px] top-1 h-2.5 w-2.5 rounded-full border-2 border-bg bg-ink-3" />
                        <div className="flex flex-wrap items-baseline gap-2 text-xs">
                          <span className="mono font-medium">#{h.index}</span>
                          {h.delaySec !== undefined && <span className={cx("mono", h.delaySec > 300 || h.delaySec < 0 ? "text-med" : "text-ink-3")}>+{h.delaySec}s</span>}
                          {h.date && <span className="text-ink-3">{h.date.toISOString().replace("T", " ").slice(0, 19)}Z</span>}
                        </div>
                        <div className="mt-0.5 break-all mono text-[12px]">
                          <span className="text-ink-3">from</span> {h.from ?? "?"} <span className="text-ink-3">by</span> {h.by ?? "?"} {h.with && <span className="text-ink-3">({h.with})</span>}
                        </div>
                      </li>
                    ))}
                    {res.hops.length === 0 && <li className="text-sm text-ink-3">No Received headers.</li>}
                  </ol>
                </Card>
              </div>
              <div className="space-y-6">
                <FindingsList findings={res.findings} emptyText="No phishing indicators detected." />
                <Card title={`URLs (${res.urls.length})`} actions={res.urls.length > 0 && <CopyButton text={res.urls.map(defang).join("\n")} label="Copy defanged" />}>
                  <ul className="max-h-64 divide-y divide-line overflow-auto">
                    {res.urls.map((u) => (
                      <li key={u} className="break-all px-4 py-1.5 mono text-[12px]">
                        {defang(u)}
                      </li>
                    ))}
                    {res.urls.length === 0 && <li className="px-4 py-3 text-sm text-ink-3">None</li>}
                  </ul>
                </Card>
                <Card title={`Attachments (${res.attachments.length})`}>
                  <ul className="divide-y divide-line">
                    {res.attachments.map((a, i) => (
                      <li key={i} className="space-y-0.5 px-4 py-2">
                        <div className="flex items-center justify-between text-sm">
                          <span className="mono">{a.filename}</span>
                          <span className="text-xs text-ink-3">
                            {a.contentType} · {formatBytes(a.size)}
                          </span>
                        </div>
                        <div className="flex items-center gap-2">
                          <code className="break-all mono text-[11px] text-ink-3">{a.sha256}</code>
                          <a href={`https://www.virustotal.com/gui/file/${a.sha256}`} target="_blank" rel="noopener noreferrer" className="shrink-0 text-[11px] underline underline-offset-2">
                            VT ↗
                          </a>
                        </div>
                      </li>
                    ))}
                    {res.attachments.length === 0 && <li className="px-4 py-3 text-sm text-ink-3">None</li>}
                  </ul>
                </Card>
              </div>
            </div>
          )}
          {tab === "headers" && (
            <Card title="All headers">
              <div className="max-h-[600px] divide-y divide-line overflow-auto">
                {res.headers.map(([k, v], i) => (
                  <div key={i} className="grid grid-cols-[200px_1fr] gap-3 px-4 py-1.5 text-[12px]">
                    <span className="mono font-medium">{k}</span>
                    <span className="break-all mono text-ink-2">{v}</span>
                  </div>
                ))}
              </div>
            </Card>
          )}
          {tab === "body" && (
            <Card title="Body (rendered as text, never as HTML)">
              <pre className="max-h-[600px] overflow-auto whitespace-pre-wrap p-4 mono text-[12px]">{res.textBody || res.htmlBody || "(empty)"}</pre>
            </Card>
          )}
          <CoffeeBanner />
        </div>
      )}
    </div>
  );
}
