"use client";

import { useState } from "react";
import { auditMcp, sortFindings, type McpAuditResult } from "@openhunt/rules-core";
import { SourceInput } from "@/components/SourceInput";
import { FindingsList, SeveritySummary } from "@/components/Findings";
import { CoffeeBanner } from "@/components/Promo";
import { Badge, Button, Card, CopyButton, ErrorNote, Note } from "@/components/ui";
import { useHandoff } from "@/lib/use-handoff";
import { downloadText } from "@/lib/download";
import Link from "next/link";

export default function McpAuditor() {
  const [text, setText] = useState("");
  const [filename, setFilename] = useState<string | undefined>();
  const [res, setRes] = useState<McpAuditResult | null>(null);

  const run = async (t = text) => setRes(await auditMcp(t));

  useHandoff("mcp-auditor", (h) => {
    if (h.text) {
      setText(h.text);
      setFilename(h.filename);
      run(h.text);
    }
  });

  const all = res ? [...res.findings, ...res.servers.flatMap((s) => s.findings), ...res.tools.flatMap((t) => t.findings)] : [];
  const pins = res?.tools.map((t) => ({ name: t.name, sha256: t.pinHash })) ?? [];

  return (
    <div className="space-y-6">
      <SourceInput
        label="mcp.json / claude_desktop_config.json / tools/list response"
        value={text}
        filename={filename}
        onChange={(v, n) => {
          setText(v);
          setFilename(n);
        }}
        examples={["mcp", "mcpTools"]}
      />
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="primary" disabled={!text.trim()} onClick={() => run()}>
          Audit MCP
        </Button>
        {res && <Badge>{res.kind === "config" ? `${res.servers.length} servers` : res.kind === "tools" ? `${res.tools.length} tools` : "unrecognised JSON"}</Badge>}
        <Link href="/labs/mcp-poisoning/" className="ml-auto text-xs text-ink-3 underline underline-offset-2 hover:text-ink">
          New to tool poisoning? Try Lab 01 →
        </Link>
      </div>
      {res?.parseError && <ErrorNote>JSON parse error: {res.parseError}. Scanned the raw text for injection patterns instead.</ErrorNote>}
      {res && (
        <div className="space-y-6">
          <SeveritySummary findings={all} />
          {res.servers.length > 0 && (
            <div className="grid gap-3 md:grid-cols-2">
              {res.servers.map((s) => (
                <Card
                  key={s.name}
                  title={
                    <span className="flex items-center gap-2">
                      <span className="mono">{s.name}</span>
                      <Badge>{s.transport}</Badge>
                    </span>
                  }
                >
                  <div className="space-y-3 p-4">
                    <code className="block break-all mono text-[12px] text-ink-2">{s.command ?? s.url}</code>
                    <FindingsList findings={sortFindings(s.findings)} emptyText="No issues for this server." />
                  </div>
                </Card>
              ))}
            </div>
          )}
          {res.tools.length > 0 && (
            <>
              {res.tools.map((t) => (
                <Card key={t.name} title={<span className="mono">{t.name}</span>} actions={<span className="mono text-[10px] text-ink-3">sha256:{t.pinHash.slice(0, 16)}…</span>}>
                  <div className="space-y-3 p-4">
                    <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded border border-line bg-bg-2 p-2 mono text-[12px] text-ink-2">{t.description || "(no description)"}</pre>
                    <FindingsList findings={t.findings} emptyText="No poisoning indicators." />
                  </div>
                </Card>
              ))}
              <Card
                title="Tool pinning manifest"
                actions={
                  <>
                    <CopyButton text={JSON.stringify(pins, null, 2)} />
                    <Button size="sm" variant="ghost" onClick={() => downloadText("mcp-tool-pins.json", JSON.stringify({ generated: new Date().toISOString(), tools: pins }, null, 2), "application/json")}>
                      Download
                    </Button>
                  </>
                }
              >
                <div className="space-y-2 p-4">
                  <Note>
                    SHA-256 over each tool&apos;s canonical <span className="mono">{"{name, description, inputSchema}"}</span>. Store these and re-audit on every server update, a changed hash means the tool definition changed (possible rug-pull).
                  </Note>
                  <pre className="overflow-auto mono text-[12px]">{pins.map((p) => `${p.sha256}  ${p.name}`).join("\n")}</pre>
                </div>
              </Card>
            </>
          )}
          {res.findings.length > 0 && <FindingsList findings={res.findings} />}
          <CoffeeBanner />
        </div>
      )}
    </div>
  );
}
