"use client";

import { useState } from "react";
import { auditHeaders, type HeaderAuditResult } from "@openhunt/rules-core";
import { SourceInput } from "@/components/SourceInput";
import { FindingsList } from "@/components/Findings";
import { CoffeeBanner } from "@/components/Promo";
import { Button, Card, Note, cx } from "@/components/ui";
import { useHandoff } from "@/lib/use-handoff";

const GRADE_TONE: Record<string, string> = { "A+": "bg-mint", A: "bg-mint", B: "bg-blue", C: "bg-yellow", D: "bg-orange", E: "bg-orange", F: "bg-coral" };

export default function HeadersAuditor() {
  const [text, setText] = useState("");
  const [res, setRes] = useState<HeaderAuditResult | null>(null);

  useHandoff("headers-auditor", (h) => {
    if (h.text) {
      setText(h.text);
      setRes(auditHeaders(h.text));
    }
  });

  return (
    <div className="space-y-6">
      <SourceInput label="Raw response headers or a CSP policy" value={text} onChange={(v) => setText(v)} examples={["headers"]} rows={10} placeholder={"HTTP/2 200\ncontent-security-policy: …\nstrict-transport-security: …\n\nOr just paste a CSP: default-src 'self'; script-src …"} />
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="primary" disabled={!text.trim()} onClick={() => setRes(auditHeaders(text))}>
          Grade
        </Button>
        <span className="text-xs text-ink-3">
          Tip: <span className="mono">curl -sI https://example.com</span> then paste the output.
        </span>
      </div>
      {res && (
        <div className="space-y-6">
          <div className="flex items-center gap-4">
            <div className={cx("flex h-16 w-16 items-center justify-center rounded-[var(--r-lg)] border-2 border-ink text-2xl font-bold text-[#141413] shadow-[var(--sh)]", GRADE_TONE[res.grade])}>{res.grade}</div>
            <div>
              <div className="text-sm font-medium">Security posture score: {res.score}/100</div>
              {res.status && <div className="mono text-xs text-ink-3">{res.status}</div>}
            </div>
          </div>
          <div className="grid gap-6 lg:grid-cols-[1fr_380px]">
            <FindingsList findings={res.findings} emptyText="Excellent, no issues found." />
            {res.csp && (
              <Card title="Parsed CSP">
                <div className="divide-y divide-line">
                  {Object.entries(res.csp).map(([k, v]) => (
                    <div key={k} className="px-4 py-2">
                      <div className="mono text-xs font-medium">{k}</div>
                      <div className="mt-0.5 flex flex-wrap gap-1">
                        {v.length === 0 && <span className="text-xs text-ink-3">(no value)</span>}
                        {v.map((s) => (
                          <span key={s} className={cx("rounded border px-1.5 py-0.5 mono text-[11px]", /unsafe|\*|^https?:$|data:/.test(s) ? "border-crit/30 text-crit" : "border-line text-ink-2")}>
                            {s}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </Card>
            )}
          </div>
          <Note>A strict baseline: <span className="mono">script-src &apos;nonce-…&apos; &apos;strict-dynamic&apos;; object-src &apos;none&apos;; base-uri &apos;none&apos;; frame-ancestors &apos;none&apos;</span></Note>
          <CoffeeBanner />
        </div>
      )}
    </div>
  );
}
