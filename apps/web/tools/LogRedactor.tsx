"use client";

import { useMemo, useState } from "react";
import { redact, restore, type RedactKind } from "@openhunt/rules-core";
import { SourceInput } from "@/components/SourceInput";
import { CoffeeBanner } from "@/components/Promo";
import { Card, CopyButton, Input, Label, Note, TextArea, Toggle } from "@/components/ui";
import { useHandoff } from "@/lib/use-handoff";
import { downloadText } from "@/lib/download";

const KINDS: Array<{ id: RedactKind; label: string; def: boolean }> = [
  { id: "SECRET", label: "API keys & secrets", def: true },
  { id: "JWT", label: "JWTs", def: true },
  { id: "URL_CRED", label: "URL credentials", def: true },
  { id: "EMAIL", label: "Emails", def: true },
  { id: "IPV4", label: "IPv4", def: true },
  { id: "IPV6", label: "IPv6", def: true },
  { id: "HOST", label: "Internal hostnames", def: true },
  { id: "AWS_ACCOUNT", label: "AWS account IDs", def: true },
  { id: "CARD", label: "Card numbers (Luhn)", def: true },
  { id: "PATH_USER", label: "Usernames in paths", def: true },
  { id: "UUID", label: "UUIDs", def: false },
  { id: "PHONE", label: "Phone numbers", def: false },
  { id: "MAC", label: "MAC addresses", def: false },
];

export default function LogRedactor() {
  const [text, setText] = useState("");
  const [kinds, setKinds] = useState<Record<RedactKind, boolean>>(Object.fromEntries(KINDS.map((k) => [k.id, k.def])) as Record<RedactKind, boolean>);
  const [domains, setDomains] = useState("");
  const [answer, setAnswer] = useState("");

  useHandoff("log-redactor", (h) => h.text && setText(h.text));

  const res = useMemo(() => (text ? redact(text, { kinds, internalDomains: domains.split(/[,\s]+/).filter(Boolean) }) : null), [text, kinds, domains]);
  const total = res ? Object.values(res.counts).reduce((a, b) => a + (b ?? 0), 0) : 0;

  return (
    <div className="space-y-6">
      <SourceInput label="Logs, stack traces, config or code" value={text} onChange={(v) => setText(v)} examples={["logs"]} rows={10} />
      <Card title="What to redact">
        <div className="space-y-4 p-4">
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            {KINDS.map((k) => (
              <Toggle key={k.id} checked={kinds[k.id]} onChange={(v) => setKinds({ ...kinds, [k.id]: v })} label={k.label} />
            ))}
          </div>
          <div className="max-w-md">
            <Label hint=".internal, .corp, .local are always included">Extra internal domains</Label>
            <Input value={domains} onChange={(e) => setDomains(e.target.value)} placeholder="acme.io, prod.acme.net" />
          </div>
        </div>
      </Card>
      {res && (
        <>
          <div className="grid gap-6 lg:grid-cols-2">
            <Card
              title={
                <span>
                  Redacted <span className="text-ink-3">· {total} values replaced</span>
                </span>
              }
              actions={<CopyButton text={res.output} label="Copy for AI" />}
            >
              <pre className="max-h-[460px] overflow-auto whitespace-pre-wrap p-4 code-area">{res.output}</pre>
            </Card>
            <Card
              title="Placeholder map (stays in this tab)"
              actions={
                <button className="text-xs text-ink-3 hover:text-ink" onClick={() => downloadText("redaction-map.json", JSON.stringify(res.map, null, 2), "application/json")}>
                  Save map
                </button>
              }
            >
              <div className="max-h-[460px] overflow-auto">
                <table className="w-full text-xs">
                  <tbody className="divide-y divide-line">
                    {Object.entries(res.map).map(([k, v]) => (
                      <tr key={k}>
                        <td className="px-4 py-1.5 mono font-medium">{k}</td>
                        <td className="break-all px-4 py-1.5 mono text-ink-2">{v.length > 80 ? v.slice(0, 80) + "…" : v}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </div>
          <Card title="Restore the AI's answer" actions={answer && <CopyButton text={restore(answer, res.map)} label="Copy restored" />}>
            <div className="grid gap-4 p-4 lg:grid-cols-2">
              <div>
                <Label>Paste the model&apos;s reply containing placeholders</Label>
                <TextArea rows={6} value={answer} onChange={(e) => setAnswer(e.target.value)} placeholder="The connection to [HOST_1] failed because [SECRET_2] expired…" />
              </div>
              <div>
                <Label>Restored locally</Label>
                <pre className="min-h-[150px] whitespace-pre-wrap rounded-md border border-line bg-bg-2 p-3 code-area">{answer ? restore(answer, res.map) : ""}</pre>
              </div>
            </div>
          </Card>
          <Note>Pattern-based redaction is best-effort. Skim the redacted output before sharing it with any third-party AI service.</Note>
          {total > 0 && <CoffeeBanner />}
        </>
      )}
    </div>
  );
}
