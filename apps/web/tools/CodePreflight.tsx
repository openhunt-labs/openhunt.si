"use client";

import { useMemo, useState } from "react";
import type { Finding } from "@openhunt/rules-core";
import { SourceInput } from "@/components/SourceInput";
import { FindingsList } from "@/components/Findings";
import { CodeView } from "@/components/CodeView";
import { AgentCTA, CoffeeBanner } from "@/components/Promo";
import { Button, Card, ErrorNote, Note, Spinner, Toggle } from "@/components/ui";
import { useHandoff } from "@/lib/use-handoff";
import { useScanWorker } from "@/lib/use-scan-worker";
import { formatBytes } from "@/lib/download";

export default function CodePreflight() {
  const [code, setCode] = useState("");
  const [filename, setFilename] = useState<string | undefined>();
  const [zip, setZip] = useState<{ name: string; bytes: Uint8Array } | null>(null);
  const [secrets, setSecrets] = useState(true);
  const [focus, setFocus] = useState<number | undefined>();
  const { run, busy, result } = useScanWorker();

  const scanText = (text: string, name?: string) => run({ kind: "text", name: name ?? "snippet", text, sast: true, secrets });
  const scanZip = (z: { name: string; bytes: Uint8Array }) => run({ kind: "zip", name: z.name, bytes: z.bytes.slice(), sast: true, secrets });

  useHandoff("code-preflight", (h) => {
    if (h.bytes && h.filename) {
      const z = { name: h.filename, bytes: h.bytes };
      setZip(z);
      scanZip(z);
    } else if (h.text) {
      setCode(h.text);
      setFilename(h.filename);
      scanText(h.text, h.filename);
    }
  });

  const all: Finding[] = useMemo(() => result?.files.flatMap((f) => f.findings.map((x) => (zip ? { ...x, snippet: `${f.file}${x.line ? `:${x.line}` : ""}: ${x.snippet ?? ""}` } : x))) ?? [], [result, zip]);

  return (
    <div className="space-y-6">
      {zip ? (
        <Card
          title={
            <span>
              <span className="mono">{zip.name}</span> <span className="text-ink-3">· {formatBytes(zip.bytes.length)}</span>
            </span>
          }
          actions={
            <Button size="sm" variant="ghost" onClick={() => setZip(null)}>
              Remove
            </Button>
          }
        >
          <div className="p-4 text-sm text-ink-2">Archive is unpacked in a Web Worker in memory. node_modules, vendor, build output and files over 1 MB are skipped.</div>
        </Card>
      ) : (
        <SourceInput
          label="Code, PR diff, or repo .zip"
          value={code}
          filename={filename}
          onChange={(v, n) => {
            setCode(v);
            setFilename(n);
          }}
          onFile={(f, bytes) => {
            if (/\.zip$/i.test(f.name)) {
              const z = { name: f.name, bytes };
              setZip(z);
              scanZip(z);
              return true;
            }
          }}
          examples={["diff"]}
          placeholder={"Paste JS/TS, Python, Go, Java, PHP, Ruby or C#, a unified diff, or drop a repository .zip"}
        />
      )}
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="primary" disabled={busy || (!code.trim() && !zip)} onClick={() => (zip ? scanZip(zip) : scanText(code, filename))}>
          {busy ? <Spinner /> : null} Run preflight
        </Button>
        <Toggle checked={secrets} onChange={setSecrets} label="Include secret scan" />
        {result && !result.error && (
          <span className="text-xs text-ink-3">
            {result.scannedFiles} file{result.scannedFiles === 1 ? "" : "s"} · {result.rulesChecked} patterns · {result.ms.toFixed(0)} ms
            {result.skippedFiles ? ` · ${result.skippedFiles} skipped` : ""}
            {!zip && result.files[0]?.language && result.files[0].language !== "unknown" ? ` · ${result.files[0].language}` : ""}
          </span>
        )}
      </div>
      {result?.error && <ErrorNote>{result.error}</ErrorNote>}
      {result && !result.error && (
        <div className="space-y-6">
          <div className={zip ? "" : "grid gap-6 lg:grid-cols-2"}>
            <FindingsList findings={all} onSelect={(f) => setFocus(f.line)} exportName={zip?.name ?? filename ?? "snippet"} emptyText="No risky patterns matched. Static patterns can't see business logic, consider a deeper review." />
            {!zip && code && <CodeView code={code} findings={all} focusLine={focus} />}
          </div>
          {zip && result.files.length > 0 && (
            <Note>
              Files with findings: {result.files.map((f) => `${f.file} (${f.findings.length})`).slice(0, 30).join(", ")}
              {result.files.length > 30 ? "…" : ""}
            </Note>
          )}
          <AgentCTA rules={result.rulesChecked} ms={result.ms} />
          <CoffeeBanner />
        </div>
      )}
    </div>
  );
}
