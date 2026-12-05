"use client";

import { useMemo, useState } from "react";
import { looksLikeDiff, scanSecrets, SECRET_PATTERNS, type Finding } from "@openhunt/rules-core";
import { SourceInput } from "@/components/SourceInput";
import { FindingsList } from "@/components/Findings";
import { CodeView } from "@/components/CodeView";
import { AgentCTA, CoffeeBanner } from "@/components/Promo";
import { Button, Toggle, Note, Spinner, ErrorNote } from "@/components/ui";
import { useHandoff } from "@/lib/use-handoff";
import { useScanWorker } from "@/lib/use-scan-worker";

export default function SecretScanner() {
  const [text, setText] = useState("");
  const [filename, setFilename] = useState<string | undefined>();
  const [entropy, setEntropy] = useState(true);
  const [diffMode, setDiffMode] = useState<boolean | undefined>();
  const [focus, setFocus] = useState<number | undefined>();
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [zipName, setZipName] = useState<string | null>(null);
  const zipScan = useScanWorker();

  const scan = (t = text) => {
    setZipName(null);
    setFindings(scanSecrets(t, { entropy, diffMode }));
  };

  useHandoff("secret-scanner", (h) => {
    if (h.text) {
      setText(h.text);
      setFilename(h.filename);
      setFindings(scanSecrets(h.text, { entropy: true }));
    }
  });

  const isDiff = useMemo(() => looksLikeDiff(text), [text]);
  const zipFindings = useMemo(() => zipScan.result?.files.flatMap((f) => f.findings.map((x) => ({ ...x, snippet: `${f.file}:${x.line}: ${x.snippet}` }))) ?? [], [zipScan.result]);
  const shown = zipName ? zipFindings : findings;

  return (
    <div className="space-y-6">
      <SourceInput
        label="Source, .env, config, logs, git diff or .zip"
        value={text}
        filename={zipName ?? filename}
        onChange={(v, n) => {
          setText(v);
          setFilename(n);
        }}
        onFile={(f, bytes) => {
          if (/\.zip$/i.test(f.name)) {
            setZipName(f.name);
            setText("");
            zipScan.run({ kind: "zip", name: f.name, bytes, sast: false, secrets: true });
            return true;
          }
        }}
        examples={["logs", "diff"]}
      />
      <div className="flex flex-wrap items-center gap-4">
        <Button variant="primary" disabled={!text.trim()} onClick={() => scan()}>
          Scan for secrets
        </Button>
        <Toggle checked={entropy} onChange={setEntropy} label="Entropy detector" />
        <Toggle checked={diffMode ?? isDiff} onChange={setDiffMode} label={`Diff mode${isDiff ? " (auto)" : ""}: only added lines`} />
        <span className="text-xs text-ink-3">{SECRET_PATTERNS.length} provider patterns</span>
        {zipScan.busy && <Spinner />}
      </div>
      {zipScan.result?.error && <ErrorNote>{zipScan.result.error}</ErrorNote>}
      {shown && (
        <div className="space-y-6">
          <div className={zipName ? "" : "grid gap-6 lg:grid-cols-2"}>
            <FindingsList findings={shown} onSelect={(f) => setFocus(f.line)} exportName={zipName ?? filename ?? "secrets"} emptyText="No secrets detected." />
            {!zipName && <CodeView code={text} findings={shown} focusLine={focus} />}
          </div>
          {shown.length > 0 && <Note>Found secrets are masked in this view. Treat any real credential as compromised: revoke and rotate it first, then purge it from git history.</Note>}
          <AgentCTA />
          <CoffeeBanner />
        </div>
      )}
    </div>
  );
}
