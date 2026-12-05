"use client";

import { useState } from "react";
import { detectCicdKind, scanDockerfile, scanGithubActions, scanSecrets, type Finding } from "@openhunt/rules-core";
import { SourceInput } from "@/components/SourceInput";
import { FindingsList } from "@/components/Findings";
import { CodeView } from "@/components/CodeView";
import { AgentCTA, CoffeeBanner } from "@/components/Promo";
import { Badge, Button, Tabs } from "@/components/ui";
import { useHandoff } from "@/lib/use-handoff";

type Kind = "auto" | "github-actions" | "dockerfile";

export default function CicdAuditor() {
  const [text, setText] = useState("");
  const [filename, setFilename] = useState<string | undefined>();
  const [kind, setKind] = useState<Kind>("auto");
  const [result, setResult] = useState<{ kind: string; findings: Finding[] } | null>(null);
  const [focus, setFocus] = useState<number | undefined>();

  const run = (t = text, k: Kind = kind) => {
    const detected = k === "auto" ? detectCicdKind(t) : k;
    const findings = [
      ...(detected === "dockerfile" ? scanDockerfile(t) : detected === "github-actions" ? scanGithubActions(t) : [...scanGithubActions(t), ...scanDockerfile(t)]),
      ...scanSecrets(t, { entropy: false }).filter((f) => !/\$\{\{\s*secrets\./.test(f.snippet ?? "")),
    ];
    setResult({ kind: detected, findings });
  };

  useHandoff("cicd-auditor", (h) => {
    if (h.text) {
      setText(h.text);
      setFilename(h.filename);
      run(h.text, "auto");
    }
  });

  return (
    <div className="space-y-6">
      <SourceInput
        label="Workflow YAML or Dockerfile"
        value={text}
        filename={filename}
        onChange={(v, n) => {
          setText(v);
          setFilename(n);
        }}
        examples={["workflow", "dockerfile"]}
      />
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="primary" disabled={!text.trim()} onClick={() => run()}>
          Audit
        </Button>
        <Tabs
          value={kind}
          onChange={setKind}
          items={[
            { id: "auto", label: "Auto-detect" },
            { id: "github-actions", label: "GitHub Actions" },
            { id: "dockerfile", label: "Dockerfile" },
          ]}
        />
        {result && <Badge>{result.kind === "unknown" ? "unrecognised, ran both rule sets" : result.kind}</Badge>}
      </div>
      {result && (
        <div className="space-y-6">
          <div className="grid gap-6 lg:grid-cols-2">
            <FindingsList findings={result.findings} onSelect={(f) => setFocus(f.line)} exportName={filename?.split("/").pop() ?? "cicd"} hideInfo />
            <CodeView code={text} findings={result.findings} focusLine={focus} />
          </div>
          <AgentCTA />
          <CoffeeBanner />
        </div>
      )}
    </div>
  );
}
