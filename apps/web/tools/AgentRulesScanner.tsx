"use client";

import { useState } from "react";
import { decodeTagPayloads, scanAgentRules, stripInvisible, type Finding } from "@openhunt/rules-core";
import { SourceInput } from "@/components/SourceInput";
import { FindingsList } from "@/components/Findings";
import { CodeView } from "@/components/CodeView";
import { CoffeeBanner } from "@/components/Promo";
import { Button, Card, CopyButton, Note } from "@/components/ui";
import { useHandoff } from "@/lib/use-handoff";

export default function AgentRulesScanner() {
  const [text, setText] = useState("");
  const [filename, setFilename] = useState<string | undefined>();
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [focus, setFocus] = useState<number | undefined>();

  useHandoff("agent-rules-scanner", (h) => {
    if (h.text) {
      setText(h.text);
      setFilename(h.filename);
      setFindings(scanAgentRules(h.text));
    }
  });

  const hidden = findings ? decodeTagPayloads(text) : [];
  const cleaned = findings ? stripInvisible(text, { homoglyphs: false }).replace(/<!--[\s\S]*?-->/g, "") : "";

  return (
    <div className="space-y-6">
      <SourceInput
        label=".cursorrules · CLAUDE.md · AGENTS.md · SKILL.md · .mdc"
        value={text}
        filename={filename}
        onChange={(v, n) => {
          setText(v);
          setFilename(n);
        }}
        examples={["rules"]}
      />
      <Button variant="primary" disabled={!text.trim()} onClick={() => setFindings(scanAgentRules(text))}>
        Scan for backdoors
      </Button>
      {findings && (
        <div className="space-y-6">
          {hidden.length > 0 && (
            <Card title="Hidden Unicode Tag payload decoded">
              <pre className="whitespace-pre-wrap p-4 mono text-[12.5px] text-crit">{hidden.join("\n")}</pre>
            </Card>
          )}
          <div className="grid gap-6 lg:grid-cols-2">
            <FindingsList findings={findings} onSelect={(f) => setFocus(f.line)} exportName={filename ?? "agent-rules"} emptyText="No hidden directives or backdoor patterns found." />
            <CodeView code={text} findings={findings} focusLine={focus} />
          </div>
          {findings.length > 0 && (
            <Card title="Sanitised copy" actions={<CopyButton text={cleaned} />}>
              <div className="space-y-2 p-4">
                <Note>Invisible characters and HTML comments removed. Review remaining flagged lines manually before committing.</Note>
                <pre className="max-h-72 overflow-auto whitespace-pre-wrap mono text-[12px]">{cleaned}</pre>
              </div>
            </Card>
          )}
          <CoffeeBanner />
        </div>
      )}
    </div>
  );
}
