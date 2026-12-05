"use client";

import { useMemo, useState } from "react";
import { fixedVersions, osvSeverity, parseLockfile, queryOsv, toCycloneDx, toSpdx, type DepVulns, type Dependency } from "@openhunt/rules-core";
import { SourceInput } from "@/components/SourceInput";
import { AgentCTA, CoffeeBanner } from "@/components/Promo";
import { Badge, Button, Card, Empty, ErrorNote, Input, Note, SeverityBadge, Spinner } from "@/components/ui";
import { useHandoff } from "@/lib/use-handoff";
import { downloadText } from "@/lib/download";

export default function LockfileScanner() {
  const [text, setText] = useState("");
  const [filename, setFilename] = useState<string | undefined>();
  const [vulns, setVulns] = useState<DepVulns[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState("");
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("");

  useHandoff("lockfile-scanner", (h) => {
    if (h.text) {
      setText(h.text);
      setFilename(h.filename);
    }
  });

  const parsed = useMemo(() => {
    if (!text.trim()) return null;
    try {
      return { ...parseLockfile(text, filename), error: "" };
    } catch (e) {
      return { kind: null, deps: [] as Dependency[], error: (e as Error).message };
    }
  }, [text, filename]);

  const check = async () => {
    if (!parsed?.deps.length) return;
    setBusy(true);
    setError("");
    setVulns(null);
    try {
      const r = await queryOsv(parsed.deps, (d, t) => setProgress(`${d}/${t} packages checked`));
      setVulns(r);
    } catch (e) {
      setError(`${(e as Error).message}. You may be offline, parsing and SBOM export still work.`);
    } finally {
      setBusy(false);
      setProgress("");
    }
  };

  const vulnCount = vulns?.reduce((n, v) => n + v.vulns.length, 0) ?? 0;
  const vulnMap = useMemo(() => new Map(vulns?.map((v) => [`${v.dep.ecosystem}:${v.dep.name}@${v.dep.version}`, v.vulns]) ?? []), [vulns]);
  const deps = (parsed?.deps ?? []).filter((d) => !filter || d.name.toLowerCase().includes(filter.toLowerCase()));
  const sortedDeps = [...deps].sort((a, b) => (vulnMap.get(`${b.ecosystem}:${b.name}@${b.version}`)?.length ?? 0) - (vulnMap.get(`${a.ecosystem}:${a.name}@${a.version}`)?.length ?? 0));

  return (
    <div className="space-y-6">
      <SourceInput
        label="Lockfile"
        value={text}
        filename={filename}
        onChange={(v, n) => {
          setText(v);
          setFilename(n);
          setVulns(null);
        }}
        examples={["lock"]}
        rows={10}
        placeholder="Paste or drop package-lock.json, pnpm-lock.yaml, yarn.lock, requirements.txt, poetry.lock, uv.lock, Pipfile.lock, go.sum, Cargo.lock, Gemfile.lock or composer.lock"
      />
      {parsed?.error && <ErrorNote>Could not parse: {parsed.error}</ErrorNote>}
      {parsed && !parsed.error && (
        <>
          <div className="flex flex-wrap items-center gap-3">
            <Badge>{parsed.kind ?? "unknown format"}</Badge>
            <span className="text-sm">
              <span className="mono font-medium">{parsed.deps.length}</span> <span className="text-ink-3">packages parsed locally</span>
            </span>
            <div className="ml-auto flex flex-wrap gap-2">
              <Button variant="primary" disabled={busy || !parsed.deps.length} onClick={check}>
                {busy ? <Spinner /> : null} Check vulnerabilities (OSV.dev)
              </Button>
              <Button disabled={!parsed.deps.length} onClick={() => downloadText("sbom.cdx.json", toCycloneDx(parsed.deps, vulns ?? []), "application/json")}>
                CycloneDX
              </Button>
              <Button disabled={!parsed.deps.length} onClick={() => downloadText("sbom.spdx.json", toSpdx(parsed.deps), "application/json")}>
                SPDX
              </Button>
            </div>
          </div>
          <Note>Clicking Check sends only <span className="mono">{"{ecosystem, name, version}"}</span> tuples to api.osv.dev (Google&apos;s open vulnerability DB). Your lockfile itself never leaves the browser.</Note>
          {progress && <p className="text-xs text-ink-3">{progress}</p>}
          {error && <ErrorNote>{error}</ErrorNote>}
          {vulns && (
            <div className="flex flex-wrap items-center gap-3 text-sm">
              <span className={vulnCount ? "font-medium text-crit" : "font-medium text-signal"}>
                {vulnCount ? `${vulnCount} known vulnerabilities in ${vulns.length} packages` : "No known vulnerabilities"}
              </span>
            </div>
          )}
          <Card title="Packages" actions={<Input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter…" className="h-7 w-48 text-xs" />}>
            {sortedDeps.length === 0 ? (
              <div className="p-4">
                <Empty>No packages found in this file.</Empty>
              </div>
            ) : (
              <div className="max-h-[560px] overflow-auto">
                <table className="w-full text-sm">
                  <thead className="sticky top-0 bg-bg-2 text-left text-[11px] uppercase tracking-wider text-ink-3">
                    <tr>
                      <th className="px-4 py-2 font-medium">Package</th>
                      <th className="px-4 py-2 font-medium">Version</th>
                      <th className="px-4 py-2 font-medium">Ecosystem</th>
                      <th className="px-4 py-2 font-medium">Advisories</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {sortedDeps.slice(0, 1500).map((d) => {
                      const vs = vulnMap.get(`${d.ecosystem}:${d.name}@${d.version}`) ?? [];
                      return (
                        <tr key={`${d.ecosystem}:${d.name}@${d.version}`} className="align-top">
                          <td className="px-4 py-2 mono text-[12.5px]">
                            {d.name} {d.dev && <span className="text-[10px] text-ink-3">dev</span>}
                          </td>
                          <td className="px-4 py-2 mono text-[12.5px]">{d.version}</td>
                          <td className="px-4 py-2 text-xs text-ink-3">{d.ecosystem}</td>
                          <td className="px-4 py-2">
                            {vulns === null ? (
                              <span className="text-xs text-ink-3">-</span>
                            ) : vs.length === 0 ? (
                              <span className="text-xs text-signal">clean</span>
                            ) : (
                              <ul className="space-y-1.5">
                                {vs.map((v) => {
                                  const fixed = fixedVersions(v, d);
                                  return (
                                    <li key={v.id} className="flex items-start gap-2">
                                      <SeverityBadge severity={osvSeverity(v)} />
                                      <div className="min-w-0 text-xs">
                                        <a href={`https://osv.dev/vulnerability/${v.id}`} target="_blank" rel="noopener noreferrer" className="mono font-medium underline underline-offset-2">
                                          {v.aliases?.find((a) => a.startsWith("CVE-")) ?? v.id}
                                        </a>{" "}
                                        <span className="text-ink-2">{v.summary}</span>
                                        {fixed.length > 0 && <span className="ml-1 text-signal">→ fixed in {fixed.join(", ")}</span>}
                                      </div>
                                    </li>
                                  );
                                })}
                              </ul>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
          {vulns && (
            <>
              <AgentCTA />
              <CoffeeBanner />
            </>
          )}
        </>
      )}
    </div>
  );
}
