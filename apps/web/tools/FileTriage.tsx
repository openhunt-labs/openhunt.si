"use client";

import { useMemo, useRef, useState } from "react";
import { circlHashLookup, triageFile, type TriageResult } from "@openhunt/rules-core";
import { FindingsList } from "@/components/Findings";
import { CoffeeBanner } from "@/components/Promo";
import { Badge, Button, Card, CopyButton, ErrorNote, Input, KV, Note, Spinner, Tabs, cx } from "@/components/ui";
import { useHandoff } from "@/lib/use-handoff";
import { formatBytes } from "@/lib/download";

function EntropyChart({ blocks }: { blocks: number[] }) {
  const w = 600, h = 120;
  if (!blocks.length) return null;
  const step = w / blocks.length;
  const pts = blocks.map((e, i) => `${(i * step).toFixed(1)},${(h - (e / 8) * h).toFixed(1)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="h-32 w-full" preserveAspectRatio="none" role="img" aria-label="Entropy by file offset">
      <line x1="0" x2={w} y1={h - (7.2 / 8) * h} y2={h - (7.2 / 8) * h} stroke="currentColor" strokeDasharray="4 4" className="text-crit/40" />
      <polyline fill="none" stroke="currentColor" strokeWidth="1.5" points={pts} className="text-ink" vectorEffect="non-scaling-stroke" />
      <polygon fill="currentColor" className="text-ink/5" points={`0,${h} ${pts} ${w},${h}`} />
    </svg>
  );
}

export default function FileTriage() {
  const [res, setRes] = useState<TriageResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [drag, setDrag] = useState(false);
  const [lookup, setLookup] = useState<{ state: "idle" | "busy" | "done" | "error"; found?: boolean; data?: unknown; err?: string }>({ state: "idle" });
  const [tab, setTab] = useState<"overview" | "strings">("overview");
  const [strFilter, setStrFilter] = useState("");
  const ref = useRef<HTMLInputElement>(null);

  const analyze = async (name: string, bytes: Uint8Array) => {
    setBusy(true);
    setLookup({ state: "idle" });
    setRes(await triageFile(name, bytes));
    setBusy(false);
  };

  useHandoff("file-triage", (h) => {
    if (h.bytes) analyze(h.filename ?? "file", h.bytes);
    else if (h.text) analyze(h.filename ?? "pasted.txt", new TextEncoder().encode(h.text));
  });

  const strings = useMemo(() => (res?.strings ?? []).filter((s) => !strFilter || s.value.toLowerCase().includes(strFilter.toLowerCase())), [res, strFilter]);

  return (
    <div className="space-y-6">
      <div
        onDragOver={(e) => (e.preventDefault(), setDrag(true))}
        onDragLeave={() => setDrag(false)}
        onDrop={async (e) => {
          e.preventDefault();
          setDrag(false);
          const f = e.dataTransfer.files?.[0];
          if (f) analyze(f.name, new Uint8Array(await f.arrayBuffer()));
        }}
        onClick={() => ref.current?.click()}
        className={cx("stripes flex cursor-pointer flex-col items-center justify-center rounded-[var(--r-lg)] border-[3px] border-dashed border-ink px-6 py-12 text-center transition-colors", drag ? "bg-cat-soft" : "hover:bg-hover")}
      >
        <input
          ref={ref}
          type="file"
          className="hidden"
          onChange={async (e) => {
            const f = e.target.files?.[0];
            if (f) analyze(f.name, new Uint8Array(await f.arrayBuffer()));
            e.target.value = "";
          }}
        />
        {busy ? <Spinner /> : <span className="text-2xl">⇣</span>}
        <p className="mt-2 text-sm font-medium">Drop any file: binary, document, image, model, archive</p>
        <p className="mt-1 text-xs text-ink-3">Read into memory only. Never uploaded, never executed, never rendered.</p>
      </div>
      {res && (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center gap-2">
            <span className="mono text-sm font-medium">{res.name}</span>
            <Badge>{formatBytes(res.size)}</Badge>
            <Badge tone={res.magic?.risky ? "crit" : "neutral"}>{res.magic?.label ?? "Unknown type"}</Badge>
            <Badge tone={res.entropy > 7.2 ? "warn" : "neutral"}>entropy {res.entropy.toFixed(2)}</Badge>
          </div>
          <Tabs
            value={tab}
            onChange={setTab}
            items={[
              { id: "overview", label: "Overview" },
              { id: "strings", label: `Strings (${res.strings.length})` },
            ]}
          />
          {tab === "overview" ? (
            <div className="grid gap-6 lg:grid-cols-2">
              <div className="space-y-6">
                <Card title="Hashes">
                  <div className="space-y-2 p-4">
                    {(["md5", "sha1", "sha256"] as const).map((k) => (
                      <div key={k} className="flex items-center gap-2">
                        <span className="w-14 mono text-[11px] uppercase text-ink-3">{k}</span>
                        <code className="flex-1 break-all mono text-[12px]">{res[k]}</code>
                        <CopyButton text={res[k]} />
                      </div>
                    ))}
                    <div className="flex flex-wrap items-center gap-2 pt-2">
                      <Button
                        size="sm"
                        disabled={lookup.state === "busy"}
                        onClick={async () => {
                          setLookup({ state: "busy" });
                          try {
                            const r = await circlHashLookup(res.sha256);
                            setLookup({ state: "done", ...r });
                          } catch (e) {
                            setLookup({ state: "error", err: (e as Error).message });
                          }
                        }}
                      >
                        {lookup.state === "busy" && <Spinner />} Hash-only lookup (CIRCL)
                      </Button>
                      <a className="text-xs underline underline-offset-2" href={`https://www.virustotal.com/gui/file/${res.sha256}`} target="_blank" rel="noopener noreferrer">
                        VirusTotal ↗
                      </a>
                      <a className="text-xs underline underline-offset-2" href={`https://bazaar.abuse.ch/browse.php?search=sha256%3A${res.sha256}`} target="_blank" rel="noopener noreferrer">
                        MalwareBazaar ↗
                      </a>
                    </div>
                    {lookup.state === "done" && (
                      <Note tone={lookup.found ? "signal" : "neutral"}>
                        {lookup.found ? "Known file in CIRCL hashlookup (usually a known-good / NSRL file)." : "Not in CIRCL hashlookup, not a known-good file."}
                        {lookup.found ? <pre className="mt-2 max-h-40 overflow-auto mono text-[11px]">{JSON.stringify(lookup.data, null, 2)}</pre> : null}
                      </Note>
                    )}
                    {lookup.state === "error" && <ErrorNote>{lookup.err}</ErrorNote>}
                  </div>
                </Card>
                <Card title="Entropy by offset">
                  <div className="p-4 text-ink">
                    <EntropyChart blocks={res.entropyBlocks} />
                    <p className="mt-1 text-[11px] text-ink-3">Dashed line = 7.2 bits/byte. Long plateaus above it suggest compressed, encrypted or packed regions.</p>
                  </div>
                </Card>
              </div>
              <div className="space-y-6">
                <FindingsList findings={res.findings} emptyText="No suspicious traits detected by static checks." />
                {res.exif && Object.keys(res.exif).length > 0 && (
                  <Card title="EXIF metadata">
                    <div className="p-4">
                      <KV rows={Object.entries(res.exif).map(([k, v]) => [k, String(v)])} />
                      {typeof res.exif.GPSLatitude === "number" && (
                        <a className="mt-3 inline-block text-xs underline underline-offset-2" href={`https://www.openstreetmap.org/?mlat=${res.exif.GPSLatitude}&mlon=${res.exif.GPSLongitude}#map=15/${res.exif.GPSLatitude}/${res.exif.GPSLongitude}`} target="_blank" rel="noopener noreferrer">
                          Open location in OpenStreetMap ↗
                        </a>
                      )}
                    </div>
                  </Card>
                )}
                {res.pdf && (
                  <Card title={`PDF ${res.pdf.version ?? ""}`}>
                    <div className="space-y-3 p-4">
                      {Object.keys(res.pdf.meta).length > 0 && <KV rows={Object.entries(res.pdf.meta)} />}
                      <div className="flex flex-wrap gap-1.5">
                        {Object.entries(res.pdf.flags).map(([k, n]) => (
                          <Badge key={k} tone={/JavaScript|JS|Launch|OpenAction|AA|EmbeddedFile/.test(k) ? "crit" : "neutral"}>
                            {k} ×{n}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  </Card>
                )}
              </div>
            </div>
          ) : (
            <Card title="Printable strings" actions={<Input value={strFilter} onChange={(e) => setStrFilter(e.target.value)} placeholder="Filter…" className="h-7 w-48 text-xs" />}>
              <div className="max-h-[600px] overflow-auto">
                <table className="w-full text-[12px]">
                  <tbody className="divide-y divide-line">
                    {strings.slice(0, 3000).map((s, i) => (
                      <tr key={i}>
                        <td className="w-24 px-3 py-1 mono text-ink-3">0x{s.offset.toString(16).padStart(6, "0")}</td>
                        <td className="w-14 px-2 py-1 mono text-[10px] text-ink-3">{s.enc === "utf16le" ? "UTF16" : "ASCII"}</td>
                        <td className="break-all px-3 py-1 mono">{s.value}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}
          <CoffeeBanner />
        </div>
      )}
    </div>
  );
}
