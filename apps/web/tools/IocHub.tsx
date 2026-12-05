"use client";

import { useMemo, useState } from "react";
import { DORK_PRESETS, defang, dorkUrl, extractIocs, gradeDomain, iocsToCsv, iocsToStix, pivotLinks, rdapDomain, type DomainReport, type IocType, type RdapSummary } from "@openhunt/rules-core";
import { SourceInput } from "@/components/SourceInput";
import { FindingsList } from "@/components/Findings";
import { CoffeeBanner } from "@/components/Promo";
import { Badge, Button, Card, CopyButton, ErrorNote, Input, KV, Note, Spinner, Tabs, Toggle, cx } from "@/components/ui";
import { useHandoff } from "@/lib/use-handoff";
import { downloadText } from "@/lib/download";

const LABELS: Record<IocType, string> = { ipv4: "IPv4", ipv6: "IPv6", domains: "Domains", urls: "URLs", emails: "Emails", md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", cves: "CVEs" };

export default function IocHub() {
  const [tab, setTab] = useState<"ioc" | "domain" | "dork">("ioc");
  const [text, setText] = useState("");
  const [domainSeed, setDomainSeed] = useState("");

  useHandoff("ioc-hub", (h) => {
    if (!h.text) return;
    const t = h.text.trim();
    if (/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(t)) {
      setDomainSeed(t);
      setText(t);
    } else setText(h.text);
  });

  return (
    <div className="space-y-6">
      <Tabs
        value={tab}
        onChange={setTab}
        items={[
          { id: "ioc", label: "IOC extractor & pivots" },
          { id: "domain", label: "DNS / email grader & RDAP" },
          { id: "dork", label: "Dork builder" },
        ]}
      />
      {tab === "ioc" && <IocExtractor text={text} setText={setText} onDomain={(d) => (setDomainSeed(d), setTab("domain"))} />}
      {tab === "domain" && <DomainGrader seed={domainSeed} />}
      {tab === "dork" && <DorkBuilder />}
    </div>
  );
}

function IocExtractor({ text, setText, onDomain }: { text: string; setText: (s: string) => void; onDomain: (d: string) => void }) {
  const [priv, setPriv] = useState(false);
  const [defanged, setDefanged] = useState(true);
  const iocs = useMemo(() => (text ? extractIocs(text, { includePrivate: priv }) : null), [text, priv]);
  const total = iocs ? Object.values(iocs).reduce((n, a) => n + a.length, 0) : 0;
  const show = (v: string) => (defanged ? defang(v) : v);

  return (
    <div className="space-y-6">
      <SourceInput label="Threat report, logs, email, alert, anything" value={text} onChange={(v) => setText(v)} examples={["ioc"]} rows={8} />
      {iocs && (
        <>
          <div className="flex flex-wrap items-center gap-4">
            <span className="text-sm">
              <span className="mono font-medium">{total}</span> <span className="text-ink-3">indicators (refanged automatically)</span>
            </span>
            <Toggle checked={defanged} onChange={setDefanged} label="Display defanged" />
            <Toggle checked={priv} onChange={setPriv} label="Include private IPs" />
            <div className="ml-auto flex gap-2">
              <CopyButton text={() => Object.values(iocs).flat().map(show).join("\n")} label="Copy all" />
              <Button size="sm" onClick={() => downloadText("iocs.csv", iocsToCsv(iocs), "text/csv")}>
                CSV
              </Button>
              <Button size="sm" onClick={() => downloadText("iocs.stix.json", iocsToStix(iocs), "application/json")}>
                STIX 2.1
              </Button>
            </div>
          </div>
          <div className="grid gap-4 md:grid-cols-2">
            {(Object.keys(LABELS) as IocType[])
              .filter((k) => iocs[k].length)
              .map((k) => (
                <Card key={k} title={`${LABELS[k]} (${iocs[k].length})`} actions={<CopyButton text={iocs[k].map(show).join("\n")} />}>
                  <ul className="max-h-80 divide-y divide-line overflow-auto">
                    {iocs[k].map((v) => (
                      <li key={v} className="px-4 py-2">
                        <div className="break-all mono text-[12px]">{show(v)}</div>
                        <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1">
                          {k === "domains" && (
                            <button className="text-[11px] font-medium text-signal" onClick={() => onDomain(v)}>
                              Grade DNS →
                            </button>
                          )}
                          {pivotLinks(k, v).map((p) => (
                            <a key={p.label} href={p.url} target="_blank" rel="noopener noreferrer" className="text-[11px] text-ink-3 underline-offset-2 hover:text-ink hover:underline">
                              {p.label}
                            </a>
                          ))}
                        </div>
                      </li>
                    ))}
                  </ul>
                </Card>
              ))}
          </div>
          <Note>Pivot links open the third-party site in a new tab, the indicator goes to that service only when you click.</Note>
          {total > 0 && <CoffeeBanner />}
        </>
      )}
    </div>
  );
}

function DomainGrader({ seed }: { seed: string }) {
  const [domain, setDomain] = useState(seed);
  const [busy, setBusy] = useState(false);
  const [rep, setRep] = useState<DomainReport | null>(null);
  const [rdap, setRdap] = useState<RdapSummary | null>(null);
  const [err, setErr] = useState("");

  const run = async () => {
    const d = domain.trim();
    if (!d) return;
    setBusy(true);
    setErr("");
    setRep(null);
    setRdap(null);
    const [g, r] = await Promise.allSettled([gradeDomain(d), rdapDomain(d)]);
    if (g.status === "fulfilled") setRep(g.value);
    else setErr(`DNS lookup failed: ${(g.reason as Error).message}`);
    if (r.status === "fulfilled") setRdap(r.value);
    setBusy(false);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap gap-2">
        <Input value={domain} onChange={(e) => setDomain(e.target.value)} onKeyDown={(e) => e.key === "Enter" && run()} placeholder="example.com" className="max-w-sm" />
        <Button variant="primary" onClick={run} disabled={busy || !domain.trim()}>
          {busy && <Spinner />} Grade domain
        </Button>
      </div>
      <Note>Sends only the domain name to dns.google (DNS-over-HTTPS) and rdap.org. Nothing else leaves your browser.</Note>
      {err && <ErrorNote>{err}</ErrorNote>}
      {rep && (
        <div className="grid gap-6 lg:grid-cols-2">
          <div className="space-y-6">
            <div className="flex items-center gap-4">
              <div className={cx("flex h-14 w-14 items-center justify-center rounded-[var(--r-lg)] border-2 border-ink text-xl font-bold text-[#141413] shadow-[var(--sh)]", rep.grade.startsWith("A") ? "bg-mint" : rep.grade === "B" ? "bg-blue" : rep.grade === "C" ? "bg-yellow" : "bg-coral")}>{rep.grade}</div>
              <div>
                <div className="font-medium">{rep.domain}</div>
                <div className="text-xs text-ink-3">Email authentication & DNS hygiene</div>
              </div>
            </div>
            <FindingsList findings={rep.findings} emptyText="Excellent configuration." />
          </div>
          <div className="space-y-6">
            <Card title="Records">
              <div className="p-4">
                <KV
                  rows={[
                    ["A", rep.a.join(", ") || "-"],
                    ["AAAA", rep.aaaa.join(", ") || "-"],
                    ["MX", rep.mx.join(", ") || "-"],
                    ["NS", rep.ns.join(", ") || "-"],
                    ["SPF", rep.spf ?? "-"],
                    ["DMARC", rep.dmarc ?? "-"],
                    ["DKIM", rep.dkim.map((d) => d.selector).join(", ") || "-"],
                    ["MTA-STS", rep.mtaSts ?? "-"],
                    ["TLS-RPT", rep.tlsRpt ?? "-"],
                    ["BIMI", rep.bimi ?? "-"],
                    ["CAA", rep.caa.join(", ") || "-"],
                  ]}
                />
              </div>
            </Card>
            {rdap && (
              <Card title="RDAP (WHOIS)" actions={rdap.ageDays !== undefined && rdap.ageDays < 30 ? <Badge tone="crit">Newly registered</Badge> : null}>
                <div className="p-4">
                  <KV
                    rows={[
                      ["Registrar", rdap.registrar ?? "-"],
                      ["Created", rdap.created ? `${rdap.created.slice(0, 10)} (${rdap.ageDays} days ago)` : "-"],
                      ["Expires", rdap.expires?.slice(0, 10) ?? "-"],
                      ["Updated", rdap.updated?.slice(0, 10) ?? "-"],
                      ["Status", rdap.status.join(", ") || "-"],
                      ["Nameservers", rdap.nameservers.join(", ").toLowerCase() || "-"],
                    ]}
                  />
                </div>
              </Card>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function DorkBuilder() {
  const [engine, setEngine] = useState<"google" | "github" | "shodan">("google");
  const [target, setTarget] = useState("");
  const [custom, setCustom] = useState("");
  const presets = DORK_PRESETS[engine];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-3">
        <Tabs
          value={engine}
          onChange={setEngine}
          items={[
            { id: "google", label: "Google" },
            { id: "github", label: "GitHub code" },
            { id: "shodan", label: "Shodan" },
          ]}
        />
        <Input value={target} onChange={(e) => setTarget(e.target.value)} placeholder={engine === "shodan" ? "example.com or org name" : "example.com"} className="max-w-xs" />
      </div>
      <Note>Only search assets you own or are authorised to assess. Queries open on the search engine in a new tab.</Note>
      <div className="grid gap-3 md:grid-cols-2">
        {presets.map((p) => {
          const q = p.q(target || "example.com");
          return (
            <div key={p.id} className="rounded-md border border-line p-3">
              <div className="mb-1 text-sm font-medium">{p.label}</div>
              <code className="block break-all mono text-[12px] text-ink-2">{q}</code>
              <div className="mt-2 flex gap-3">
                <a href={dorkUrl(engine, q)} target="_blank" rel="noopener noreferrer" className={cx("text-xs underline underline-offset-2", !target && "pointer-events-none opacity-40")}>
                  Search ↗
                </a>
                <CopyButton text={q} />
              </div>
            </div>
          );
        })}
      </div>
      <Card title="Custom query">
        <div className="flex gap-2 p-4">
          <Input value={custom} onChange={(e) => setCustom(e.target.value)} placeholder='site:example.com intext:"confidential"' />
          <a href={custom ? dorkUrl(engine, custom) : undefined} target="_blank" rel="noopener noreferrer" className={cx("btn btn-primary", !custom && "pointer-events-none opacity-40")}>
            Search
          </a>
        </div>
      </Card>
    </div>
  );
}
