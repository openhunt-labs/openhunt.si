import type { Finding } from "./types.ts";

export interface DnsAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

const TYPE_NUM: Record<string, number> = { A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };

/** Google DNS-over-HTTPS JSON API. Only the queried hostname leaves the browser. */
export async function doh(name: string, type: keyof typeof TYPE_NUM): Promise<DnsAnswer[]> {
  const res = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: "application/dns-json" } });
  if (!res.ok) throw new Error(`DoH ${type} ${name}: HTTP ${res.status}`);
  const data = (await res.json()) as { Answer?: DnsAnswer[] };
  return (data.Answer ?? []).filter((a) => a.type === TYPE_NUM[type]);
}

const txt = (a: DnsAnswer) => a.data.replace(/^"|"$/g, "").replace(/"\s*"/g, "");

export interface DomainReport {
  domain: string;
  a: string[];
  aaaa: string[];
  mx: string[];
  ns: string[];
  caa: string[];
  spf?: string;
  dmarc?: string;
  bimi?: string;
  mtaSts?: string;
  tlsRpt?: string;
  dkim: Array<{ selector: string; record: string }>;
  grade: string;
  findings: Finding[];
}

const COMMON_DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "dkim", "mail", "smtp", "mandrill", "mxvault", "sendgrid", "amazonses", "zoho", "protonmail", "fm1", "fm2", "fm3"];

export async function gradeDomain(domain: string): Promise<DomainReport> {
  const d = domain.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/\.$/, "");
  const safe = async (p: Promise<DnsAnswer[]>) => p.catch(() => [] as DnsAnswer[]);
  const [a, aaaa, mx, ns, caa, txtRoot, dmarc, bimi, mtaSts, tlsRpt] = await Promise.all([
    safe(doh(d, "A")),
    safe(doh(d, "AAAA")),
    safe(doh(d, "MX")),
    safe(doh(d, "NS")),
    safe(doh(d, "CAA")),
    safe(doh(d, "TXT")),
    safe(doh(`_dmarc.${d}`, "TXT")),
    safe(doh(`default._bimi.${d}`, "TXT")),
    safe(doh(`_mta-sts.${d}`, "TXT")),
    safe(doh(`_smtp._tls.${d}`, "TXT")),
  ]);
  const dkimResults = await Promise.all(
    COMMON_DKIM_SELECTORS.map(async (s) => {
      const r = await safe(doh(`${s}._domainkey.${d}`, "TXT"));
      const rec = r.map(txt).find((x) => /v=DKIM1|k=rsa|p=/.test(x));
      return rec ? { selector: s, record: rec } : null;
    }),
  );
  const dkim = dkimResults.filter((x): x is { selector: string; record: string } => !!x);
  const spfRecs = txtRoot.map(txt).filter((t) => /^v=spf1/i.test(t));
  const dmarcRec = dmarc.map(txt).find((t) => /^v=DMARC1/i.test(t));
  const findings: Finding[] = [];
  const add = (ruleId: string, title: string, severity: Finding["severity"], message?: string, fix?: string) => findings.push({ ruleId: `dns/${ruleId}`, title, severity, message, fix, category: "dns" });
  const sendsMail = mx.length > 0 && !mx.some((m) => /^0 \.$/.test(m.data));

  if (spfRecs.length === 0) add("no-spf", "No SPF record", sendsMail ? "high" : "medium", "Anyone can send mail claiming to be this domain.", sendsMail ? "Publish v=spf1 include:<your ESP> -all" : "For non-sending domains publish: v=spf1 -all");
  else if (spfRecs.length > 1) add("multiple-spf", "Multiple SPF records", "high", "RFC 7208: multiple records cause a permerror: SPF fails.", "Merge into a single record.");
  else {
    const spf = spfRecs[0];
    if (/\+all\b/.test(spf)) add("spf-plus-all", "SPF ends with +all", "critical", "Explicitly authorises every server on the internet.", "Use -all or ~all.");
    else if (/\?all\b/.test(spf)) add("spf-neutral", "SPF ends with ?all (neutral)", "medium", "Provides no protection.");
    else if (/~all\b/.test(spf)) add("spf-softfail", "SPF uses ~all (softfail)", "low", "Acceptable with DMARC p=reject; otherwise prefer -all.");
    else if (!/-all\b|redirect=/.test(spf)) add("spf-no-all", "SPF has no 'all' mechanism", "medium");
    const lookups = (spf.match(/\b(?:include|a|mx|ptr|exists|redirect)[:=]/g) ?? []).length + (spf.match(/\s(?:a|mx)(?:\s|$)/g) ?? []).length;
    if (lookups > 10) add("spf-lookups", "SPF exceeds 10 DNS lookups", "high", `${lookups} lookup mechanisms → permerror.`, "Flatten includes.");
    else if (lookups > 8) add("spf-lookups-near", "SPF close to 10-lookup limit", "low", `${lookups} lookup mechanisms.`);
    if (/\bptr\b/.test(spf)) add("spf-ptr", "SPF uses deprecated ptr mechanism", "low");
  }
  if (!dmarcRec) add("no-dmarc", "No DMARC record", "high", "Receivers have no policy for spoofed mail, and you get no reports.", `_dmarc.${d} TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@${d}"`);
  else {
    const p = /\bp=(\w+)/i.exec(dmarcRec)?.[1]?.toLowerCase();
    const sp = /\bsp=(\w+)/i.exec(dmarcRec)?.[1]?.toLowerCase();
    const pct = Number(/\bpct=(\d+)/i.exec(dmarcRec)?.[1] ?? 100);
    if (p === "none") add("dmarc-none", "DMARC policy is p=none (monitor only)", "medium", "Spoofed mail is still delivered.", "Move to p=quarantine then p=reject once reports are clean.");
    if (sp === "none" && p !== "none") add("dmarc-sp-none", "Subdomain policy sp=none", "medium", "Subdomains can be spoofed.");
    if (pct < 100) add("dmarc-pct", `DMARC applies to only ${pct}% of mail`, "low");
    if (!/\brua=/i.test(dmarcRec)) add("dmarc-no-rua", "DMARC has no aggregate report address (rua)", "low", "You won't see who is sending as your domain.");
  }
  if (sendsMail && dkim.length === 0) add("no-dkim", "No DKIM key found at common selectors", "info", `Checked ${COMMON_DKIM_SELECTORS.length} common selectors; your provider may use a custom one.`);
  for (const k of dkim) {
    const p = /p=([A-Za-z0-9+/=]*)/.exec(k.record)?.[1] ?? "";
    if (!p) add("dkim-revoked", `DKIM selector ${k.selector} is revoked (empty p=)`, "info");
    else if (p.length < 300 && /k=rsa|^v=DKIM1(?!.*k=ed25519)/.test(k.record)) add("dkim-weak", `DKIM selector ${k.selector} uses a ≤1024-bit RSA key`, "medium", undefined, "Rotate to 2048-bit RSA or Ed25519.");
  }
  if (sendsMail && !mtaSts.length) add("no-mta-sts", "No MTA-STS policy", "low", "Inbound SMTP TLS can be downgraded.");
  if (sendsMail && !tlsRpt.length) add("no-tls-rpt", "No TLS-RPT record", "info");
  if (!caa.length) add("no-caa", "No CAA record", "low", "Any public CA may issue certificates for this domain.", `${d} CAA 0 issue "letsencrypt.org"`);
  if (!bimi.length && dmarcRec && /p=(?:quarantine|reject)/i.test(dmarcRec)) add("no-bimi", "No BIMI record", "info", "Optional: show your logo in supporting inboxes.");

  const pen = { critical: 35, high: 20, medium: 10, low: 4, info: 0 } as const;
  const score = Math.max(0, 100 - findings.reduce((s, f) => s + pen[f.severity], 0));
  const grade = score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 55 ? "C" : score >= 40 ? "D" : "F";
  return {
    domain: d,
    a: a.map((x) => x.data),
    aaaa: aaaa.map((x) => x.data),
    mx: mx.map((x) => x.data),
    ns: ns.map((x) => x.data),
    caa: caa.map((x) => x.data),
    spf: spfRecs[0],
    dmarc: dmarcRec,
    bimi: bimi.map(txt)[0],
    mtaSts: mtaSts.map(txt)[0],
    tlsRpt: tlsRpt.map(txt)[0],
    dkim,
    grade,
    findings,
  };
}

export interface RdapSummary {
  handle?: string;
  registrar?: string;
  created?: string;
  updated?: string;
  expires?: string;
  status: string[];
  nameservers: string[];
  ageDays?: number;
  raw: unknown;
}

export async function rdapDomain(domain: string): Promise<RdapSummary> {
  const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { headers: { accept: "application/rdap+json" } });
  if (!res.ok) throw new Error(`RDAP returned HTTP ${res.status}`);
  const data = (await res.json()) as {
    handle?: string;
    events?: Array<{ eventAction: string; eventDate: string }>;
    status?: string[];
    nameservers?: Array<{ ldhName?: string }>;
    entities?: Array<{ roles?: string[]; vcardArray?: [string, Array<[string, unknown, string, string]>] }>;
  };
  const ev = (a: string) => data.events?.find((e) => e.eventAction === a)?.eventDate;
  const registrarEnt = data.entities?.find((e) => e.roles?.includes("registrar"));
  const registrar = registrarEnt?.vcardArray?.[1]?.find((v) => v[0] === "fn")?.[3];
  const created = ev("registration");
  return {
    handle: data.handle,
    registrar,
    created,
    updated: ev("last changed"),
    expires: ev("expiration"),
    status: data.status ?? [],
    nameservers: (data.nameservers ?? []).map((n) => n.ldhName ?? "").filter(Boolean),
    ageDays: created ? Math.floor((Date.now() - new Date(created).getTime()) / 86400000) : undefined,
    raw: data,
  };
}
