export interface IocSet {
  ipv4: string[];
  ipv6: string[];
  domains: string[];
  urls: string[];
  emails: string[];
  md5: string[];
  sha1: string[];
  sha256: string[];
  cves: string[];
}

export type IocType = keyof IocSet;

const COMMON_FILE_EXT = /\.(?:js|ts|tsx|jsx|json|py|go|rs|rb|php|java|cs|css|scss|html?|md|txt|log|yml|yaml|toml|lock|png|jpe?g|gif|svg|ico|pdf|zip|exe|dll|so|sh|ps1|bat|cfg|conf|ini|xml|csv)$/i;

/** Convert defanged indicators back to their live form for parsing. */
export function refang(s: string): string {
  return s
    .replace(/h[xX]{2}p(s?)(?:\[:\/\/\]|(?::|\[:\])\/\/)/g, "http$1://")
    .replace(/\[:\/\/\]/g, "://")
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, ".")
    .replace(/\[:\]/g, ":")
    .replace(/\[@\]|\[at\]|\(at\)/gi, "@")
    .replace(/\[\/\]/g, "/");
}

export function defang(s: string): string {
  return s
    .replace(/^http(s?):\/\//i, "hxxp$1[://]")
    .replace(/\b(https?):\/\//gi, (_, p) => `${p.replace(/t/gi, "x")}[://]`)
    .replace(/\.(?=[^.\s/]*(?:[/:\s]|$))/g, "[.]")
    .replace(/@/g, "[@]");
}

function isPrivateV4(ip: string): boolean {
  const [a, b] = ip.split(".").map(Number);
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || a === 0 || a >= 224;
}

export function extractIocs(input: string, opts: { includePrivate?: boolean } = {}): IocSet {
  const text = refang(input);
  const uniq = (xs: string[]) => [...new Set(xs)];
  const urls = uniq([...text.matchAll(/\b(?:https?|ftp|wss?):\/\/[^\s<>"'`)\]}]+/gi)].map((m) => m[0].replace(/[.,;:!?]+$/, "")));
  const emails = uniq([...text.matchAll(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g)].map((m) => m[0].toLowerCase()));
  const ipv4 = uniq(
    [...text.matchAll(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g)]
      .map((m) => m[0])
      .filter((ip) => opts.includePrivate || !isPrivateV4(ip)),
  );
  const ipv6 = uniq(
    [...text.matchAll(/(?<![\w:])(?:[0-9a-f]{1,4}:){2,7}(?::?[0-9a-f]{1,4}){1,7}(?![\w:])|(?<![\w:])(?:[0-9a-f]{1,4}:){1,7}:(?![\w:])/gi)]
      .map((m) => m[0])
      .filter((ip) => ip.includes(":") && ip.length > 6 && /[a-f]|::/i.test(ip) && (opts.includePrivate || !/^(?:fe80|fc|fd|::1$)/i.test(ip))),
  );
  const sha256 = uniq([...text.matchAll(/\b[a-f0-9]{64}\b/gi)].map((m) => m[0].toLowerCase()));
  const sha1 = uniq([...text.matchAll(/\b[a-f0-9]{40}\b/gi)].map((m) => m[0].toLowerCase()));
  const md5 = uniq([...text.matchAll(/\b[a-f0-9]{32}\b/gi)].map((m) => m[0].toLowerCase()));
  const cves = uniq([...text.matchAll(/\bCVE-\d{4}-\d{4,7}\b/gi)].map((m) => m[0].toUpperCase()));
  const emailDomains = new Set(emails.map((e) => e.split("@")[1]));
  const domains = uniq(
    [...text.matchAll(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})\b/gi)]
      .map((m) => m[0].toLowerCase())
      .filter((d) => !COMMON_FILE_EXT.test(d) && !/^\d+(?:\.\d+)+$/.test(d) && !/\.(?:prototype|length|exports|module|console|window|document)$/.test(d)),
  ).filter((d) => !emailDomains.has(d) || urls.some((u) => u.includes(d)));
  return { ipv4, ipv6, domains, urls, emails, md5, sha1, sha256, cves };
}

export function iocsToCsv(set: IocSet): string {
  const rows = ["type,value,defanged"];
  for (const [type, values] of Object.entries(set) as [IocType, string[]][]) for (const v of values) rows.push(`${type},"${v.replace(/"/g, '""')}","${defang(v).replace(/"/g, '""')}"`);
  return rows.join("\n");
}

function uuid(): string {
  return crypto.randomUUID();
}

export function iocsToStix(set: IocSet): string {
  const now = new Date().toISOString();
  const pattern: Record<IocType, (v: string) => string> = {
    ipv4: (v) => `[ipv4-addr:value = '${v}']`,
    ipv6: (v) => `[ipv6-addr:value = '${v}']`,
    domains: (v) => `[domain-name:value = '${v}']`,
    urls: (v) => `[url:value = '${v.replace(/'/g, "\\'")}']`,
    emails: (v) => `[email-addr:value = '${v}']`,
    md5: (v) => `[file:hashes.MD5 = '${v}']`,
    sha1: (v) => `[file:hashes.'SHA-1' = '${v}']`,
    sha256: (v) => `[file:hashes.'SHA-256' = '${v}']`,
    cves: (v) => `[vulnerability:name = '${v}']`,
  };
  const objects = (Object.entries(set) as [IocType, string[]][])
    .filter(([t]) => t !== "cves")
    .flatMap(([type, values]) =>
      values.map((v) => ({
        type: "indicator",
        spec_version: "2.1",
        id: `indicator--${uuid()}`,
        created: now,
        modified: now,
        name: v,
        pattern: pattern[type](v),
        pattern_type: "stix",
        valid_from: now,
        labels: ["openhunt-extracted"],
      })),
    );
  return JSON.stringify({ type: "bundle", id: `bundle--${uuid()}`, objects }, null, 2);
}

export interface PivotLink {
  label: string;
  url: string;
}

export function pivotLinks(type: IocType, value: string): PivotLink[] {
  const v = encodeURIComponent(value);
  switch (type) {
    case "ipv4":
    case "ipv6":
      return [
        { label: "VirusTotal", url: `https://www.virustotal.com/gui/ip-address/${v}` },
        { label: "Shodan", url: `https://www.shodan.io/host/${v}` },
        { label: "AbuseIPDB", url: `https://www.abuseipdb.com/check/${v}` },
        { label: "GreyNoise", url: `https://viz.greynoise.io/ip/${v}` },
        { label: "Censys", url: `https://search.censys.io/hosts/${v}` },
        { label: "URLScan", url: `https://urlscan.io/search/#page.ip:${v}` },
        { label: "RDAP", url: `https://rdap.org/ip/${v}` },
      ];
    case "domains":
      return [
        { label: "VirusTotal", url: `https://www.virustotal.com/gui/domain/${v}` },
        { label: "crt.sh", url: `https://crt.sh/?q=${v}` },
        { label: "URLScan", url: `https://urlscan.io/search/#domain:${v}` },
        { label: "Shodan", url: `https://www.shodan.io/search?query=hostname%3A${v}` },
        { label: "SecurityTrails", url: `https://securitytrails.com/domain/${v}/dns` },
        { label: "RDAP", url: `https://rdap.org/domain/${v}` },
        { label: "Wayback", url: `https://web.archive.org/web/*/${v}` },
      ];
    case "urls":
      return [
        { label: "VirusTotal", url: `https://www.virustotal.com/gui/search/${encodeURIComponent(encodeURIComponent(value))}` },
        { label: "URLScan", url: `https://urlscan.io/search/#page.url:${encodeURIComponent(JSON.stringify(value))}` },
        { label: "Wayback", url: `https://web.archive.org/web/*/${value}` },
      ];
    case "md5":
    case "sha1":
    case "sha256":
      return [
        { label: "VirusTotal", url: `https://www.virustotal.com/gui/file/${v}` },
        { label: "MalwareBazaar", url: `https://bazaar.abuse.ch/browse.php?search=${type === "md5" ? "md5" : type === "sha1" ? "sha1" : "sha256"}%3A${v}` },
        { label: "Hybrid Analysis", url: `https://www.hybrid-analysis.com/search?query=${v}` },
        { label: "CIRCL hashlookup", url: `https://hashlookup.circl.lu/lookup/${type}/${v}` },
      ];
    case "emails":
      return [{ label: "Have I Been Pwned", url: `https://haveibeenpwned.com/account/${v}` }];
    case "cves":
      return [
        { label: "NVD", url: `https://nvd.nist.gov/vuln/detail/${v}` },
        { label: "OSV", url: `https://osv.dev/vulnerability/${v}` },
        { label: "CISA KEV", url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${v}` },
        { label: "GitHub Advisories", url: `https://github.com/advisories?query=${v}` },
      ];
  }
}

export interface DorkInput {
  engine: "google" | "github" | "shodan";
  target: string;
  presets: string[];
}

export const DORK_PRESETS: Record<DorkInput["engine"], Array<{ id: string; label: string; q: (t: string) => string }>> = {
  google: [
    { id: "exposed-docs", label: "Exposed documents", q: (t) => `site:${t} (ext:pdf OR ext:docx OR ext:xlsx OR ext:pptx)` },
    { id: "config", label: "Config & env files", q: (t) => `site:${t} (ext:env OR ext:yml OR ext:ini OR ext:conf OR ext:cfg)` },
    { id: "login", label: "Login portals", q: (t) => `site:${t} (inurl:login OR inurl:signin OR intitle:"admin")` },
    { id: "dirlist", label: "Directory listings", q: (t) => `site:${t} intitle:"index of"` },
    { id: "subdomains", label: "Subdomains", q: (t) => `site:*.${t} -www` },
    { id: "errors", label: "Error pages / stack traces", q: (t) => `site:${t} ("stack trace" OR "Traceback" OR "Warning: mysql")` },
    { id: "paste", label: "Mentions on paste sites", q: (t) => `"${t}" (site:pastebin.com OR site:ghostbin.com OR site:justpaste.it)` },
  ],
  github: [
    { id: "secrets", label: "Leaked secrets", q: (t) => `"${t}" (password OR secret OR api_key OR token)` },
    { id: "env", label: ".env files", q: (t) => `"${t}" path:**/.env` },
    { id: "internal-hosts", label: "Internal hostnames", q: (t) => `"${t}" (internal OR staging OR corp)` },
    { id: "keys", label: "Private keys", q: (t) => `"${t}" "BEGIN RSA PRIVATE KEY"` },
    { id: "ci", label: "CI configs", q: (t) => `"${t}" path:.github/workflows` },
  ],
  shodan: [
    { id: "hostname", label: "Hosts by hostname", q: (t) => `hostname:${t}` },
    { id: "ssl", label: "TLS certs", q: (t) => `ssl.cert.subject.cn:${t}` },
    { id: "org", label: "Organisation", q: (t) => `org:"${t}"` },
    { id: "rdp", label: "Exposed RDP", q: (t) => `hostname:${t} port:3389` },
    { id: "db", label: "Exposed databases", q: (t) => `hostname:${t} (port:27017 OR port:9200 OR port:6379 OR port:5432)` },
    { id: "favicon", label: "Favicon hash (paste hash)", q: (t) => `http.favicon.hash:${t}` },
  ],
};

export function dorkUrl(engine: DorkInput["engine"], q: string): string {
  const e = encodeURIComponent(q);
  if (engine === "google") return `https://www.google.com/search?q=${e}`;
  if (engine === "github") return `https://github.com/search?type=code&q=${e}`;
  return `https://www.shodan.io/search?query=${e}`;
}
