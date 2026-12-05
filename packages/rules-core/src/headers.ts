import type { Finding, Severity } from "./types.ts";

export interface HeaderAuditResult {
  grade: string;
  score: number;
  headers: Record<string, string[]>;
  csp?: Record<string, string[]>;
  findings: Finding[];
  status?: string;
}

export function parseHeaders(raw: string): { status?: string; headers: Record<string, string[]> } {
  const headers: Record<string, string[]> = {};
  let status: string | undefined;
  const lines = raw.replace(/\r/g, "").split("\n");
  let last = "";
  for (const line of lines) {
    if (!line.trim()) continue;
    if (/^HTTP\/[\d.]+\s+\d{3}/i.test(line)) {
      status = line.trim();
      continue;
    }
    if (/^[ \t]/.test(line) && last) {
      headers[last][headers[last].length - 1] += " " + line.trim();
      continue;
    }
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const name = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();
    (headers[name] ??= []).push(value);
    last = name;
  }
  return { status, headers };
}

export function parseCsp(policy: string): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const part of policy.split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const [name, ...values] = tokens;
    const key = name.toLowerCase();
    if (!(key in out)) out[key] = values;
  }
  return out;
}

/** Hosts that serve JSONP endpoints or user-controlled scripts: allow-listing them defeats script-src. */
const CSP_BYPASS_GADGETS: Array<[RegExp, string]> = [
  [/(?:^|\.)googleapis\.com$/, "JSONP endpoints on *.googleapis.com and hosted libraries (AngularJS) enable bypass"],
  [/(?:^|\.)google\.com$/, "google.com hosts JSONP callbacks (e.g. /complete/search?client=chrome&jsonp=)"],
  [/(?:^|\.)gstatic\.com$/, "gstatic.com hosts old AngularJS builds usable for CSP bypass"],
  [/(?:^|\.)ajax\.googleapis\.com$/, "Hosts AngularJS: template injection bypasses script-src"],
  [/(?:^|\.)cdnjs\.cloudflare\.com$/, "cdnjs hosts every version of AngularJS / Prototype: classic CSP bypass"],
  [/(?:^|\.)cdn\.jsdelivr\.net$/, "jsDelivr serves arbitrary npm/GitHub content: attacker can publish a payload"],
  [/(?:^|\.)unpkg\.com$/, "unpkg serves arbitrary npm packages: attacker can publish a payload"],
  [/(?:^|\.)raw\.githubusercontent\.com$/, "Serves arbitrary user content"],
  [/(?:^|\.)github\.io$/, "Any user can host scripts on github.io"],
  [/(?:^|\.)herokuapp\.com$/, "Shared hosting: attacker-controlled subdomains"],
  [/(?:^|\.)vercel\.app$/, "Shared hosting: attacker-controlled subdomains"],
  [/(?:^|\.)netlify\.app$/, "Shared hosting: attacker-controlled subdomains"],
  [/(?:^|\.)pages\.dev$/, "Shared hosting: attacker-controlled subdomains"],
  [/(?:^|\.)firebaseapp\.com$/, "Shared hosting: attacker-controlled subdomains"],
  [/(?:^|\.)amazonaws\.com$/, "S3 buckets are attacker-registrable"],
  [/(?:^|\.)azurewebsites\.net$/, "Shared hosting: attacker-controlled subdomains"],
  [/(?:^|\.)facebook\.(?:com|net)$/, "Facebook Graph JSONP callbacks"],
  [/(?:^|\.)yandex\.(?:ru|net)$/, "Yandex JSONP endpoints"],
  [/(?:^|\.)twitter\.com$|(?:^|\.)x\.com$/, "Legacy JSONP endpoints"],
  [/(?:^|\.)youtube\.com$/, "JSONP callbacks"],
  [/(?:^|\.)doubleclick\.net$/, "Ad scripts with callback parameters"],
];

function hostOf(src: string): string | null {
  const m = /^(?:[a-z][a-z0-9+.-]*:\/\/)?(\*\.)?([a-z0-9.-]+\.[a-z]{2,})(?::\d+)?(?:\/|$)/i.exec(src);
  return m ? m[2].toLowerCase() : null;
}

export function auditCsp(policy: string): { findings: Finding[]; directives: Record<string, string[]> } {
  const d = parseCsp(policy);
  const f: Finding[] = [];
  const add = (ruleId: string, title: string, severity: Severity, message: string, fix?: string) => f.push({ ruleId: `csp/${ruleId}`, title, severity, message, fix, cwe: "CWE-693", category: "csp" });
  const script = d["script-src-elem"] ?? d["script-src"] ?? d["default-src"];
  const hasNonceOrHash = (v?: string[]) => !!v?.some((x) => /^'(?:nonce-|sha(?:256|384|512)-)/.test(x));
  const strictDynamic = script?.includes("'strict-dynamic'");

  if (!script) add("no-script-src", "No script-src or default-src", "high", "Scripts can load from anywhere.", "Add script-src 'self' 'nonce-…' 'strict-dynamic'.");
  else {
    if (script.includes("'unsafe-inline'") && !hasNonceOrHash(script)) add("unsafe-inline", "'unsafe-inline' in script-src", "high", "Inline <script> and event handlers execute: XSS is not mitigated.", "Use nonces or hashes; with a nonce present, browsers ignore 'unsafe-inline'.");
    if (script.includes("'unsafe-eval'")) add("unsafe-eval", "'unsafe-eval' in script-src", "medium", "eval()/new Function() are allowed, enabling DOM-XSS gadgets.", "Refactor to avoid eval; use 'wasm-unsafe-eval' if only WASM needs it.");
    if (script.some((s) => s === "*" || /^(?:https?:|data:|blob:|filesystem:)$/.test(s)) && !strictDynamic) {
      add("wildcard-source", "Wildcard / scheme source in script-src", "high", `Sources ${script.filter((s) => s === "*" || /^(?:https?:|data:|blob:)$/.test(s)).join(" ")} allow loading attacker scripts.`, "Remove wildcards; allow-list exact origins or use strict-dynamic.");
    }
    if (!strictDynamic) {
      for (const src of script) {
        const host = hostOf(src);
        if (!host) continue;
        const gadget = CSP_BYPASS_GADGETS.find(([re]) => re.test(host));
        if (gadget) add("bypass-gadget", `Known bypass host: ${src}`, "high", gadget[1], "Replace host allow-lists with nonces + 'strict-dynamic', or self-host the dependency.");
      }
    }
  }
  if (!d["object-src"] && !(d["default-src"]?.includes("'none'"))) add("object-src", "object-src not restricted", "medium", "Plugins (<object>/<embed>) can be used to execute script.", "Add object-src 'none'.");
  if (!d["base-uri"]) add("base-uri", "base-uri missing", "medium", "Injected <base> tags can hijack relative script URLs (even nonce-based policies).", "Add base-uri 'none' or 'self'.");
  if (!d["frame-ancestors"]) add("frame-ancestors", "frame-ancestors missing", "low", "Page may be framed (clickjacking) unless X-Frame-Options is set.", "Add frame-ancestors 'none' or 'self'.");
  if (!d["form-action"]) add("form-action", "form-action missing", "low", "Injected forms can post credentials to attacker origins.", "Add form-action 'self'.");
  if (d["report-uri"] === undefined && d["report-to"] === undefined) add("no-reporting", "No CSP violation reporting", "info", "You won't see violations or attacks in progress.", "Add report-to with a Reporting-Endpoints header.");
  if (d["upgrade-insecure-requests"] === undefined) add("upgrade-insecure", "upgrade-insecure-requests not set", "info", "Mixed-content subresources aren't auto-upgraded.");
  if (d["require-trusted-types-for"] === undefined) add("trusted-types", "Trusted Types not enforced", "info", "require-trusted-types-for 'script' locks down DOM XSS sinks in Chromium.");
  return { findings: f, directives: d };
}

const SEV_PENALTY: Record<Severity, number> = { critical: 30, high: 20, medium: 10, low: 5, info: 0 };

export function auditHeaders(raw: string): HeaderAuditResult {
  const trimmed = raw.trim();
  const looksLikeBareCsp = !/:\s/.test(trimmed.split("\n")[0]) || /^(?:default|script|style|img|connect|object|frame|base)-[a-z-]*\s/i.test(trimmed);
  if (looksLikeBareCsp && !/^HTTP\//i.test(trimmed)) {
    const { findings, directives } = auditCsp(trimmed);
    const score = Math.max(0, 100 - findings.reduce((s, x) => s + SEV_PENALTY[x.severity], 0));
    return { grade: grade(score), score, headers: {}, csp: directives, findings };
  }
  const { status, headers } = parseHeaders(raw);
  const h = (n: string) => headers[n]?.[0];
  const f: Finding[] = [];
  const add = (ruleId: string, title: string, severity: Severity, message?: string, fix?: string, cwe?: string) =>
    f.push({ ruleId: `hdr/${ruleId}`, title, severity, message, fix, cwe, category: "headers" });

  let csp: Record<string, string[]> | undefined;
  const cspVal = h("content-security-policy");
  if (!cspVal) {
    add("no-csp", "Content-Security-Policy missing", "high", h("content-security-policy-report-only") ? "Only a Report-Only policy is present: it is not enforced." : "No defense-in-depth against XSS.", "Deploy a nonce-based strict CSP.", "CWE-693");
  } else {
    const r = auditCsp(cspVal);
    csp = r.directives;
    f.push(...r.findings);
  }
  const hsts = h("strict-transport-security");
  if (!hsts) add("no-hsts", "Strict-Transport-Security missing", "medium", "First visits and typed URLs can be downgraded to HTTP (SSL stripping).", "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload", "CWE-319");
  else {
    const maxAge = Number(/max-age=(\d+)/i.exec(hsts)?.[1] ?? 0);
    if (maxAge < 15552000) add("hsts-short", "HSTS max-age below 180 days", "low", `max-age=${maxAge}.`, "Use at least 31536000 (1 year).");
    if (!/includesubdomains/i.test(hsts)) add("hsts-subdomains", "HSTS without includeSubDomains", "info", "Subdomains can still be downgraded / used for cookie tossing.");
  }
  const xfo = h("x-frame-options");
  if (!xfo && !csp?.["frame-ancestors"]) add("no-xfo", "Clickjacking protection missing", "medium", "Neither X-Frame-Options nor CSP frame-ancestors is set.", "X-Frame-Options: DENY or CSP frame-ancestors 'none'.", "CWE-1021");
  if (xfo && /allow-from/i.test(xfo)) add("xfo-allow-from", "X-Frame-Options ALLOW-FROM is obsolete", "low", "Ignored by modern browsers.", "Use CSP frame-ancestors.");
  if (h("x-content-type-options")?.toLowerCase() !== "nosniff") add("no-nosniff", "X-Content-Type-Options: nosniff missing", "low", "MIME sniffing can turn uploads into scripts.", "X-Content-Type-Options: nosniff");
  if (!h("referrer-policy")) add("no-referrer-policy", "Referrer-Policy missing", "low", "Full URLs (tokens in query strings) may leak via Referer.", "Referrer-Policy: strict-origin-when-cross-origin");
  else if (/unsafe-url|no-referrer-when-downgrade/i.test(h("referrer-policy")!)) add("weak-referrer", "Weak Referrer-Policy", "low", h("referrer-policy"));
  if (!h("permissions-policy")) add("no-permissions-policy", "Permissions-Policy missing", "info", "Powerful features (camera, geolocation…) aren't explicitly disabled.", "Permissions-Policy: camera=(), microphone=(), geolocation=()");
  if (!h("cross-origin-opener-policy")) add("no-coop", "Cross-Origin-Opener-Policy missing", "info", "Window references allow XS-Leaks.", "Cross-Origin-Opener-Policy: same-origin");
  const xxss = h("x-xss-protection");
  if (xxss && /^1/.test(xxss)) add("xxss-enabled", "X-XSS-Protection enabled", "info", "The legacy XSS auditor is removed and was itself an XS-Leak vector.", "X-XSS-Protection: 0");

  const acao = h("access-control-allow-origin");
  const acac = h("access-control-allow-credentials");
  if (acao === "*" && acac?.toLowerCase() === "true") add("cors-wildcard-creds", "CORS wildcard with credentials", "high", "Browsers reject this, but it signals a misconfigured CORS layer that may reflect origins.", undefined, "CWE-942");
  else if (acao === "null") add("cors-null", "CORS allows the 'null' origin", "high", "Sandboxed iframes/data: URLs send Origin: null: any attacker can match it.", "Never allow-list null.", "CWE-942");
  else if (acao && acao !== "*" && acac?.toLowerCase() === "true") add("cors-creds", "Credentialed CORS", "info", `Allowed origin ${acao} with credentials. Verify the server doesn't reflect arbitrary Origin headers.`);
  else if (acao === "*") add("cors-wildcard", "CORS allows any origin", "low", "Fine for public, unauthenticated APIs only.");

  for (const cookie of headers["set-cookie"] ?? []) {
    const name = cookie.split("=")[0].trim();
    const lower = cookie.toLowerCase();
    const sessiony = /sess|auth|token|jwt|sid|login|remember/i.test(name);
    const missing = [!/;\s*secure/.test(lower) && "Secure", !/;\s*httponly/.test(lower) && "HttpOnly", !/;\s*samesite=/.test(lower) && "SameSite"].filter(Boolean);
    if (/samesite=none/.test(lower) && !/;\s*secure/.test(lower)) add("cookie-samesite-none", `Cookie ${name}: SameSite=None without Secure`, "medium", "Browsers reject it, and it signals CSRF exposure.");
    if (missing.length) add("cookie-flags", `Cookie ${name} missing ${missing.join(", ")}`, sessiony ? "medium" : "low", cookie.length > 120 ? cookie.slice(0, 120) + "…" : cookie, "Set-Cookie: name=value; Path=/; Secure; HttpOnly; SameSite=Lax", "CWE-614");
    if (sessiony && !/^__(?:Host|Secure)-/.test(name)) add("cookie-prefix", `Cookie ${name}: consider __Host- prefix`, "info", "__Host- binds the cookie to the exact origin and blocks subdomain tossing.");
  }
  for (const leak of ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-runtime", "x-debug-token", "x-debug-token-link"]) {
    const v = h(leak);
    if (v && (/\d/.test(v) || leak !== "server")) add("info-leak", `Version disclosure: ${leak}`, "low", `${leak}: ${v}`, `Remove or genericise the ${leak} header.`, "CWE-200");
  }
  const cc = h("cache-control");
  if (headers["set-cookie"]?.length && (!cc || !/no-store|private/i.test(cc))) add("cache-sensitive", "Response sets cookies but is cacheable", "low", `Cache-Control: ${cc ?? "(none)"}`, "Use Cache-Control: no-store for authenticated responses.");

  const score = Math.max(0, 100 - f.reduce((s, x) => s + SEV_PENALTY[x.severity], 0));
  return { grade: grade(score), score, headers, csp, findings: f, status };
}

function grade(score: number): string {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 70) return "B";
  if (score >= 55) return "C";
  if (score >= 40) return "D";
  if (score >= 25) return "E";
  return "F";
}
