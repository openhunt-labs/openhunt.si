import { SECRET_PATTERNS } from "./secrets.ts";

export type RedactKind = "SECRET" | "JWT" | "EMAIL" | "IPV4" | "IPV6" | "HOST" | "URL_CRED" | "AWS_ACCOUNT" | "UUID" | "PHONE" | "CARD" | "MAC" | "PATH_USER";

export interface RedactOptions {
  kinds?: Partial<Record<RedactKind, boolean>>;
  /** Domain suffixes treated as internal hostnames (e.g. corp.example.com, .internal). */
  internalDomains?: string[];
}

export interface RedactResult {
  output: string;
  map: Record<string, string>;
  counts: Partial<Record<RedactKind, number>>;
}

const DEFAULT_KINDS: Record<RedactKind, boolean> = {
  SECRET: true,
  JWT: true,
  EMAIL: true,
  IPV4: true,
  IPV6: true,
  HOST: true,
  URL_CRED: true,
  AWS_ACCOUNT: true,
  UUID: false,
  PHONE: false,
  CARD: true,
  MAC: false,
  PATH_USER: true,
};

const PLACEHOLDER = /\[[A-Z0-9_]+_\d+\]/;

const DEFAULT_INTERNAL = [".internal", ".local", ".corp", ".lan", ".intranet", ".private", ".svc.cluster.local", ".ec2.internal", ".compute.internal"];

function luhn(num: string): boolean {
  const digits = num.replace(/\D/g, "");
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = +digits[i];
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0 && digits.length >= 13;
}

export function redact(text: string, opts: RedactOptions = {}): RedactResult {
  const kinds = { ...DEFAULT_KINDS, ...opts.kinds };
  const internal = [...DEFAULT_INTERNAL, ...(opts.internalDomains ?? []).map((d) => (d.startsWith(".") ? d : `.${d}`))];
  const map: Record<string, string> = {};
  const reverse = new Map<string, string>();
  const counts: Partial<Record<RedactKind, number>> = {};
  let out = text;

  const token = (kind: RedactKind, value: string) => {
    const existing = reverse.get(`${kind}:${value}`);
    if (existing) return existing;
    counts[kind] = (counts[kind] ?? 0) + 1;
    const t = `[${kind}_${counts[kind]}]`;
    map[t] = value;
    reverse.set(`${kind}:${value}`, t);
    return t;
  };
  const replace = (kind: RedactKind, re: RegExp, pick?: (m: RegExpExecArray) => string | null) => {
    if (!kinds[kind]) return;
    out = out.replace(re, (...args) => {
      const m = args.slice(0, -2) as unknown as RegExpExecArray;
      const full = m[0];
      const val = pick ? pick(m) : full;
      if (!val || PLACEHOLDER.test(val)) return full;
      return full.replace(val, token(kind, val));
    });
  };

  replace("JWT", /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g);
  replace("URL_CRED", /\b[a-z][a-z0-9+.-]*:\/\/[^\s:@/]+:([^\s@/]+)@/gi, (m) => m[1]);
  if (kinds.SECRET) {
    for (const p of SECRET_PATTERNS) {
      if (p.id === "jwt" || p.id.startsWith("generic") || p.id === "db-connection-string" || p.id === "basic-auth-url") continue;
      const re = new RegExp(p.re.source, p.re.flags);
      replace("SECRET", re, (m) => (p.group ? m[p.group] : m[0]) ?? null);
    }
    replace(
      "SECRET",
      /\b(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|client[_-]?secret|authorization)\b["']?\s*[:=]\s*["']?(?:Bearer\s+|Basic\s+)?([^\s"',;]{6,})/gi,
      (m) => m[1],
    );
    replace("SECRET", /\bBearer\s+([A-Za-z0-9._~+/=-]{16,})/g, (m) => m[1]);
    replace("SECRET", /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g);
  }
  replace("EMAIL", /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g);
  replace("CARD", /\b(?:\d[ -]?){13,19}\b/g, (m) => (luhn(m[0]) ? m[0].trim() : null));
  replace("AWS_ACCOUNT", /\barn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:(\d{12})/g, (m) => m[1]);
  replace("IPV4", /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g, (m) => (/^(?:0\.0\.0\.0|127\.0\.0\.1|255\.255\.255\.\d+)$/.test(m[0]) ? null : m[0]));
  replace("IPV6", /\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b|\b(?:[0-9a-f]{1,4}:){1,7}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6})?\b/gi, (m) => (m[0].length < 6 || /^[0-9]+:[0-9]+:?$/.test(m[0]) ? null : m[0]));
  replace("MAC", /\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/gi);
  replace("UUID", /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi);
  replace("PHONE", /(?<!\w)\+?\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}(?!\w)/g);
  if (kinds.HOST) {
    const hostRe = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,}\b/gi;
    out = out.replace(hostRe, (h) => {
      const lower = h.toLowerCase();
      if (internal.some((s) => lower.endsWith(s))) return token("HOST", h);
      return h;
    });
  }
  replace("PATH_USER", /(?:\/home\/|\/Users\/|C:\\Users\\)([A-Za-z0-9._-]+)/g, (m) => m[1]);

  return { output: out, map, counts };
}

export function restore(text: string, map: Record<string, string>): string {
  return text.replace(/\[[A-Z0-9_]+_\d+\]/g, (t) => map[t] ?? t);
}
