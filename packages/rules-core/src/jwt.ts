import type { Finding } from "./types.ts";

export interface DecodedJwt {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signature: string;
  parts: [string, string, string];
}

export function b64urlDecodeBytes(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function b64urlDecode(s: string): string {
  return new TextDecoder().decode(b64urlDecodeBytes(s));
}

export function b64urlEncode(data: string | Uint8Array): string {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function decodeJwt(token: string): DecodedJwt {
  const t = token.trim().replace(/^Bearer\s+/i, "");
  const parts = t.split(".");
  if (parts.length !== 3) throw new Error(`Expected 3 dot-separated segments, got ${parts.length}${parts.length === 5 ? " (this looks like a JWE: encrypted, cannot be decoded without the key)" : ""}.`);
  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(b64urlDecode(parts[0]));
  } catch {
    throw new Error("Header is not valid base64url-encoded JSON.");
  }
  try {
    payload = JSON.parse(b64urlDecode(parts[1]));
  } catch {
    throw new Error("Payload is not valid base64url-encoded JSON.");
  }
  return { header, payload, signature: parts[2], parts: parts as [string, string, string] };
}

export function analyzeJwt(jwt: DecodedJwt, now = Date.now() / 1000): Finding[] {
  const f: Finding[] = [];
  const { header, payload } = jwt;
  const alg = String(header.alg ?? "");
  const add = (x: Omit<Finding, "category">) => f.push({ ...x, category: "jwt" });

  if (!alg || alg.toLowerCase() === "none") {
    add({ ruleId: "jwt/alg-none", title: 'Algorithm "none": token is unsigned', severity: "critical", message: "Anyone can forge this token. Servers must reject alg=none.", fix: "Pin accepted algorithms server-side (e.g. algorithms: ['RS256']).", cwe: "CWE-347" });
  }
  if (alg && alg.toLowerCase() !== "none" && !jwt.signature) {
    add({ ruleId: "jwt/empty-signature", title: "Empty signature segment", severity: "critical", message: "Signature is missing but alg is set: test whether the server accepts it.", cwe: "CWE-347" });
  }
  if (/^HS/.test(alg)) {
    add({ ruleId: "jwt/symmetric", title: `Symmetric algorithm (${alg})`, severity: "info", message: "Every verifier holds the signing secret. If the server also accepts RS*/ES*, test for algorithm confusion (public key used as HMAC secret).", fix: "Prefer asymmetric (ES256/EdDSA/RS256) across service boundaries." });
  }
  for (const h of ["jku", "x5u"]) {
    if (header[h]) add({ ruleId: `jwt/${h}`, title: `"${h}" header points to remote key`, severity: "high", message: `${h}=${String(header[h])}. If the server fetches keys from this URL without an allow-list, attackers can supply their own key.`, fix: "Ignore jku/x5u or validate against a strict allow-list.", cwe: "CWE-345" });
  }
  if (header.jwk) add({ ruleId: "jwt/embedded-jwk", title: "Embedded JWK in header", severity: "high", message: "A server that trusts the embedded key accepts self-signed tokens (CVE-2018-0114 pattern).", fix: "Never trust keys supplied in the token itself.", cwe: "CWE-347" });
  if (typeof header.kid === "string" && /[\/\\'";|]|\.\.|\bunion\b|\bselect\b/i.test(header.kid)) {
    add({ ruleId: "jwt/kid-injection", title: "Suspicious kid value", severity: "high", message: `kid="${header.kid}" contains path or SQL metacharacters (kid injection).`, fix: "Validate kid against a known key-id set.", cwe: "CWE-20" });
  }
  if (header.crit) add({ ruleId: "jwt/crit", title: "crit header present", severity: "info", message: `Critical extensions: ${JSON.stringify(header.crit)}` });

  const exp = typeof payload.exp === "number" ? payload.exp : undefined;
  const nbf = typeof payload.nbf === "number" ? payload.nbf : undefined;
  const iat = typeof payload.iat === "number" ? payload.iat : undefined;
  if (exp === undefined) add({ ruleId: "jwt/no-exp", title: "No expiry (exp) claim", severity: "medium", message: "Token never expires; a leaked token is valid forever.", fix: "Issue short-lived tokens (5–60 min) with refresh rotation.", cwe: "CWE-613" });
  else if (exp < now) add({ ruleId: "jwt/expired", title: "Token is expired", severity: "info", message: `Expired ${fmtAgo(now - exp)} ago (${new Date(exp * 1000).toISOString()}).` });
  if (exp !== undefined && iat !== undefined && exp - iat > 60 * 60 * 24 * 30) {
    add({ ruleId: "jwt/long-lived", title: "Very long lifetime", severity: "medium", message: `Lifetime is ${fmtAgo(exp - iat)}.`, fix: "Reduce token lifetime.", cwe: "CWE-613" });
  }
  if (nbf !== undefined && nbf > now + 60) add({ ruleId: "jwt/nbf-future", title: "Not yet valid (nbf in future)", severity: "info", message: `Valid in ${fmtAgo(nbf - now)}.` });
  if (iat !== undefined && iat > now + 300) add({ ruleId: "jwt/iat-future", title: "Issued-at is in the future", severity: "low", message: `iat is ${fmtAgo(iat - now)} ahead: clock skew or forged token.` });
  if (exp !== undefined && exp > 1e12) add({ ruleId: "jwt/exp-millis", title: "exp looks like milliseconds", severity: "medium", message: "JWT NumericDate is seconds; a millisecond value makes the token effectively eternal." });
  if (!payload.aud) add({ ruleId: "jwt/no-aud", title: "No audience (aud) claim", severity: "low", message: "Token could be replayed against other services that trust the same issuer.", fix: "Set and validate aud." });
  if (!payload.iss) add({ ruleId: "jwt/no-iss", title: "No issuer (iss) claim", severity: "info" });

  const sensitive = Object.keys(payload).filter((k) => /pass(word)?|secret|ssn|credit|card|api[_-]?key|private/i.test(k));
  if (sensitive.length) add({ ruleId: "jwt/sensitive-claims", title: "Sensitive data in payload", severity: "medium", message: `Claims ${sensitive.join(", ")} are readable by anyone holding the token (JWS is not encrypted).`, cwe: "CWE-312" });
  const priv = Object.entries(payload).filter(([k, v]) => /^(?:role|roles|admin|is_?admin|scope|groups|permissions)$/i.test(k) && v);
  if (priv.length) add({ ruleId: "jwt/authz-claims", title: "Authorization claims present", severity: "info", message: `${priv.map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(", ")}: good targets for tampering tests if signature checks are weak.` });
  return f;
}

function fmtAgo(sec: number): string {
  const s = Math.abs(Math.round(sec));
  if (s < 120) return `${s}s`;
  if (s < 7200) return `${Math.round(s / 60)}m`;
  if (s < 172800) return `${Math.round(s / 3600)}h`;
  return `${Math.round(s / 86400)}d`;
}

const HASH: Record<string, string> = { "256": "SHA-256", "384": "SHA-384", "512": "SHA-512" };

function pemToDer(pem: string): Uint8Array {
  const b64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function importVerifyKey(alg: string, key: string): Promise<CryptoKey> {
  const bits = alg.slice(2);
  const hash = HASH[bits];
  const trimmed = key.trim();
  const isJwk = trimmed.startsWith("{");
  let params: RsaHashedImportParams | EcKeyImportParams | HmacImportParams | AlgorithmIdentifier;
  if (alg.startsWith("HS")) params = { name: "HMAC", hash };
  else if (alg.startsWith("RS")) params = { name: "RSASSA-PKCS1-v1_5", hash };
  else if (alg.startsWith("PS")) params = { name: "RSA-PSS", hash };
  else if (alg.startsWith("ES")) params = { name: "ECDSA", namedCurve: bits === "512" ? "P-521" : `P-${bits}` };
  else if (alg === "EdDSA") params = { name: "Ed25519" };
  else throw new Error(`Unsupported algorithm ${alg}`);

  if (alg.startsWith("HS")) return crypto.subtle.importKey("raw", new TextEncoder().encode(key), params, false, ["verify"]);
  if (isJwk) return crypto.subtle.importKey("jwk", JSON.parse(trimmed), params, false, ["verify"]);
  if (/BEGIN CERTIFICATE/.test(trimmed)) throw new Error("Paste the public key (SPKI PEM or JWK), not the certificate.");
  return crypto.subtle.importKey("spki", pemToDer(trimmed) as BufferSource, params, false, ["verify"]);
}

export async function verifyJwt(token: string, key: string): Promise<boolean> {
  const { header, parts } = decodeJwt(token);
  const alg = String(header.alg);
  const cryptoKey = await importVerifyKey(alg, key);
  const data = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  const sig = b64urlDecodeBytes(parts[2]);
  let algo: AlgorithmIdentifier | RsaPssParams | EcdsaParams = cryptoKey.algorithm.name;
  if (alg.startsWith("PS")) algo = { name: "RSA-PSS", saltLength: Number(alg.slice(2)) / 8 };
  if (alg.startsWith("ES")) algo = { name: "ECDSA", hash: HASH[alg.slice(2)] };
  return crypto.subtle.verify(algo, cryptoKey, sig as BufferSource, data as BufferSource);
}

export async function signHmacJwt(header: Record<string, unknown>, payload: Record<string, unknown>, secret: string): Promise<string> {
  const alg = String(header.alg ?? "HS256");
  const h = b64urlEncode(JSON.stringify(header));
  const p = b64urlEncode(JSON.stringify(payload));
  if (alg.toLowerCase() === "none") return `${h}.${p}.`;
  if (!alg.startsWith("HS")) throw new Error("Only HS256/384/512 and none can be crafted in the browser without a private key.");
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: HASH[alg.slice(2)] }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${h}.${p}`));
  return `${h}.${p}.${b64urlEncode(new Uint8Array(sig))}`;
}

/** Small local list of secrets that show up in tutorials, defaults and breach dumps. */
export const WEAK_HMAC_SECRETS = [
  "secret", "password", "123456", "changeme", "your-256-bit-secret", "your_secret_key", "secretkey", "secret_key", "jwt_secret", "jwtsecret",
  "mysecret", "my_secret", "supersecret", "super-secret", "s3cr3t", "key", "test", "admin", "default", "development", "dev", "qwerty",
  "letmein", "shhhhh", "keyboard cat", "secret123", "pass", "jwt", "token", "auth", "private", "hello", "app_secret", "SECRET_KEY",
  "your-secret-key", "your_jwt_secret", "change-this-secret", "CHANGE_ME", "notasecret", "1234567890", "abc123", "gsk", "hmac",
  "laravel", "django-insecure", "rails", "node", "express", "nestjs", "spring", "flask", "fastapi", "example", "demo", "sample",
];

export async function crackWeakSecret(token: string, extra: string[] = []): Promise<string | null> {
  const { header } = decodeJwt(token);
  if (!String(header.alg).startsWith("HS")) return null;
  for (const s of [...WEAK_HMAC_SECRETS, ...extra]) {
    try {
      if (await verifyJwt(token, s)) return s;
    } catch {
      return null;
    }
  }
  return null;
}
