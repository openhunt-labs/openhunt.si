export type Codec =
  | "base64"
  | "base64url"
  | "base32"
  | "base58"
  | "base85"
  | "hex"
  | "url"
  | "url-all"
  | "html"
  | "unicode-escape"
  | "punycode"
  | "rot13"
  | "rot47"
  | "binary"
  | "reverse"
  | "xor"
  | "gzip"
  | "deflate"
  | "jwt-segment";

export interface CodecMeta {
  id: Codec;
  label: string;
  decodeOnly?: boolean;
  async?: boolean;
}

export const CODECS: CodecMeta[] = [
  { id: "base64", label: "Base64" },
  { id: "base64url", label: "Base64URL" },
  { id: "base32", label: "Base32" },
  { id: "base58", label: "Base58" },
  { id: "base85", label: "Base85 (Ascii85)" },
  { id: "hex", label: "Hex" },
  { id: "url", label: "URL" },
  { id: "url-all", label: "URL (all chars)" },
  { id: "html", label: "HTML entities" },
  { id: "unicode-escape", label: "Unicode \\uXXXX" },
  { id: "punycode", label: "Punycode" },
  { id: "rot13", label: "ROT13" },
  { id: "rot47", label: "ROT47" },
  { id: "binary", label: "Binary" },
  { id: "reverse", label: "Reverse" },
  { id: "xor", label: "XOR (key)" },
  { id: "gzip", label: "Gzip", async: true },
  { id: "deflate", label: "Deflate (raw)", async: true },
];

const te = new TextEncoder();

export function bytesToLatin1(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return s;
}
export function latin1ToBytes(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
  return out;
}

/** Decode bytes as UTF-8 when valid, otherwise fall back to Latin-1 so binary survives chaining. */
export function bytesToText(b: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(b);
  } catch {
    return bytesToLatin1(b);
  }
}

function b64encode(bytes: Uint8Array): string {
  return btoa(bytesToLatin1(bytes));
}
function b64decode(s: string): Uint8Array {
  const clean = s.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = clean + "===".slice((clean.length + 3) % 4);
  return latin1ToBytes(atob(padded));
}

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32encode(bytes: Uint8Array): string {
  let bits = 0, value = 0, out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  while (out.length % 8) out += "=";
  return out;
}
function b32decode(s: string): Uint8Array {
  const clean = s.toUpperCase().replace(/[=\s]/g, "");
  let bits = 0, value = 0;
  const out: number[] = [];
  for (const c of clean) {
    const i = B32.indexOf(c);
    if (i < 0) throw new Error(`Invalid base32 char '${c}'`);
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function b58encode(bytes: Uint8Array): string {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let out = "";
  while (n > 0n) {
    out = B58[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = "1" + out;
  }
  return out;
}
function b58decode(s: string): Uint8Array {
  let n = 0n;
  for (const c of s.trim()) {
    const i = B58.indexOf(c);
    if (i < 0) throw new Error(`Invalid base58 char '${c}'`);
    n = n * 58n + BigInt(i);
  }
  const out: number[] = [];
  while (n > 0n) {
    out.unshift(Number(n % 256n));
    n /= 256n;
  }
  for (const c of s.trim()) {
    if (c !== "1") break;
    out.unshift(0);
  }
  return new Uint8Array(out);
}

function a85encode(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 4) {
    const chunk = [bytes[i] ?? 0, bytes[i + 1] ?? 0, bytes[i + 2] ?? 0, bytes[i + 3] ?? 0];
    const pad = Math.max(0, i + 4 - bytes.length);
    let v = ((chunk[0] << 24) | (chunk[1] << 16) | (chunk[2] << 8) | chunk[3]) >>> 0;
    if (v === 0 && pad === 0) {
      out += "z";
      continue;
    }
    const enc: string[] = [];
    for (let j = 0; j < 5; j++) {
      enc.unshift(String.fromCharCode((v % 85) + 33));
      v = Math.floor(v / 85);
    }
    out += enc.slice(0, 5 - pad).join("");
  }
  return `<~${out}~>`;
}
function a85decode(s: string): Uint8Array {
  const clean = s.trim().replace(/^<~/, "").replace(/~>$/, "").replace(/\s+/g, "").replace(/z/g, "!!!!!");
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 5) {
    const chunk = clean.slice(i, i + 5);
    const pad = 5 - chunk.length;
    const full = chunk + "u".repeat(pad);
    let v = 0;
    for (const c of full) {
      const d = c.charCodeAt(0) - 33;
      if (d < 0 || d > 84) throw new Error("Invalid Ascii85 data");
      v = v * 85 + d;
    }
    const bytes = [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
    out.push(...bytes.slice(0, 4 - pad));
  }
  return new Uint8Array(out);
}

const HTML_NAMED: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0", copy: "©", reg: "®" };

function rot13(s: string): string {
  return s.replace(/[A-Za-z]/g, (c) => {
    const base = c <= "Z" ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}
function rot47(s: string): string {
  return s.replace(/[!-~]/g, (c) => String.fromCharCode(33 + ((c.charCodeAt(0) - 33 + 47) % 94)));
}

// Minimal RFC 3492 punycode implementation for domain labels.
const PC = { base: 36, tMin: 1, tMax: 26, skew: 38, damp: 700, initialBias: 72, initialN: 128 };
function adapt(delta: number, numPoints: number, first: boolean) {
  let k = 0;
  delta = first ? Math.floor(delta / PC.damp) : delta >> 1;
  delta += Math.floor(delta / numPoints);
  for (; delta > ((PC.base - PC.tMin) * PC.tMax) >> 1; k += PC.base) delta = Math.floor(delta / (PC.base - PC.tMin));
  return Math.floor(k + ((PC.base - PC.tMin + 1) * delta) / (delta + PC.skew));
}
const digit = (d: number) => String.fromCharCode(d + 22 + 75 * (d < 26 ? 1 : 0));
function punyEncodeLabel(input: string): string {
  const cps = [...input].map((c) => c.codePointAt(0)!);
  let n = PC.initialN, delta = 0, bias = PC.initialBias;
  let out = cps.filter((c) => c < 0x80).map((c) => String.fromCharCode(c)).join("");
  const b = out.length;
  let h = b;
  if (b) out += "-";
  while (h < cps.length) {
    const m = Math.min(...cps.filter((c) => c >= n));
    delta += (m - n) * (h + 1);
    n = m;
    for (const c of cps) {
      if (c < n) delta++;
      if (c === n) {
        let q = delta;
        for (let k = PC.base; ; k += PC.base) {
          const t = k <= bias ? PC.tMin : k >= bias + PC.tMax ? PC.tMax : k - bias;
          if (q < t) break;
          out += digit(t + ((q - t) % (PC.base - t)));
          q = Math.floor((q - t) / (PC.base - t));
        }
        out += digit(q);
        bias = adapt(delta, h + 1, h === b);
        delta = 0;
        h++;
      }
    }
    delta++;
    n++;
  }
  return out;
}
function punyDecodeLabel(input: string): string {
  const out: number[] = [];
  const basic = input.lastIndexOf("-");
  for (let j = 0; j < Math.max(0, basic); j++) out.push(input.charCodeAt(j));
  let n = PC.initialN, bias = PC.initialBias, i = 0;
  for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length; ) {
    const oldi = i;
    for (let w = 1, k = PC.base; ; k += PC.base) {
      const cp = input.charCodeAt(idx++);
      const d = cp - 48 < 10 ? cp - 22 : cp - 65 < 26 ? cp - 65 : cp - 97 < 26 ? cp - 97 : PC.base;
      i += d * w;
      const t = k <= bias ? PC.tMin : k >= bias + PC.tMax ? PC.tMax : k - bias;
      if (d < t) break;
      w *= PC.base - t;
    }
    bias = adapt(i - oldi, out.length + 1, oldi === 0);
    n += Math.floor(i / (out.length + 1));
    i %= out.length + 1;
    out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}
export function punycodeToUnicode(domain: string): string {
  return domain.split(".").map((l) => (l.toLowerCase().startsWith("xn--") ? punyDecodeLabel(l.slice(4)) : l)).join(".");
}
export function punycodeToAscii(domain: string): string {
  return domain.split(".").map((l) => (/[^\x00-\x7f]/.test(l) ? "xn--" + punyEncodeLabel(l) : l)).join(".");
}

async function streamTransform(bytes: Uint8Array, stream: CompressionStream | DecompressionStream): Promise<Uint8Array> {
  const out = new Blob([bytes as BlobPart]).stream().pipeThrough(stream);
  return new Uint8Array(await new Response(out).arrayBuffer());
}

export interface CodecOptions {
  xorKey?: string;
}

export async function encode(codec: Codec, input: string, opts: CodecOptions = {}): Promise<string> {
  const bytes = te.encode(input);
  switch (codec) {
    case "base64": return b64encode(bytes);
    case "base64url": return b64encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    case "base32": return b32encode(bytes);
    case "base58": return b58encode(bytes);
    case "base85": return a85encode(bytes);
    case "hex": return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
    case "url": return encodeURIComponent(input);
    case "url-all": return [...bytes].map((b) => "%" + b.toString(16).toUpperCase().padStart(2, "0")).join("");
    case "html": return input.replace(/[&<>"'`=\/]/g, (c) => `&#${c.charCodeAt(0)};`);
    case "unicode-escape": return [...input].map((c) => { const cp = c.codePointAt(0)!; return cp < 0x80 ? c : cp > 0xffff ? `\\u{${cp.toString(16)}}` : `\\u${cp.toString(16).padStart(4, "0")}`; }).join("");
    case "punycode": return punycodeToAscii(input);
    case "rot13": return rot13(input);
    case "rot47": return rot47(input);
    case "binary": return [...bytes].map((b) => b.toString(2).padStart(8, "0")).join(" ");
    case "reverse": return [...input].reverse().join("");
    case "xor": return xorText(input, opts.xorKey ?? "");
    case "gzip": return b64encode(await streamTransform(bytes, new CompressionStream("gzip")));
    case "deflate": return b64encode(await streamTransform(bytes, new CompressionStream("deflate-raw")));
    default: throw new Error(`Cannot encode with ${codec}`);
  }
}

function xorText(input: string, key: string): string {
  if (!key) throw new Error("XOR needs a key");
  const data = latin1ToBytes(input);
  const k = /^(?:0x)?[0-9a-f]{2}$/i.test(key) ? new Uint8Array([parseInt(key.replace(/^0x/i, ""), 16)]) : te.encode(key);
  const out = data.map((b, i) => b ^ k[i % k.length]);
  return bytesToText(out);
}

export async function decode(codec: Codec, input: string, opts: CodecOptions = {}): Promise<string> {
  const s = input.trim();
  switch (codec) {
    case "base64":
    case "base64url":
    case "jwt-segment": return bytesToText(b64decode(s));
    case "base32": return bytesToText(b32decode(s));
    case "base58": return bytesToText(b58decode(s));
    case "base85": return bytesToText(a85decode(s));
    case "hex": {
      const clean = s.replace(/^0x/i, "").replace(/(?:\\x|0x|[\s:,-])/gi, "");
      if (!/^[0-9a-f]*$/i.test(clean) || clean.length % 2) throw new Error("Invalid hex");
      return bytesToText(new Uint8Array(clean.match(/../g)?.map((h) => parseInt(h, 16)) ?? []));
    }
    case "url":
    case "url-all": return decodeURIComponent(s.replace(/\+/g, " "));
    case "html": return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);?/gi, (m, e: string) => {
      if (e[0] === "#") return String.fromCodePoint(e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10));
      return HTML_NAMED[e.toLowerCase()] ?? m;
    });
    case "unicode-escape": return s.replace(/\\u\{([0-9a-f]+)\}|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi, (_, a, b, c) => String.fromCodePoint(parseInt(a ?? b ?? c, 16)));
    case "punycode": return punycodeToUnicode(s);
    case "rot13": return rot13(input);
    case "rot47": return rot47(input);
    case "binary": {
      const bits = s.replace(/[^01]/g, "");
      if (bits.length % 8) throw new Error("Binary length is not a multiple of 8");
      return bytesToText(new Uint8Array(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2))));
    }
    case "reverse": return [...input].reverse().join("");
    case "xor": return xorText(input, opts.xorKey ?? "");
    case "gzip": return bytesToText(await streamTransform(b64decodeOrLatin1(s), new DecompressionStream("gzip")));
    case "deflate": {
      const bytes = b64decodeOrLatin1(s);
      try {
        return bytesToText(await streamTransform(bytes, new DecompressionStream("deflate-raw")));
      } catch {
        return bytesToText(await streamTransform(bytes, new DecompressionStream("deflate")));
      }
    }
  }
}

function b64decodeOrLatin1(s: string): Uint8Array {
  if (/^[A-Za-z0-9+/_\-=\s]+$/.test(s)) {
    try {
      return b64decode(s);
    } catch {
      /* fall through */
    }
  }
  return latin1ToBytes(s);
}

function printableRatio(s: string): number {
  if (!s) return 0;
  let ok = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if ((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13 || (c > 0xa0 && c !== 0xfffd)) ok++;
  }
  return ok / [...s].length;
}

/** Guess which codecs could decode this input, in priority order. */
export function guessCodecs(s: string): Codec[] {
  const t = s.trim();
  const out: Codec[] = [];
  if (!t) return out;
  if (/^(?:[01]{8}\s?)+$/.test(t)) out.push("binary");
  if (/^<~[\s\S]*~>$/.test(t)) out.push("base85");
  if (/^H4sI[A-Za-z0-9+/=]+$/.test(t)) out.push("gzip");
  if (/^(?:0x)?(?:[0-9a-f]{2}[\s:]?)+$/i.test(t) && t.replace(/[\s:]|0x/gi, "").length % 2 === 0 && t.length >= 4) out.push("hex");
  if (/^(?:\\x[0-9a-f]{2})+$/i.test(t)) out.push("hex");
  if (/%[0-9a-f]{2}/i.test(t)) out.push("url");
  if (/&(?:#x?[0-9a-f]+|[a-z]+);/i.test(t)) out.push("html");
  if (/\\u[0-9a-f]{4}|\\u\{[0-9a-f]+\}|\\x[0-9a-f]{2}/i.test(t)) out.push("unicode-escape");
  if (/(?:^|\.)xn--/i.test(t)) out.push("punycode");
  if (/^[A-Z2-7]+=*$/.test(t) && t.length % 8 === 0 && t.length >= 8) out.push("base32");
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(t) && t.length % 4 === 0 && t.length >= 4) out.push("base64");
  if (/^[A-Za-z0-9_-]+$/.test(t) && t.length >= 8 && /[_-]/.test(t)) out.push("base64url");
  if (/^[A-Za-z0-9_-]+={0,2}$/.test(t) && t.length >= 8 && !out.includes("base64")) out.push("base64url");
  if (/^[1-9A-HJ-NP-Za-km-z]+$/.test(t) && t.length >= 6) out.push("base58");
  return out;
}

export interface MagicStep {
  codec: Codec;
  output: string;
}

/** Recursively peel encoding layers (CyberChef-style "Magic"). */
export async function magicDecode(input: string, maxDepth = 8): Promise<MagicStep[]> {
  const steps: MagicStep[] = [];
  let cur = input;
  for (let d = 0; d < maxDepth; d++) {
    let best: MagicStep | null = null;
    let bestScore = 0;
    for (const codec of guessCodecs(cur)) {
      try {
        const out = await decode(codec, cur);
        if (!out || out === cur) continue;
        const score = printableRatio(out) - (out.length > cur.length * 1.5 && codec !== "gzip" ? 0.2 : 0);
        if (score > bestScore && score > 0.85) {
          best = { codec, output: out };
          bestScore = score;
        }
      } catch {
        /* not this codec */
      }
    }
    if (!best) break;
    steps.push(best);
    cur = best.output;
  }
  return steps;
}
