import type { Finding } from "./types.ts";
import { getLine, lineStarts, offsetToLineCol, truncate } from "./util.ts";

export type InvisibleKind = "zero-width" | "bidi" | "tag" | "variation-selector" | "control" | "whitespace" | "homoglyph";

export interface InvisibleChar {
  index: number;
  codePoint: number;
  kind: InvisibleKind;
  name: string;
  line: number;
  column: number;
}

const NAMED: Record<number, string> = {
  0x200b: "ZERO WIDTH SPACE",
  0x200c: "ZERO WIDTH NON-JOINER",
  0x200d: "ZERO WIDTH JOINER",
  0x2060: "WORD JOINER",
  0xfeff: "ZERO WIDTH NO-BREAK SPACE (BOM)",
  0x180e: "MONGOLIAN VOWEL SEPARATOR",
  0x00ad: "SOFT HYPHEN",
  0x034f: "COMBINING GRAPHEME JOINER",
  0x061c: "ARABIC LETTER MARK",
  0x115f: "HANGUL CHOSEONG FILLER",
  0x1160: "HANGUL JUNGSEONG FILLER",
  0x3164: "HANGUL FILLER",
  0xffa0: "HALFWIDTH HANGUL FILLER",
  0x2061: "FUNCTION APPLICATION",
  0x2062: "INVISIBLE TIMES",
  0x2063: "INVISIBLE SEPARATOR",
  0x2064: "INVISIBLE PLUS",
  0x202a: "LEFT-TO-RIGHT EMBEDDING (LRE)",
  0x202b: "RIGHT-TO-LEFT EMBEDDING (RLE)",
  0x202c: "POP DIRECTIONAL FORMATTING (PDF)",
  0x202d: "LEFT-TO-RIGHT OVERRIDE (LRO)",
  0x202e: "RIGHT-TO-LEFT OVERRIDE (RLO)",
  0x2066: "LEFT-TO-RIGHT ISOLATE (LRI)",
  0x2067: "RIGHT-TO-LEFT ISOLATE (RLI)",
  0x2068: "FIRST STRONG ISOLATE (FSI)",
  0x2069: "POP DIRECTIONAL ISOLATE (PDI)",
  0x200e: "LEFT-TO-RIGHT MARK",
  0x200f: "RIGHT-TO-LEFT MARK",
  0x00a0: "NO-BREAK SPACE",
  0x2000: "EN QUAD",
  0x2001: "EM QUAD",
  0x2002: "EN SPACE",
  0x2003: "EM SPACE",
  0x2007: "FIGURE SPACE",
  0x2008: "PUNCTUATION SPACE",
  0x2009: "THIN SPACE",
  0x200a: "HAIR SPACE",
  0x202f: "NARROW NO-BREAK SPACE",
  0x205f: "MEDIUM MATHEMATICAL SPACE",
  0x3000: "IDEOGRAPHIC SPACE",
};

const ZERO_WIDTH = new Set([0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0x180e, 0x00ad, 0x034f, 0x061c, 0x115f, 0x1160, 0x3164, 0xffa0, 0x2061, 0x2062, 0x2063, 0x2064]);
const BIDI = new Set([0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x200e, 0x200f]);
const ODD_SPACE = new Set([0x00a0, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x202f, 0x205f, 0x3000]);

/** Common Cyrillic / Greek / fullwidth confusables mapped to the Latin letter they imitate. */
export const HOMOGLYPHS: Record<string, string> = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w",
  "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "У": "Y", "І": "I", "Ј": "J", "Ѕ": "S",
  "α": "a", "ο": "o", "ν": "v", "ρ": "p", "τ": "t", "ι": "i", "κ": "k", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
  "ａ": "a", "ｅ": "e", "ｏ": "o", "ｉ": "i", "ｌ": "l",
  "ℓ": "l", "ⅰ": "i", "ⅼ": "l", "ⅽ": "c", "ⅾ": "d", "ⅿ": "m",
};

function classify(cp: number): { kind: InvisibleKind; name: string } | null {
  if (ZERO_WIDTH.has(cp)) return { kind: "zero-width", name: NAMED[cp] ?? "ZERO WIDTH CHAR" };
  if (BIDI.has(cp)) return { kind: "bidi", name: NAMED[cp] };
  if (cp >= 0xe0000 && cp <= 0xe007f) {
    const ascii = cp - 0xe0000;
    const label = ascii >= 0x20 && ascii < 0x7f ? `'${String.fromCharCode(ascii)}'` : `0x${ascii.toString(16)}`;
    return { kind: "tag", name: `TAG CHARACTER ${label}` };
  }
  if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) return { kind: "variation-selector", name: "VARIATION SELECTOR" };
  if ((cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) || (cp >= 0x7f && cp <= 0x9f)) {
    return { kind: "control", name: `CONTROL CHARACTER U+${cp.toString(16).toUpperCase().padStart(4, "0")}` };
  }
  if (ODD_SPACE.has(cp) || (cp >= 0x2004 && cp <= 0x2006)) return { kind: "whitespace", name: NAMED[cp] ?? "UNUSUAL SPACE" };
  return null;
}

export function findInvisible(text: string, opts: { homoglyphs?: boolean } = {}): InvisibleChar[] {
  const { homoglyphs = true } = opts;
  const starts = lineStarts(text);
  const out: InvisibleChar[] = [];
  let i = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    let c = classify(cp);
    if (!c && homoglyphs && HOMOGLYPHS[ch]) {
      // Only flag confusables that sit inside an otherwise-Latin word.
      const around = text.slice(Math.max(0, i - 3), i + ch.length + 3);
      if (/[A-Za-z]/.test(around)) c = { kind: "homoglyph", name: `'${ch}' looks like Latin '${HOMOGLYPHS[ch]}' (U+${cp.toString(16).toUpperCase().padStart(4, "0")})` };
    }
    if (c) {
      const { line, column } = offsetToLineCol(starts, i);
      out.push({ index: i, codePoint: cp, kind: c.kind, name: c.name, line, column });
    }
    i += ch.length;
  }
  return out;
}

/** Decode hidden Unicode Tag-block payloads (ASCII smuggling). */
export function decodeTagPayloads(text: string): string[] {
  const payloads: string[] = [];
  let cur = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xe0020 && cp <= 0xe007e) cur += String.fromCharCode(cp - 0xe0000);
    else if (cur) {
      payloads.push(cur);
      cur = "";
    }
  }
  if (cur) payloads.push(cur);
  return payloads;
}

export function stripInvisible(text: string, opts: { homoglyphs?: boolean; oddSpaces?: boolean } = {}): string {
  const { homoglyphs = true, oddSpaces = true } = opts;
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    const c = classify(cp);
    if (c) {
      if (c.kind === "whitespace") out += oddSpaces ? " " : ch;
      continue;
    }
    out += homoglyphs && HOMOGLYPHS[ch] ? HOMOGLYPHS[ch] : ch;
  }
  return out;
}

export function scanInvisible(text: string): Finding[] {
  const chars = findInvisible(text);
  const starts = lineStarts(text);
  const byLine = new Map<number, InvisibleChar[]>();
  for (const c of chars) byLine.set(c.line, [...(byLine.get(c.line) ?? []), c]);
  const findings: Finding[] = [];
  for (const [line, cs] of byLine) {
    const kinds = new Set(cs.map((c) => c.kind));
    const sev = kinds.has("bidi") || kinds.has("tag") ? "critical" : kinds.has("zero-width") || kinds.has("homoglyph") ? "high" : kinds.has("control") ? "medium" : "low";
    const tagged = decodeTagPayloads(getLine(text, starts, line));
    findings.push({
      ruleId: `unicode/${[...kinds][0]}`,
      title:
        kinds.has("bidi")
          ? "BiDi control characters (Trojan Source, CVE-2021-42574)"
          : kinds.has("tag")
            ? "Unicode Tag characters (hidden ASCII smuggling)"
            : kinds.has("homoglyph")
              ? "Homoglyph / lookalike characters"
              : kinds.has("zero-width")
                ? "Zero-width characters"
                : "Invisible / unusual characters",
      severity: sev,
      line,
      column: cs[0].column,
      snippet: truncate(visualize(getLine(text, starts, line)), 200),
      message: tagged.length ? `Hidden payload decodes to: "${tagged.join(" ")}"` : cs.map((c) => c.name).slice(0, 4).join(", ") + (cs.length > 4 ? ` +${cs.length - 4} more` : ""),
      fix: "Strip the characters (use the Clean output) and add a pre-commit / CI check that rejects them.",
      cwe: kinds.has("homoglyph") ? "CWE-1007" : "CWE-451",
      category: "unicode",
    });
  }
  return findings;
}

/** Render invisible chars as visible markers like ⟦U+200B⟧ for display. */
export function visualize(text: string): string {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    const c = classify(cp);
    if (c && c.kind !== "whitespace") out += `⟦U+${cp.toString(16).toUpperCase().padStart(4, "0")}⟧`;
    else out += ch;
  }
  return out;
}
