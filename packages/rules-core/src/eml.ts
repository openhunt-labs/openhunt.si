import type { Finding } from "./types.ts";
import { sha256Hex } from "./util.ts";
import { extractIocs, defang } from "./ioc.ts";

export interface EmlHop {
  index: number;
  from?: string;
  by?: string;
  with?: string;
  date?: Date;
  delaySec?: number;
  raw: string;
}

export interface EmlAttachment {
  filename: string;
  contentType: string;
  size: number;
  sha256: string;
}

export interface EmlAuth {
  spf?: string;
  dkim?: string;
  dmarc?: string;
  arc?: string;
  raw: string[];
}

export interface EmlAnalysis {
  headers: Array<[string, string]>;
  subject?: string;
  from?: string;
  to?: string;
  replyTo?: string;
  returnPath?: string;
  messageId?: string;
  date?: string;
  hops: EmlHop[];
  auth: EmlAuth;
  urls: string[];
  attachments: EmlAttachment[];
  textBody: string;
  htmlBody: string;
  findings: Finding[];
}

function splitHeaderBody(raw: string): [string, string] {
  const norm = raw.replace(/\r\n/g, "\n");
  const idx = norm.indexOf("\n\n");
  return idx === -1 ? [norm, ""] : [norm.slice(0, idx), norm.slice(idx + 2)];
}

export function parseHeaderBlock(block: string): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const line of block.split("\n")) {
    if (/^[ \t]/.test(line) && out.length) out[out.length - 1][1] += " " + line.trim();
    else {
      const i = line.indexOf(":");
      if (i > 0) out.push([line.slice(0, i).trim(), line.slice(i + 1).trim()]);
    }
  }
  return out;
}

function decodeWords(s: string): string {
  return s.replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (_, charset: string, enc: string, text: string) => {
    try {
      let bytes: Uint8Array;
      if (enc.toUpperCase() === "B") bytes = Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
      else bytes = qpToBytes(text.replace(/_/g, " "));
      return new TextDecoder(charset.toLowerCase()).decode(bytes);
    } catch {
      return text;
    }
  });
}

function qpToBytes(s: string): Uint8Array {
  const clean = s.replace(/=\r?\n/g, "");
  const out: number[] = [];
  for (let i = 0; i < clean.length; i++) {
    if (clean[i] === "=" && /^[0-9A-F]{2}$/i.test(clean.slice(i + 1, i + 3))) {
      out.push(parseInt(clean.slice(i + 1, i + 3), 16));
      i += 2;
    } else out.push(clean.charCodeAt(i) & 0xff);
  }
  return new Uint8Array(out);
}

function header(headers: Array<[string, string]>, name: string): string | undefined {
  return headers.find(([k]) => k.toLowerCase() === name)?.[1];
}

function param(value: string, name: string): string | undefined {
  const m = new RegExp(`${name}\\*?=\\s*(?:"([^"]*)"|([^;\\s]+))`, "i").exec(value);
  return m ? decodeWords(m[1] ?? m[2]) : undefined;
}

interface Part {
  headers: Array<[string, string]>;
  body: string;
}

function walkParts(headers: Array<[string, string]>, body: string, out: Part[], depth = 0) {
  const ct = header(headers, "content-type") ?? "text/plain";
  const boundary = param(ct, "boundary");
  if (/^multipart\//i.test(ct) && boundary && depth < 10) {
    const segs = body.split(new RegExp(`^--${boundary.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:--)?\\s*$`, "m"));
    for (const seg of segs.slice(1)) {
      const s = seg.replace(/^\n/, "");
      if (!s.trim()) continue;
      const [h, b] = splitHeaderBody(s);
      walkParts(parseHeaderBlock(h), b, out, depth + 1);
    }
  } else out.push({ headers, body });
}

function decodeBody(part: Part): Uint8Array {
  const enc = (header(part.headers, "content-transfer-encoding") ?? "").toLowerCase();
  if (enc === "base64") {
    try {
      return Uint8Array.from(atob(part.body.replace(/\s+/g, "")), (c) => c.charCodeAt(0));
    } catch {
      return new TextEncoder().encode(part.body);
    }
  }
  if (enc === "quoted-printable") return qpToBytes(part.body);
  return new TextEncoder().encode(part.body);
}

function domainOf(addr?: string): string | undefined {
  if (!addr) return;
  const m = /@([A-Za-z0-9.-]+)/.exec(addr);
  return m?.[1].toLowerCase().replace(/\.$/, "");
}

function orgDomain(d?: string): string | undefined {
  if (!d) return;
  const parts = d.split(".");
  const twoLevel = /^(?:co|com|net|org|gov|ac|edu)\.[a-z]{2}$/.test(parts.slice(-2).join("."));
  return parts.slice(twoLevel ? -3 : -2).join(".");
}

export async function analyzeEml(raw: string): Promise<EmlAnalysis> {
  const [hBlock, body] = splitHeaderBody(raw);
  const headers = parseHeaderBlock(hBlock).map(([k, v]) => [k, decodeWords(v)] as [string, string]);
  const findings: Finding[] = [];
  const add = (x: Omit<Finding, "category">) => findings.push({ ...x, category: "email" });

  const received = headers.filter(([k]) => k.toLowerCase() === "received").map(([, v]) => v).reverse();
  const hops: EmlHop[] = received.map((r, i) => {
    const dateStr = r.split(";").pop()?.trim();
    const date = dateStr ? new Date(dateStr.replace(/\s*\([^)]*\)\s*$/, "")) : undefined;
    return {
      index: i + 1,
      from: /\bfrom\s+(\S+(?:\s+\([^)]*\))?)/i.exec(r)?.[1],
      by: /\bby\s+(\S+)/i.exec(r)?.[1],
      with: /\bwith\s+(\S+)/i.exec(r)?.[1],
      date: date && !isNaN(date.getTime()) ? date : undefined,
      raw: r,
    };
  });
  for (let i = 1; i < hops.length; i++) {
    const a = hops[i - 1].date, b = hops[i].date;
    if (a && b) hops[i].delaySec = Math.round((b.getTime() - a.getTime()) / 1000);
  }
  if (hops.some((h) => (h.delaySec ?? 0) < -300)) add({ ruleId: "email/hop-time-travel", title: "Received timestamps go backwards", severity: "medium", message: "Hops have inconsistent clocks or forged Received headers were injected." });
  const slow = hops.filter((h) => (h.delaySec ?? 0) > 3600);
  if (slow.length) add({ ruleId: "email/hop-delay", title: "Long delivery delay between hops", severity: "info", message: slow.map((h) => `hop ${h.index}: ${Math.round(h.delaySec! / 60)} min`).join(", ") });

  const authRaw = headers.filter(([k]) => /^(?:arc-)?authentication-results$/i.test(k)).map(([, v]) => v);
  const pick = (k: string) => authRaw.map((a) => new RegExp(`\\b${k}=(\\w+)`, "i").exec(a)?.[1]?.toLowerCase()).find(Boolean);
  const auth: EmlAuth = { spf: pick("spf"), dkim: pick("dkim"), dmarc: pick("dmarc"), arc: pick("arc"), raw: authRaw };
  const rspf = header(headers, "received-spf");
  if (!auth.spf && rspf) auth.spf = rspf.split(/\s/)[0].toLowerCase();
  for (const [k, v] of [["spf", auth.spf], ["dkim", auth.dkim], ["dmarc", auth.dmarc]] as const) {
    if (!v) add({ ruleId: `email/${k}-missing`, title: `${k.toUpperCase()} result not present`, severity: "low", message: "No Authentication-Results for this mechanism: the receiving server may not have checked it, or headers were stripped." });
    else if (!/^pass$/.test(v)) add({ ruleId: `email/${k}-${v}`, title: `${k.toUpperCase()} = ${v}`, severity: k === "dmarc" || v === "fail" ? "high" : "medium", message: `${k.toUpperCase()} did not pass. Sender identity is not authenticated.` });
  }

  const from = header(headers, "from");
  const replyTo = header(headers, "reply-to");
  const returnPath = header(headers, "return-path");
  const fromD = domainOf(from), replyD = domainOf(replyTo), rpD = domainOf(returnPath);
  if (replyD && fromD && orgDomain(replyD) !== orgDomain(fromD)) add({ ruleId: "email/reply-to-mismatch", title: "Reply-To domain differs from From", severity: "high", message: `From: ${fromD} → Reply-To: ${replyD}. Replies go to a different organisation (classic BEC).` });
  if (rpD && fromD && orgDomain(rpD) !== orgDomain(fromD)) add({ ruleId: "email/return-path-mismatch", title: "Return-Path (envelope) domain differs from From", severity: "medium", message: `From: ${fromD}, envelope: ${rpD}. Common for ESPs, but DMARC alignment fails unless DKIM aligns.` });
  const dkimD = /\bd=([A-Za-z0-9.-]+)/.exec(header(headers, "dkim-signature") ?? "")?.[1]?.toLowerCase();
  if (dkimD && fromD && orgDomain(dkimD) !== orgDomain(fromD)) add({ ruleId: "email/dkim-unaligned", title: "DKIM signing domain not aligned with From", severity: "low", message: `Signed by d=${dkimD}, From is ${fromD}.` });
  const display = /^"?([^"<]+)"?\s*</.exec(from ?? "")?.[1]?.trim();
  if (display && /@/.test(display) && domainOf(display) !== fromD) add({ ruleId: "email/display-name-spoof", title: "Display name contains a different email address", severity: "high", message: `"${display}" vs actual ${fromD}.` });
  if (display && /(?:paypal|microsoft|office ?365|apple|amazon|google|docusign|dhl|fedex|bank|support|helpdesk|it department|security)/i.test(display) && fromD && !new RegExp(display.split(/\s/)[0], "i").test(fromD)) {
    add({ ruleId: "email/brand-impersonation", title: "Display name invokes a brand the sender domain doesn't match", severity: "medium", message: `"${display}" sent from ${fromD}.` });
  }
  const msgId = header(headers, "message-id");
  const msgIdD = /@([^>]+)>?/.exec(msgId ?? "")?.[1]?.toLowerCase();
  if (msgIdD && fromD && orgDomain(msgIdD) !== orgDomain(fromD) && !/google|outlook|amazonses|mail|smtp|sendgrid|mailgun|mcsv|exacttarget/.test(msgIdD)) add({ ruleId: "email/message-id-domain", title: "Message-ID domain differs from sender", severity: "info", message: `Message-ID @${msgIdD}` });
  const xm = header(headers, "x-mailer") ?? header(headers, "user-agent");
  if (xm && /php|python|curl|swiftmailer|phpmailer|king|sendblaster|atomic/i.test(xm)) add({ ruleId: "email/bulk-mailer", title: "Scripted / bulk mailer", severity: "low", message: xm });

  const parts: Part[] = [];
  walkParts(headers, body, parts);
  let textBody = "", htmlBody = "";
  const attachments: EmlAttachment[] = [];
  for (const p of parts) {
    const ct = header(p.headers, "content-type") ?? "text/plain";
    const cd = header(p.headers, "content-disposition") ?? "";
    const filename = param(cd, "filename") ?? param(ct, "name");
    const bytes = decodeBody(p);
    const charset = param(ct, "charset") ?? "utf-8";
    if (filename || /^attachment/i.test(cd) || !/^text\//i.test(ct)) {
      attachments.push({ filename: filename ?? "(unnamed)", contentType: ct.split(";")[0], size: bytes.length, sha256: await sha256Hex(bytes) });
    } else {
      let text: string;
      try {
        text = new TextDecoder(charset).decode(bytes);
      } catch {
        text = new TextDecoder().decode(bytes);
      }
      if (/html/i.test(ct)) htmlBody += text;
      else textBody += text;
    }
  }
  for (const a of attachments) {
    if (/\.(?:exe|scr|js|jse|vbs|vbe|wsf|hta|bat|cmd|ps1|lnk|iso|img|vhd|msi|jar|one|xll|cpl|chm)$/i.test(a.filename)) add({ ruleId: "email/dangerous-attachment", title: `Executable / script attachment: ${a.filename}`, severity: "critical", message: `SHA-256 ${a.sha256}` });
    else if (/\.(?:docm|xlsm|pptm|dotm|xlam)$/i.test(a.filename)) add({ ruleId: "email/macro-attachment", title: `Macro-enabled Office file: ${a.filename}`, severity: "high", message: `SHA-256 ${a.sha256}` });
    else if (/\.(?:zip|rar|7z|gz|tar|cab|ace)$/i.test(a.filename)) add({ ruleId: "email/archive-attachment", title: `Archive attachment: ${a.filename}`, severity: "medium", message: "Archives (esp. password-protected) are used to evade gateway scanning." });
    else if (/\.html?$|\.svg$/i.test(a.filename)) add({ ruleId: "email/html-attachment", title: `HTML/SVG attachment: ${a.filename}`, severity: "high", message: "HTML/SVG attachments are a common credential-phishing / smuggling vector." });
    if (/\.\w{2,4}\.(?:exe|scr|js|html?|lnk)$/i.test(a.filename)) add({ ruleId: "email/double-extension", title: `Double extension: ${a.filename}`, severity: "high" });
  }

  const urlSource = textBody + "\n" + htmlBody.replace(/&amp;/g, "&");
  const urls = [...new Set(extractIocs(urlSource).urls)];
  const hrefMismatch = [...htmlBody.matchAll(/<a[^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)].filter(([, href, txt]) => {
    const shown = /https?:\/\/([^\s/<]+)/.exec(txt.replace(/<[^>]+>/g, ""))?.[1];
    const real = /https?:\/\/([^\s/"']+)/.exec(href)?.[1];
    return shown && real && orgDomain(shown.toLowerCase()) !== orgDomain(real.toLowerCase());
  });
  if (hrefMismatch.length) add({ ruleId: "email/link-text-mismatch", title: "Link text shows a different domain than the real target", severity: "high", message: hrefMismatch.slice(0, 3).map(([, href, t]) => `"${t.replace(/<[^>]+>/g, "").trim()}" → ${defang(href)}`).join("; ") });
  const shorteners = urls.filter((u) => /\/\/(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|rebrand\.ly|cutt\.ly|shorturl\.at|rb\.gy)\//i.test(u));
  if (shorteners.length) add({ ruleId: "email/url-shortener", title: "URL shorteners hide the destination", severity: "medium", message: shorteners.map(defang).join(", ") });
  const ipUrls = urls.filter((u) => /\/\/\d+\.\d+\.\d+\.\d+/.test(u));
  if (ipUrls.length) add({ ruleId: "email/ip-url", title: "Links to raw IP addresses", severity: "high", message: ipUrls.map(defang).join(", ") });
  if (/(?:verify|confirm|suspend|unusual (?:sign|activity)|password (?:expire|reset)|urgent|immediately|within 24 hours|invoice|payment (?:failed|overdue)|wire transfer|gift card)/i.test(textBody + htmlBody + (header(headers, "subject") ?? ""))) {
    add({ ruleId: "email/urgency-language", title: "Urgency / credential-lure language", severity: "low", message: "Content uses pressure phrases typical of phishing." });
  }
  if (/<form[\s>]/i.test(htmlBody)) add({ ruleId: "email/html-form", title: "HTML form embedded in email body", severity: "high", message: "Credential harvesting directly in the message." });

  return {
    headers,
    subject: header(headers, "subject"),
    from,
    to: header(headers, "to"),
    replyTo,
    returnPath,
    messageId: msgId,
    date: header(headers, "date"),
    hops,
    auth,
    urls,
    attachments,
    textBody,
    htmlBody,
    findings,
  };
}
