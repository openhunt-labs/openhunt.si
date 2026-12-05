import type { Finding } from "./types.ts";
import { byteEntropy, toHex } from "./util.ts";
import { md5 } from "./md5.ts";

export interface MagicType {
  label: string;
  mime: string;
  exts: string[];
  risky?: boolean;
}

const MAGIC: Array<{ sig: number[]; offset?: number; type: MagicType }> = [
  { sig: [0x4d, 0x5a], type: { label: "Windows PE executable (MZ)", mime: "application/vnd.microsoft.portable-executable", exts: ["exe", "dll", "sys", "scr", "cpl", "ocx", "com"], risky: true } },
  { sig: [0x7f, 0x45, 0x4c, 0x46], type: { label: "ELF executable", mime: "application/x-elf", exts: ["", "so", "elf", "bin", "o"], risky: true } },
  { sig: [0xcf, 0xfa, 0xed, 0xfe], type: { label: "Mach-O 64-bit executable", mime: "application/x-mach-binary", exts: ["", "dylib", "bundle"], risky: true } },
  { sig: [0xfe, 0xed, 0xfa, 0xcf], type: { label: "Mach-O executable", mime: "application/x-mach-binary", exts: ["", "dylib"], risky: true } },
  { sig: [0xca, 0xfe, 0xba, 0xbe], type: { label: "Mach-O universal / Java class", mime: "application/octet-stream", exts: ["", "class"], risky: true } },
  { sig: [0x25, 0x50, 0x44, 0x46], type: { label: "PDF document", mime: "application/pdf", exts: ["pdf"] } },
  { sig: [0x50, 0x4b, 0x03, 0x04], type: { label: "ZIP archive (or OOXML / JAR / APK)", mime: "application/zip", exts: ["zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "jar", "apk", "ipa", "odt", "ods", "epub", "whl", "nupkg", "vsix", "xpi", "crx"] } },
  { sig: [0x50, 0x4b, 0x05, 0x06], type: { label: "ZIP archive (empty)", mime: "application/zip", exts: ["zip"] } },
  { sig: [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1], type: { label: "OLE2 Compound File (legacy Office / MSI)", mime: "application/x-ole-storage", exts: ["doc", "xls", "ppt", "msi", "msg", "vsd"], risky: true } },
  { sig: [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07], type: { label: "RAR archive", mime: "application/vnd.rar", exts: ["rar"] } },
  { sig: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], type: { label: "7-Zip archive", mime: "application/x-7z-compressed", exts: ["7z"] } },
  { sig: [0x1f, 0x8b], type: { label: "Gzip compressed", mime: "application/gzip", exts: ["gz", "tgz", "svgz"] } },
  { sig: [0x42, 0x5a, 0x68], type: { label: "Bzip2 compressed", mime: "application/x-bzip2", exts: ["bz2", "tbz"] } },
  { sig: [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], type: { label: "XZ compressed", mime: "application/x-xz", exts: ["xz", "txz"] } },
  { sig: [0x28, 0xb5, 0x2f, 0xfd], type: { label: "Zstandard compressed", mime: "application/zstd", exts: ["zst"] } },
  { sig: [0x75, 0x73, 0x74, 0x61, 0x72], offset: 257, type: { label: "TAR archive", mime: "application/x-tar", exts: ["tar"] } },
  { sig: [0x43, 0x44, 0x30, 0x30, 0x31], offset: 0x8001, type: { label: "ISO 9660 disk image", mime: "application/x-iso9660-image", exts: ["iso"], risky: true } },
  { sig: [0x4d, 0x53, 0x43, 0x46], type: { label: "Microsoft Cabinet", mime: "application/vnd.ms-cab-compressed", exts: ["cab"], risky: true } },
  { sig: [0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00], type: { label: "Windows Shortcut (LNK)", mime: "application/x-ms-shortcut", exts: ["lnk"], risky: true } },
  { sig: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], type: { label: "PNG image", mime: "image/png", exts: ["png"] } },
  { sig: [0xff, 0xd8, 0xff], type: { label: "JPEG image", mime: "image/jpeg", exts: ["jpg", "jpeg", "jfif"] } },
  { sig: [0x47, 0x49, 0x46, 0x38], type: { label: "GIF image", mime: "image/gif", exts: ["gif"] } },
  { sig: [0x52, 0x49, 0x46, 0x46], type: { label: "RIFF container (WebP / WAV / AVI)", mime: "application/octet-stream", exts: ["webp", "wav", "avi"] } },
  { sig: [0x42, 0x4d], type: { label: "BMP image", mime: "image/bmp", exts: ["bmp"] } },
  { sig: [0x49, 0x49, 0x2a, 0x00], type: { label: "TIFF image (LE)", mime: "image/tiff", exts: ["tif", "tiff", "dng", "cr2", "nef"] } },
  { sig: [0x4d, 0x4d, 0x00, 0x2a], type: { label: "TIFF image (BE)", mime: "image/tiff", exts: ["tif", "tiff"] } },
  { sig: [0x00, 0x00, 0x01, 0x00], type: { label: "ICO icon", mime: "image/x-icon", exts: ["ico"] } },
  { sig: [0x00, 0x61, 0x73, 0x6d], type: { label: "WebAssembly module", mime: "application/wasm", exts: ["wasm"], risky: true } },
  { sig: [0x80, 0x02], type: { label: "Python pickle (protocol 2)", mime: "application/x-python-pickle", exts: ["pkl", "pickle", "pt", "pth", "bin", "joblib"], risky: true } },
  { sig: [0x80, 0x03], type: { label: "Python pickle (protocol 3)", mime: "application/x-python-pickle", exts: ["pkl", "pickle", "pt", "pth", "bin", "joblib"], risky: true } },
  { sig: [0x80, 0x04], type: { label: "Python pickle (protocol 4)", mime: "application/x-python-pickle", exts: ["pkl", "pickle", "pt", "pth", "bin", "joblib"], risky: true } },
  { sig: [0x80, 0x05], type: { label: "Python pickle (protocol 5)", mime: "application/x-python-pickle", exts: ["pkl", "pickle", "pt", "pth", "bin", "joblib"], risky: true } },
  { sig: [0x47, 0x47, 0x55, 0x46], type: { label: "GGUF model", mime: "application/octet-stream", exts: ["gguf"] } },
  { sig: [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66], type: { label: "SQLite database", mime: "application/vnd.sqlite3", exts: ["sqlite", "db", "sqlite3"] } },
  { sig: [0x7b, 0x5c, 0x72, 0x74, 0x66], type: { label: "Rich Text Format", mime: "application/rtf", exts: ["rtf", "doc"], risky: true } },
  { sig: [0x4f, 0x67, 0x67, 0x53], type: { label: "OGG media", mime: "audio/ogg", exts: ["ogg", "oga", "ogv"] } },
  { sig: [0x49, 0x44, 0x33], type: { label: "MP3 audio (ID3)", mime: "audio/mpeg", exts: ["mp3"] } },
  { sig: [0x66, 0x74, 0x79, 0x70], offset: 4, type: { label: "ISO BMFF (MP4 / MOV / HEIC)", mime: "video/mp4", exts: ["mp4", "m4a", "mov", "heic", "heif", "avif", "3gp"] } },
  { sig: [0xd4, 0xc3, 0xb2, 0xa1], type: { label: "PCAP capture", mime: "application/vnd.tcpdump.pcap", exts: ["pcap", "cap"] } },
  { sig: [0x0a, 0x0d, 0x0d, 0x0a], type: { label: "PCAPNG capture", mime: "application/x-pcapng", exts: ["pcapng"] } },
  { sig: [0x23, 0x21], type: { label: "Script with shebang", mime: "text/x-script", exts: ["sh", "py", "pl", "rb", "", "bash", "zsh"], risky: true } },
];

export function detectMagic(bytes: Uint8Array): MagicType | null {
  for (const m of MAGIC) {
    const off = m.offset ?? 0;
    if (bytes.length < off + m.sig.length) continue;
    if (m.sig.every((b, i) => bytes[off + i] === b)) return m.type;
  }
  const head = new TextDecoder().decode(bytes.slice(0, 512)).trimStart().toLowerCase();
  if (head.startsWith("<svg") || (head.startsWith("<?xml") && head.includes("<svg"))) return { label: "SVG image (XML: can contain script)", mime: "image/svg+xml", exts: ["svg"], risky: true };
  if (head.startsWith("<!doctype html") || head.startsWith("<html")) return { label: "HTML document", mime: "text/html", exts: ["html", "htm", "hta"], risky: true };
  if (head.startsWith("{") || head.startsWith("[")) return { label: "JSON / text", mime: "application/json", exts: ["json", "txt", "ipynb", "safetensors"] };
  return null;
}

export function extractStrings(bytes: Uint8Array, minLen = 6, limit = 4000): Array<{ offset: number; value: string; enc: "ascii" | "utf16le" }> {
  const out: Array<{ offset: number; value: string; enc: "ascii" | "utf16le" }> = [];
  let start = -1;
  let cur = "";
  for (let i = 0; i <= bytes.length; i++) {
    const b = bytes[i];
    if (i < bytes.length && b >= 0x20 && b < 0x7f) {
      if (start < 0) start = i;
      cur += String.fromCharCode(b);
    } else {
      if (cur.length >= minLen) out.push({ offset: start, value: cur, enc: "ascii" });
      cur = "";
      start = -1;
      if (out.length >= limit) break;
    }
  }
  cur = "";
  start = -1;
  for (let i = 0; i + 1 <= bytes.length && out.length < limit * 1.5; i += 2) {
    const b = bytes[i], z = bytes[i + 1];
    if (i + 1 < bytes.length && z === 0 && b >= 0x20 && b < 0x7f) {
      if (start < 0) start = i;
      cur += String.fromCharCode(b);
    } else {
      if (cur.length >= minLen) out.push({ offset: start, value: cur, enc: "utf16le" });
      cur = "";
      start = -1;
    }
  }
  return out;
}

export function entropyBlocks(bytes: Uint8Array, blocks = 128): number[] {
  if (!bytes.length) return [];
  const size = Math.max(256, Math.ceil(bytes.length / blocks));
  const out: number[] = [];
  for (let i = 0; i < bytes.length; i += size) out.push(byteEntropy(bytes.subarray(i, i + size)));
  return out;
}

export interface ExifData {
  [tag: string]: string | number;
}

const EXIF_TAGS: Record<number, string> = {
  0x010f: "Make", 0x0110: "Model", 0x0131: "Software", 0x0132: "DateTime", 0x013b: "Artist", 0x8298: "Copyright",
  0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized", 0xa430: "CameraOwnerName", 0xa431: "BodySerialNumber",
  0xa433: "LensMake", 0xa434: "LensModel", 0x010e: "ImageDescription", 0x8769: "ExifIFD", 0x8825: "GPSIFD", 0x9c9b: "XPTitle", 0x9c9d: "XPAuthor",
};
const GPS_TAGS: Record<number, string> = { 1: "GPSLatitudeRef", 2: "GPSLatitude", 3: "GPSLongitudeRef", 4: "GPSLongitude", 6: "GPSAltitude", 29: "GPSDateStamp" };

function parseTiff(view: DataView, tiffStart: number): ExifData {
  const out: ExifData = {};
  const le = view.getUint16(tiffStart) === 0x4949;
  const u16 = (o: number) => view.getUint16(tiffStart + o, le);
  const u32 = (o: number) => view.getUint32(tiffStart + o, le);
  const readIfd = (off: number, tags: Record<number, string>, depth = 0) => {
    if (depth > 3 || tiffStart + off + 2 > view.byteLength) return;
    const n = u16(off);
    for (let i = 0; i < n && i < 200; i++) {
      const e = off + 2 + i * 12;
      if (tiffStart + e + 12 > view.byteLength) break;
      const tag = u16(e), type = u16(e + 2), count = u32(e + 4);
      const name = tags[tag];
      if (!name) continue;
      const sizes: Record<number, number> = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8 };
      const byteLen = (sizes[type] ?? 1) * count;
      const valOff = byteLen > 4 ? u32(e + 8) : e + 8;
      try {
        if (name === "ExifIFD") readIfd(u32(e + 8), EXIF_TAGS, depth + 1);
        else if (name === "GPSIFD") readIfd(u32(e + 8), GPS_TAGS, depth + 1);
        else if (type === 2) {
          let s = "";
          for (let j = 0; j < count - 1 && tiffStart + valOff + j < view.byteLength; j++) s += String.fromCharCode(view.getUint8(tiffStart + valOff + j));
          out[name] = s.trim();
        } else if (type === 3) out[name] = u16(valOff);
        else if (type === 4) out[name] = u32(valOff);
        else if (type === 5) {
          const vals: number[] = [];
          for (let j = 0; j < count; j++) vals.push(u32(valOff + j * 8) / (u32(valOff + j * 8 + 4) || 1));
          if (name === "GPSLatitude" || name === "GPSLongitude") out[name] = +(vals[0] + (vals[1] ?? 0) / 60 + (vals[2] ?? 0) / 3600).toFixed(6);
          else out[name] = +vals[0].toFixed(2);
        } else if (type === 1 && name.startsWith("XP")) {
          let s = "";
          for (let j = 0; j + 1 < count; j += 2) s += String.fromCharCode(view.getUint8(tiffStart + valOff + j) | (view.getUint8(tiffStart + valOff + j + 1) << 8));
          out[name] = s.replace(/\0+$/, "");
        }
      } catch {
        /* truncated */
      }
    }
  };
  readIfd(u32(4), EXIF_TAGS);
  if (typeof out.GPSLatitude === "number" && out.GPSLatitudeRef === "S") out.GPSLatitude = -out.GPSLatitude;
  if (typeof out.GPSLongitude === "number" && out.GPSLongitudeRef === "W") out.GPSLongitude = -out.GPSLongitude;
  return out;
}

export function readJpegExif(bytes: Uint8Array): ExifData | null {
  if (bytes[0] !== 0xff || bytes[1] !== 0xd8) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let off = 2;
  while (off + 4 < bytes.length) {
    if (bytes[off] !== 0xff) break;
    const marker = bytes[off + 1];
    const len = view.getUint16(off + 2);
    if (marker === 0xe1 && String.fromCharCode(...bytes.subarray(off + 4, off + 8)) === "Exif") return parseTiff(view, off + 10);
    if (marker === 0xda) break;
    off += 2 + len;
  }
  return null;
}

export interface PdfInfo {
  meta: Record<string, string>;
  flags: Record<string, number>;
  version?: string;
}

export function inspectPdf(bytes: Uint8Array): PdfInfo {
  const text = new TextDecoder("latin1").decode(bytes);
  const meta: Record<string, string> = {};
  for (const key of ["Title", "Author", "Subject", "Keywords", "Creator", "Producer", "CreationDate", "ModDate"]) {
    const m = new RegExp(`/${key}\\s*\\(((?:\\\\.|[^\\\\)])*)\\)`).exec(text);
    if (m) meta[key] = m[1].replace(/\\(.)/g, "$1").replace(/\0/g, "").slice(0, 200);
  }
  const flags: Record<string, number> = {};
  for (const k of ["/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/RichMedia", "/XFA", "/AcroForm", "/URI", "/SubmitForm", "/ObjStm", "/Encrypt"]) {
    const n = text.split(k).length - 1;
    if (n) flags[k] = n;
  }
  return { meta, flags, version: /^%PDF-(\d\.\d)/.exec(text)?.[1] };
}

export interface TriageResult {
  name: string;
  size: number;
  md5: string;
  sha1: string;
  sha256: string;
  magic: MagicType | null;
  extension: string;
  entropy: number;
  entropyBlocks: number[];
  strings: Array<{ offset: number; value: string; enc: "ascii" | "utf16le" }>;
  exif: ExifData | null;
  pdf: PdfInfo | null;
  findings: Finding[];
}

export async function triageFile(name: string, bytes: Uint8Array): Promise<TriageResult> {
  const [sha1, sha256] = await Promise.all(
    ["SHA-1", "SHA-256"].map(async (a) => toHex(new Uint8Array(await crypto.subtle.digest(a, bytes as BufferSource)))),
  );
  const magic = detectMagic(bytes);
  const extension = name.includes(".") ? name.split(".").pop()!.toLowerCase() : "";
  const entropy = byteEntropy(bytes);
  const findings: Finding[] = [];
  const add = (x: Omit<Finding, "category">) => findings.push({ ...x, category: "file" });

  if (magic && !magic.exts.includes(extension) && !(magic.exts.includes("") && !extension)) {
    add({ ruleId: "file/extension-mismatch", title: "File extension does not match content", severity: magic.risky ? "critical" : "medium", message: `Named .${extension || "(none)"} but bytes are ${magic.label}.` });
  }
  if (magic?.risky) add({ ruleId: "file/risky-type", title: `Potentially executable content: ${magic.label}`, severity: "high", message: "Do not open outside an isolated sandbox." });
  if (/\.\w{2,4}\.(?:exe|scr|js|lnk|bat|cmd|ps1|hta|vbs)$/i.test(name)) add({ ruleId: "file/double-extension", title: "Double extension", severity: "high", message: name });
  if (/[\u202e\u202d]/.test(name)) add({ ruleId: "file/rtlo-name", title: "Right-to-left override in filename", severity: "critical", message: "The displayed extension is spoofed." });
  if (entropy > 7.2 && magic && !/zip|gzip|bzip|xz|zstd|7-zip|rar|jpeg|png|gif|webp|mp4|mp3|ogg|pdf|cab/i.test(magic.label)) {
    add({ ruleId: "file/high-entropy", title: "High overall entropy", severity: "medium", message: `${entropy.toFixed(2)} bits/byte suggests packing or encryption.` });
  }
  const strings = extractStrings(bytes);
  const joined = strings.map((s) => s.value).join("\n");
  const suspicious: Array<[RegExp, string]> = [
    [/VirtualAlloc|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|SetWindowsHookEx/, "Process-injection Windows APIs"],
    [/IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess/, "Anti-debugging APIs"],
    [/powershell(?:\.exe)?\s+-(?:e|enc|nop|w\s+hidden)/i, "Encoded / hidden PowerShell"],
    [/cmd\.exe\s+\/c|WScript\.Shell|Shell\.Application/i, "Shell execution"],
    [/UPX[0-9!]|\.aspack|\.themida|MPRESS/i, "Packer signature"],
    [/(?:https?:\/\/)\d+\.\d+\.\d+\.\d+/, "Hard-coded IP URL"],
    [/AutoOpen|Document_Open|Workbook_Open|Auto_Open/, "Office auto-exec macro"],
    [/__reduce__|cos\nsystem|cposix\nsystem|cbuiltins\n(?:exec|eval)|c__builtin__\n(?:eval|exec)|subprocess/, "Pickle code-execution gadget"],
    [/(?:mimikatz|sekurlsa|lsadump|cobaltstrike|beacon\.dll|meterpreter)/i, "Known offensive-tool strings"],
    [/bitcoin|monero|xmrig|stratum\+tcp/i, "Cryptominer / wallet strings"],
  ];
  for (const [re, label] of suspicious) {
    const m = re.exec(joined);
    if (m) add({ ruleId: "file/suspicious-strings", title: label, severity: label.includes("Pickle") ? "critical" : "medium", message: `Found "${m[0].slice(0, 80)}"` });
  }
  const exif = magic?.mime === "image/jpeg" ? readJpegExif(bytes) : null;
  if (exif && (exif.GPSLatitude !== undefined || exif.GPSLongitude !== undefined)) add({ ruleId: "file/exif-gps", title: "Image contains GPS coordinates", severity: "medium", message: `${exif.GPSLatitude}, ${exif.GPSLongitude}` });
  if (exif && (exif.BodySerialNumber || exif.CameraOwnerName || exif.Artist)) add({ ruleId: "file/exif-identity", title: "Image contains identifying metadata", severity: "low", message: [exif.CameraOwnerName, exif.Artist, exif.BodySerialNumber].filter(Boolean).join(", ") });
  const pdf = magic?.mime === "application/pdf" ? inspectPdf(bytes) : null;
  if (pdf) {
    if (pdf.flags["/JavaScript"] || pdf.flags["/JS"]) add({ ruleId: "pdf/javascript", title: "PDF contains JavaScript", severity: "high" });
    if (pdf.flags["/OpenAction"] || pdf.flags["/AA"]) add({ ruleId: "pdf/auto-action", title: "PDF auto-action on open", severity: "medium" });
    if (pdf.flags["/Launch"]) add({ ruleId: "pdf/launch", title: "PDF /Launch action (runs external program)", severity: "critical" });
    if (pdf.flags["/EmbeddedFile"]) add({ ruleId: "pdf/embedded-file", title: "PDF has embedded files", severity: "medium" });
    if (pdf.flags["/XFA"]) add({ ruleId: "pdf/xfa", title: "PDF uses XFA forms", severity: "low" });
  }
  return {
    name,
    size: bytes.length,
    md5: md5(bytes),
    sha1,
    sha256,
    magic,
    extension,
    entropy,
    entropyBlocks: entropyBlocks(bytes),
    strings,
    exif,
    pdf,
    findings,
  };
}

export async function circlHashLookup(sha256: string): Promise<{ found: boolean; data?: unknown }> {
  const res = await fetch(`https://hashlookup.circl.lu/lookup/sha256/${sha256}`, { headers: { accept: "application/json" } });
  if (res.status === 404) return { found: false };
  if (!res.ok) throw new Error(`CIRCL returned ${res.status}`);
  return { found: true, data: await res.json() };
}
