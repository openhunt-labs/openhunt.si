/// <reference lib="webworker" />
import { unzipSync } from "fflate";
import { scanCode, scanSecrets, SAST_RULES, SECRET_PATTERNS, type Finding, type Language } from "@openhunt/rules-core";

export interface ScanRequest {
  kind: "text" | "zip";
  name: string;
  text?: string;
  bytes?: Uint8Array;
  secrets: boolean;
  sast: boolean;
}

export interface FileResult {
  file: string;
  language: Language;
  findings: Finding[];
  lines: number;
}

export interface ScanResponse {
  files: FileResult[];
  scannedFiles: number;
  skippedFiles: number;
  rulesChecked: number;
  ms: number;
  error?: string;
}

const CODE_EXT = /\.(?:js|jsx|ts|tsx|mjs|cjs|vue|svelte|py|go|java|kt|scala|php|rb|cs|rs|swift|c|cc|cpp|h|sh|bash|ps1|ya?ml|json|toml|ini|cfg|conf|env|properties|xml|tf|hcl|gradle|sql|md|txt|dockerfile)$/i;
const SKIP_DIR = /(?:^|\/)(?:node_modules|\.git|vendor|dist|build|\.next|out|target|__pycache__|\.venv|venv|coverage|\.idea|\.vscode)\//;
const MAX_FILE = 1024 * 1024;

function scanOne(name: string, text: string, req: ScanRequest): FileResult {
  const findings: Finding[] = [];
  let language: Language = "unknown";
  if (req.sast && !/\.(?:md|txt|json|ya?ml|toml|ini|cfg|conf|env|properties|xml|lock)$/i.test(name)) {
    const r = scanCode(text, name);
    language = r.language;
    findings.push(...r.findings);
  }
  if (req.secrets) findings.push(...scanSecrets(text));
  return { file: name, language, findings, lines: text.split("\n").length };
}

self.onmessage = (e: MessageEvent<ScanRequest>) => {
  const req = e.data;
  const t0 = performance.now();
  const files: FileResult[] = [];
  let scanned = 0;
  let skipped = 0;
  try {
    if (req.kind === "zip" && req.bytes) {
      const entries = unzipSync(req.bytes, {
        filter: (f) => {
          const ok = !f.name.endsWith("/") && !SKIP_DIR.test(f.name) && (CODE_EXT.test(f.name) || /(?:^|\/)(?:Dockerfile|\.env[\w.]*|Makefile)$/.test(f.name)) && f.originalSize <= MAX_FILE;
          if (!ok && !f.name.endsWith("/")) skipped++;
          return ok;
        },
      });
      const dec = new TextDecoder();
      for (const [name, data] of Object.entries(entries)) {
        scanned++;
        const r = scanOne(name, dec.decode(data), req);
        if (r.findings.length) files.push(r);
      }
    } else {
      scanned = 1;
      files.push(scanOne(req.name, req.text ?? "", req));
    }
    const res: ScanResponse = {
      files,
      scannedFiles: scanned,
      skippedFiles: skipped,
      rulesChecked: (req.sast ? SAST_RULES.length : 0) + (req.secrets ? SECRET_PATTERNS.length + 2 : 0),
      ms: performance.now() - t0,
    };
    self.postMessage(res);
  } catch (err) {
    self.postMessage({ files: [], scannedFiles: 0, skippedFiles: 0, rulesChecked: 0, ms: 0, error: (err as Error).message } satisfies ScanResponse);
  }
};
