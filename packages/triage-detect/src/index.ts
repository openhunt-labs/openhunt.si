export type TriageType =
  | "jwt"
  | "mcp"
  | "agent-rules"
  | "code"
  | "diff"
  | "lockfile"
  | "cicd"
  | "sarif"
  | "email"
  | "http-headers"
  | "csp"
  | "certificate"
  | "ml-artifact"
  | "file"
  | "ioc"
  | "encoded"
  | "unicode"
  | "logs"
  | "unknown";

export interface TriageResult {
  type: TriageType;
  label: string;
  /** Slug of the tool that should open this input. */
  tool: string;
  confidence: number;
  reason: string;
}

const r = (type: TriageType, label: string, tool: string, confidence: number, reason: string): TriageResult => ({ type, label, tool, confidence, reason });

const LOCKFILE_NAMES = /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|requirements[^/]*\.txt|poetry\.lock|Pipfile\.lock|uv\.lock|go\.sum|Cargo\.lock|Gemfile\.lock|composer\.lock)$/i;
const AGENT_RULE_NAMES = /(?:^|\/)(?:\.cursorrules|\.windsurfrules|CLAUDE\.md|AGENTS\.md|SKILL\.md|GEMINI\.md|copilot-instructions\.md|\.clinerules|\.mdc)$|\.mdc$/i;
const CODE_EXT = /\.(?:js|jsx|ts|tsx|mjs|cjs|py|go|java|kt|php|rb|cs|rs|swift|scala|vue|svelte|c|cc|cpp|h)$/i;
const ML_EXT = /\.(?:pkl|pickle|pt|pth|ckpt|safetensors|gguf|onnx|h5|keras|joblib|npy|npz)$/i;
const CERT_EXT = /\.(?:pem|crt|cer|der|csr|key|pub|p12|pfx|jwk)$/i;

/** Classify a filename + text sample. Runs fully locally and never reads more than the first ~64KB. */
export function detect(input: string, filename?: string): TriageResult {
  const name = filename ?? "";
  const text = input.length > 65536 ? input.slice(0, 65536) : input;
  const t = text.trim();

  if (name) {
    if (/\.sarif(?:\.json)?$/i.test(name)) return r("sarif", "SARIF report", "sarif-viewer", 0.99, "File extension .sarif");
    if (/\.eml$|\.msg$/i.test(name)) return r("email", "Email message", "eml-analyzer", 0.99, "File extension .eml");
    if (LOCKFILE_NAMES.test(name)) return r("lockfile", "Lockfile / manifest", "lockfile-scanner", 0.99, `Known lockfile name ${name.split("/").pop()}`);
    if (/(?:^|\/)package\.json$/i.test(name)) return r("lockfile", "package.json manifest", "lockfile-scanner", 0.9, "package.json");
    if (/(?:^|\/)(?:mcp\.json|claude_desktop_config\.json|\.mcp\.json|mcp_config\.json)$/i.test(name)) return r("mcp", "MCP configuration", "mcp-auditor", 0.99, "MCP config filename");
    if (AGENT_RULE_NAMES.test(name)) return r("agent-rules", "Agent instructions", "agent-rules-scanner", 0.99, "Agent rules filename");
    if (/(?:^|\/)Dockerfile(?:\.\w+)?$|\.dockerfile$|(?:^|\/)Containerfile$/i.test(name)) return r("cicd", "Dockerfile", "cicd-auditor", 0.99, "Dockerfile");
    if (/\.github\/workflows\/.*\.ya?ml$|(?:^|\/)action\.ya?ml$/i.test(name)) return r("cicd", "GitHub Actions workflow", "cicd-auditor", 0.99, "Workflow path");
    if (/\.(?:diff|patch)$/i.test(name)) return r("diff", "Diff / patch", "code-preflight", 0.95, "Patch file");
    if (/\.zip$/i.test(name)) return r("code", "Source archive", "code-preflight", 0.8, "ZIP archive: scanned for code & secrets");
    if (/(?:^|\/)\.env(?:\.[\w.-]+)?$/i.test(name)) return r("code", ".env file", "secret-scanner", 0.99, ".env file");
    if (ML_EXT.test(name)) return r("ml-artifact", "ML model artifact", "file-triage", 0.95, "ML artifact extension");
    if (CERT_EXT.test(name)) return r("certificate", "Certificate / key", "secret-scanner", 0.8, "Key material extension");
    if (CODE_EXT.test(name)) return r("code", "Source code", "code-preflight", 0.95, "Source file extension");
    if (/\.har$/i.test(name)) return r("logs", "HAR capture", "log-redactor", 0.7, "HAR file");
    if (/\.(?:log|txt|csv)$/i.test(name)) {
      const inner = detect(input);
      if (inner.type !== "unknown" && inner.type !== "code") return inner;
      return r("logs", "Log / text file", "ioc-hub", 0.6, "Plain text: extract indicators");
    }
    if (/\.(?:ya?ml)$/i.test(name) && /^\s*(?:on|jobs)\s*:/m.test(t)) return r("cicd", "GitHub Actions workflow", "cicd-auditor", 0.9, "Workflow keys");
    if (/\.json$/i.test(name)) {
      const inner = detect(input);
      if (inner.type !== "unknown") return inner;
    }
  }

  if (!t) return r("unknown", "Empty", "", 0, "No input");

  const sample = t.slice(0, 2048);
  let ctrl = 0;
  for (let i = 0; i < sample.length; i++) {
    const c = sample.charCodeAt(i);
    if ((c < 9 || (c > 13 && c < 32)) && c !== 27) ctrl++;
  }
  if (sample.length && ctrl / sample.length > 0.05) return r("file", "Binary file", "file-triage", 0.9, "Binary content");

  if (/^(?:Bearer\s+)?eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*$/.test(t)) return r("jwt", "JSON Web Token", "jwt-studio", 0.99, "Three base64url segments starting with eyJ");

  if (/^-----BEGIN (?:CERTIFICATE|PUBLIC KEY|CERTIFICATE REQUEST|RSA PUBLIC KEY)-----/.test(t) || /^(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+) AAAA/.test(t)) {
    return r("certificate", "Certificate / public key", "jwt-studio", 0.7, "PEM/SSH public key (use as JWT verification key)");
  }
  if (/^-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(t)) return r("code", "Private key", "secret-scanner", 0.95, "PEM private key: check where it's committed");

  if (t.startsWith("{") || t.startsWith("[")) {
    if (/"\$schema"\s*:\s*"[^"]*sarif|"version"\s*:\s*"2\.1\.0"[\s\S]*"runs"\s*:/.test(t)) return r("sarif", "SARIF report", "sarif-viewer", 0.98, "SARIF schema");
    if (/"(?:mcpServers|context_servers|mcp_servers)"\s*:/.test(t) || (/"servers"\s*:/.test(t) && /"(?:command|url)"\s*:/.test(t))) return r("mcp", "MCP configuration", "mcp-auditor", 0.97, "mcpServers block");
    if (/"inputSchema"\s*:|"input_schema"\s*:/.test(t) && /"name"\s*:/.test(t)) return r("mcp", "MCP tool schema", "mcp-auditor", 0.95, "Tool inputSchema");
    if (/"lockfileVersion"\s*:/.test(t)) return r("lockfile", "package-lock.json", "lockfile-scanner", 0.98, "lockfileVersion key");
    if (/"_meta"[\s\S]*"pipfile-spec"/.test(t)) return r("lockfile", "Pipfile.lock", "lockfile-scanner", 0.95, "Pipfile spec");
    if (/"content-hash"[\s\S]*"packages"/.test(t)) return r("lockfile", "composer.lock", "lockfile-scanner", 0.9, "Composer lock");
    if (/"(?:dependencies|devDependencies)"\s*:\s*\{/.test(t) && /"name"\s*:/.test(t)) return r("lockfile", "package.json manifest", "lockfile-scanner", 0.85, "dependencies block");
    if (/"log"\s*:\s*\{[\s\S]*"entries"/.test(t)) return r("logs", "HAR capture", "log-redactor", 0.8, "HAR structure");
    if (/"(?:kty|alg)"\s*:\s*"/.test(t) && /"(?:n|x|k)"\s*:/.test(t)) return r("certificate", "JSON Web Key", "jwt-studio", 0.8, "JWK fields");
  }

  if (/^diff --git |^--- a\/.*\n\+\+\+ b\//m.test(t) || /^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@/m.test(t)) return r("diff", "Diff / pull request", "code-preflight", 0.95, "Unified diff markers");

  if (/^(?:Received|Return-Path|Delivered-To|DKIM-Signature|ARC-Seal|X-Received|Authentication-Results):/im.test(t) && /^(?:From|Subject|To|Date):/im.test(t)) {
    return r("email", "Email / headers", "eml-analyzer", 0.97, "SMTP headers");
  }

  if (/^HTTP\/[\d.]+\s+\d{3}/.test(t) || ((t.match(/^(?:content-security-policy|strict-transport-security|x-frame-options|set-cookie|access-control-allow-origin|x-content-type-options|server|content-type):/gim) ?? []).length >= 2)) {
    return r("http-headers", "HTTP response headers", "headers-auditor", 0.95, "HTTP header lines");
  }
  if (/^(?:default-src|script-src|object-src|base-uri|style-src|img-src|connect-src|frame-ancestors)\s/i.test(t) && /;/.test(t)) return r("csp", "Content-Security-Policy", "headers-auditor", 0.95, "CSP directives");

  if (/^\s*(?:on|jobs)\s*:/m.test(t) && /\b(?:runs-on|uses:|steps:)/.test(t)) return r("cicd", "GitHub Actions workflow", "cicd-auditor", 0.95, "Workflow keys");
  if (/^\s*FROM\s+\S+/im.test(t) && /^\s*(?:RUN|CMD|ENTRYPOINT|COPY|WORKDIR|USER)\s/im.test(t)) return r("cicd", "Dockerfile", "cicd-auditor", 0.95, "Dockerfile instructions");

  if (/^lockfileVersion:\s*['"]?\d/m.test(t)) return r("lockfile", "pnpm-lock.yaml", "lockfile-scanner", 0.97, "pnpm lockfileVersion");
  if (/^# yarn lockfile v1/m.test(t) || /^__metadata:\s*$/m.test(t)) return r("lockfile", "yarn.lock", "lockfile-scanner", 0.97, "Yarn lockfile header");
  if (/^\[\[package\]\]\s*$/m.test(t)) return r("lockfile", "Cargo / Poetry / uv lock", "lockfile-scanner", 0.9, "[[package]] tables");
  if (/^\S+\s+v\d+\.\d+\.\d+\S*(?:\/go\.mod)?\s+h1:/m.test(t)) return r("lockfile", "go.sum", "lockfile-scanner", 0.97, "go.sum hashes");
  if (/^GEM\s*$/m.test(t) && /^\s+specs:\s*$/m.test(t)) return r("lockfile", "Gemfile.lock", "lockfile-scanner", 0.95, "Gemfile.lock sections");
  const reqLines = t.split("\n").filter((l) => l.trim() && !l.trim().startsWith("#"));
  if (reqLines.length >= 2 && reqLines.every((l) => /^[A-Za-z0-9_.\-\[\]]+\s*(?:==|>=|~=|<=|===|!=|<|>)\s*[\w.*+!,<>=-]+(?:\s*;.*)?$|^-[re]\s/.test(l.trim()))) {
    return r("lockfile", "requirements.txt", "lockfile-scanner", 0.9, "pinned requirement lines");
  }

  // Hidden unicode trumps everything that remains textual.
  if (/[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/u.test(t)) return r("unicode", "Text with hidden Unicode", "unicode-inspector", 0.9, "Invisible / BiDi / tag characters");

  if (/^---\s*\n(?:name|description):/m.test(t) || /^#+\s*(?:rules|instructions|guidelines|project context|coding standards)/im.test(t) || /\b(?:you (?:are|must|should)|always use|never use|when (?:writing|generating) code)\b/i.test(t) && t.length < 20000 && !/[;{}]\s*$/m.test(t)) {
    return r("agent-rules", "Agent instructions", "agent-rules-scanner", 0.7, "Natural-language directives for an AI agent");
  }

  const lines = t.split("\n");
  const single = lines.length === 1;
  if (single && /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(t) && t.length >= 12 && /[A-Z]/.test(t) && /[a-z0-9]/.test(t)) return r("encoded", "Base64 payload", "encoder", 0.85, "Base64 alphabet");
  if (single && /^(?:0x)?[0-9a-f\s]+$/i.test(t) && t.replace(/\s|0x/gi, "").length % 2 === 0 && t.replace(/\s/g, "").length >= 16 && !/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(t)) return r("encoded", "Hex payload", "encoder", 0.8, "Hex digits");
  if (single && /%[0-9a-f]{2}/i.test(t) && (t.match(/%[0-9a-f]{2}/gi) ?? []).length >= 3) return r("encoded", "URL-encoded payload", "encoder", 0.85, "Percent-encoding");
  if (single && /&#x?[0-9a-f]+;|\\u[0-9a-f]{4}|\\x[0-9a-f]{2}/i.test(t)) return r("encoded", "Escaped payload", "encoder", 0.8, "Entity / escape sequences");
  if (single && /^H4sI/.test(t)) return r("encoded", "Gzip+Base64 blob", "encoder", 0.9, "Gzip magic in base64");

  const iocish =
    /^(?:(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}|(?:[a-z0-9-]+(?:\.|\[\.\]))+[a-z]{2,}|h(?:tt|xx)ps?:\/\/\S+|[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|CVE-\d{4}-\d+)$/i;
  if (lines.length <= 200 && lines.filter((l) => l.trim()).every((l) => iocish.test(l.trim()))) return r("ioc", single ? "Indicator (IP / domain / hash)" : "Indicator list", "ioc-hub", 0.95, "IOC-shaped tokens");

  const codeSignals = [/\bfunction\s+\w+\s*\(|=>\s*[{(]/, /\b(?:def|class)\s+\w+.*:\s*$/m, /\b(?:import|from)\s+[\w.@/'"]+/, /\bfunc\s+\w+\s*\(/, /\bpublic\s+(?:static\s+)?\w+/, /<\?php/, /[;{}]\s*$/m, /\b(?:const|let|var)\s+\w+\s*=/];
  const score = codeSignals.filter((re) => re.test(t)).length;
  if (score >= 2) return r("code", "Source code", "code-preflight", Math.min(0.6 + score * 0.08, 0.95), "Code syntax");

  if (/^(?:\w+=.+\n?){2,}$/m.test(t) && /^[A-Z][A-Z0-9_]+=/m.test(t)) return r("code", ".env file", "secret-scanner", 0.85, "KEY=value lines");

  const ipCount = (t.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? []).length;
  const tsCount = (t.match(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}|\[\d{2}\/\w{3}\/\d{4}:/g) ?? []).length;
  if (tsCount >= 2 || /\b(?:ERROR|WARN|INFO|DEBUG|Traceback|Exception|at\s+\w+\.\w+\()/.test(t)) {
    return r("logs", "Logs / stack trace", "log-redactor", 0.75, ipCount ? "Log lines with IPs" : "Log-like text");
  }
  if (ipCount || /h(?:tt|xx)ps?:\/\//i.test(t) || /\b[a-f0-9]{64}\b/i.test(t)) return r("ioc", "Text with indicators", "ioc-hub", 0.6, "Contains IPs / URLs / hashes");

  return r("unknown", "Text", "secret-scanner", 0.3, "No strong signal: running secret scan");
}

export interface QuickExample {
  id: string;
  label: string;
  filename?: string;
  content: string;
}
