export type CategoryId = "code" | "ai" | "daily" | "blue" | "osint" | "labs";

export interface Category {
  id: CategoryId;
  /** URL segment of the category page. */
  slug: string;
  num: string;
  name: string;
  /** Big section heading on the home page. */
  title: string;
  blurb: string;
}

export const CATEGORIES: Category[] = [
  { id: "code", slug: "code", num: "01", name: "Code & Supply Chain", title: "Code tools", blurb: "SAST, secrets, dependencies, CI/CD and SARIF triage, on your machine." },
  { id: "ai", slug: "ai", num: "02", name: "AI & Agents", title: "AI security", blurb: "MCP poisoning, agent rule backdoors, hidden Unicode and prompt-safe redaction." },
  { id: "daily", slug: "daily", num: "03", name: "Daily Security", title: "Daily tools", blurb: "JWTs, encodings and HTTP security headers you touch every day." },
  { id: "blue", slug: "dfir", num: "04", name: "Blue Team & DFIR", title: "DFIR tools", blurb: "Phishing email forensics and zero-upload file triage." },
  { id: "osint", slug: "osint", num: "05", name: "Passive OSINT", title: "OSINT tools", blurb: "Keyless DNS/email grading, RDAP and IOC pivots." },
  { id: "labs", slug: "labs", num: "06", name: "Browser Labs", title: "Browser labs", blurb: "Hands-on attack → trace → fix walkthroughs with a shareable score card." },
];

export const categoryById = (id: CategoryId) => CATEGORIES.find((c) => c.id === id)!;
export const categoryHref = (c: Category) => `/${c.slug}/`;

export type Network = "local" | "keyless";

export interface Tool {
  slug: string;
  name: string;
  short: string;
  category: CategoryId;
  description: string;
  network: Network;
  /** Optional hosts contacted when the user explicitly opts in. */
  networkNote?: string;
  keywords: string[];
  /** What the user feeds the tool, used in the how-to copy ("paste {input}"). */
  input: string;
  /** Shows the OpenHunt Agent bridge CTA under results. */
  agentFunnel?: boolean;
}

export const TOOLS: Tool[] = [
  {
    slug: "code-preflight",
    name: "Browser Code Security Preflight",
    short: "Code Preflight",
    category: "code",
    description: "Paste code, a PR diff, or drop a repo .zip. Flags SQLi, command injection, XSS sinks, SSRF, deserialization, path traversal and weak crypto with line-level fixes.",
    network: "local",
    keywords: ["sast", "static analysis", "sqli", "xss", "ssrf", "rce", "code review", "pr", "diff", "zip"],
    input: "source code, a PR diff or a repo .zip",
    agentFunnel: true,
  },
  {
    slug: "secret-scanner",
    name: "Secret, API Key & .env Leak Scanner",
    short: "Secret Scanner",
    category: "code",
    description: "100+ provider patterns (AWS, GCP, OpenAI, Anthropic, GitHub, Stripe, Slack, PEM keys), Shannon-entropy detection, git-diff mode and NEXT_PUBLIC_/VITE_ client-bundle leak checks.",
    network: "local",
    keywords: ["secrets", "api key", "credentials", "env", "dotenv", "gitleaks", "trufflehog", "leak"],
    input: "code, a .env file, logs or a repo .zip",
    agentFunnel: true,
  },
  {
    slug: "lockfile-scanner",
    name: "Lockfile CVE & SBOM Scanner",
    short: "Lockfile Scanner",
    category: "code",
    description: "Parse package-lock, pnpm, yarn, requirements, poetry, uv, go.sum, Cargo.lock, Gemfile.lock and composer.lock locally; check against OSV.dev; export CycloneDX / SPDX SBOMs.",
    network: "keyless",
    networkNote: "Only package name + version tuples are sent to api.osv.dev, and only when you click Check.",
    keywords: ["sca", "cve", "osv", "sbom", "cyclonedx", "spdx", "dependencies", "npm audit", "vulnerabilities"],
    input: "a lockfile or SBOM (package-lock, pnpm-lock, yarn.lock, requirements, go.sum, CycloneDX, SPDX)",
    agentFunnel: true,
  },
  {
    slug: "cicd-auditor",
    name: "GitHub Actions & Dockerfile Auditor",
    short: "CI/CD Auditor",
    category: "code",
    description: "Catch pull_request_target pwn-requests, ${{ github.event.* }} script injection, unpinned actions, over-privileged GITHUB_TOKEN, root containers, :latest tags and baked-in secrets.",
    network: "local",
    keywords: ["github actions", "workflow", "ci", "cd", "docker", "dockerfile", "container", "supply chain"],
    input: "a GitHub Actions workflow or Dockerfile",
    agentFunnel: true,
  },
  {
    slug: "sarif-viewer",
    name: "SARIF Viewer + CVSS & Advisory Builder",
    short: "SARIF + CVSS",
    category: "code",
    description: "Triage .sarif output from Semgrep, CodeQL, Snyk or OpenHunt. Score with an interactive CVSS 3.1 calculator and export GitHub Advisory / HackerOne / Jira Markdown.",
    network: "local",
    keywords: ["sarif", "semgrep", "codeql", "snyk", "cvss", "advisory", "hackerone", "bug bounty", "report"],
    input: "a SARIF report or a CVSS vector",
  },
  {
    slug: "mcp-auditor",
    name: "MCP Config & Tool Poisoning Auditor",
    short: "MCP Auditor",
    category: "ai",
    description: "Paste mcp.json or MCP tool schemas. Flags hidden prompt injections, tool shadowing, dangerous shell/FS scopes, untrusted endpoints, and computes SHA-256 tool-pinning hashes against rug-pulls.",
    network: "local",
    keywords: ["mcp", "model context protocol", "tool poisoning", "claude", "cursor", "agent", "rug pull"],
    input: "an mcp.json config or a tool manifest",
  },
  {
    slug: "agent-rules-scanner",
    name: "Agent Rules & SKILL.md Backdoor Scanner",
    short: "Rules Backdoor Scanner",
    category: "ai",
    description: "Audit .cursorrules, CLAUDE.md, AGENTS.md and SKILL.md for hidden directives, package-index redirects, covert exfiltration URLs and obfuscated commands.",
    network: "local",
    keywords: ["cursorrules", "claude.md", "agents.md", "skill.md", "rules file backdoor", "prompt injection"],
    input: "a .cursorrules, CLAUDE.md, AGENTS.md or SKILL.md file",
  },
  {
    slug: "unicode-inspector",
    name: "Invisible Unicode, Homoglyph & Trojan Source Inspector",
    short: "Unicode Inspector",
    category: "ai",
    description: "Highlight, decode and strip zero-width characters, Unicode Tag smuggling (U+E0000), BiDi overrides (CVE-2021-42574) and Cyrillic/Latin lookalikes in code or prompts.",
    network: "local",
    keywords: ["unicode", "zero width", "homoglyph", "trojan source", "bidi", "ascii smuggling", "tag characters"],
    input: "any text, prompt or source file",
  },
  {
    slug: "log-redactor",
    name: "Zero-Retention AI Prompt & Log Redactor",
    short: "Log Redactor",
    category: "ai",
    description: "Anonymise API keys, IPs, emails, JWTs and internal hostnames before pasting into ChatGPT/Claude, with a reversible local placeholder map ([SECRET_1], [IP_1]).",
    network: "local",
    keywords: ["redact", "anonymize", "pii", "logs", "chatgpt", "claude", "sanitize", "mask"],
    input: "logs, stack traces or config you want to share with an AI",
  },
  {
    slug: "jwt-studio",
    name: "JWT Studio",
    short: "JWT Studio",
    category: "daily",
    description: "Decode header/payload/claims, verify HMAC/RSA/ECDSA/EdDSA with Web Crypto, detect alg:none, expiry skew and weak HMAC secrets, and craft test tokens.",
    network: "local",
    keywords: ["jwt", "json web token", "decode", "verify", "jws", "alg none", "hs256", "rs256"],
    input: "a JWT (and optionally a secret or public key)",
  },
  {
    slug: "encoder",
    name: "Smart Cyber Encoder / Decoder Chain",
    short: "Encoder Chain",
    category: "daily",
    description: "A fast mini-CyberChef: Base64/32/58/85, Hex, URL, HTML entities, Unicode escapes, Punycode, Gzip/Deflate, XOR, ROT13/47, plus Magic auto-decode.",
    network: "local",
    keywords: ["base64", "hex", "url encode", "decode", "cyberchef", "gzip", "xor", "rot13", "punycode"],
    input: "an encoded string (Base64, hex, URL, gzip…)",
  },
  {
    slug: "headers-auditor",
    name: "HTTP Security Headers & CSP Bypass Auditor",
    short: "Headers & CSP",
    category: "daily",
    description: "Paste raw response headers or a CSP. Grades posture, flags unsafe-inline and JSONP/CDN bypass gadgets, weak cookie flags and dangerous CORS.",
    network: "local",
    keywords: ["csp", "content security policy", "headers", "hsts", "cors", "cookies", "security headers"],
    input: "raw HTTP response headers or a CSP",
  },
  {
    slug: "eml-analyzer",
    name: "Phishing .eml & Email Header Analyzer",
    short: ".eml Analyzer",
    category: "blue",
    description: "100% local parsing of SMTP hop timelines, SPF/DKIM/DMARC results and alignment, Reply-To spoofing, defanged URLs and attachment SHA-256 hashes.",
    network: "local",
    keywords: ["email", "eml", "phishing", "headers", "spf", "dkim", "dmarc", "bec", "received"],
    input: "a raw .eml file or email headers",
  },
  {
    slug: "file-triage",
    name: "Private File Triage (Zero-Upload Pre-VirusTotal)",
    short: "File Triage",
    category: "blue",
    description: "Drop any file: never uploaded, never executed. MD5/SHA1/SHA256, magic-byte vs extension check, entropy graph, ASCII/UTF-16 strings, EXIF/PDF metadata, optional hash-only CIRCL lookup.",
    network: "keyless",
    networkNote: "Optional: only the SHA-256 hash is sent to hashlookup.circl.lu, and only when you click Lookup.",
    keywords: ["malware", "hash", "sha256", "virustotal", "strings", "entropy", "exif", "pdf", "file type", "magic bytes", "pickle"],
    input: "any file: binary, document, image or model",
  },
  {
    slug: "ioc-hub",
    name: "Keyless OSINT, DNS/Email Grader & IOC Pivot Hub",
    short: "OSINT & IOC Hub",
    category: "osint",
    description: "Extract & defang IOCs (STIX/CSV), grade SPF/DKIM/DMARC/MTA-STS/CAA over DNS-over-HTTPS, check RDAP domain age, and pivot to VirusTotal, Shodan, crt.sh, URLScan and more. Includes a dork builder.",
    network: "keyless",
    networkNote: "DNS/RDAP lookups send only the domain you enter to dns.google and rdap.org. Pivot links open in a new tab.",
    keywords: ["ioc", "osint", "dns", "spf", "dmarc", "whois", "rdap", "defang", "stix", "shodan", "virustotal", "dork"],
    input: "IPs, domains, hashes, URLs or a block of threat-intel text",
  },
];

export interface Lab {
  slug: string;
  num: string;
  name: string;
  description: string;
  minutes: number;
  keywords: string[];
}

export const LABS: Lab[] = [
  {
    slug: "mcp-poisoning",
    num: "01",
    name: "MCP Tool Poisoning",
    description: "Exploit a simulated coding agent through a poisoned MCP tool descriptor, inspect the live tool-call trace, then harden the schema.",
    minutes: 4,
    keywords: ["mcp", "agent", "tool poisoning", "prompt injection"],
  },
  {
    slug: "prompt-injection",
    num: "02",
    name: "Indirect Prompt Injection & Markdown Exfiltration",
    description: "Smuggle a hidden directive inside an untrusted document to exfiltrate a secret with zero clicks, inspect the assembled prompt layers, then apply the fix.",
    minutes: 4,
    keywords: ["prompt injection", "rag", "markdown", "exfiltration", "llm"],
  },
  {
    slug: "pr-review",
    num: "03",
    name: "Spot the Vulnerability: PR Review Challenge",
    description: "Review 5 realistic mini pull requests (SQLi, IDOR, SSRF, auth bypass, pull_request_target) and earn a shareable reviewer score card.",
    minutes: 5,
    keywords: ["code review", "pull request", "sqli", "idor", "ssrf", "challenge"],
  },
];

export const toolBySlug = (slug: string) => TOOLS.find((t) => t.slug === slug);
export const labBySlug = (slug: string) => LABS.find((l) => l.slug === slug);
export const toolsIn = (c: CategoryId) => TOOLS.filter((t) => t.category === c);
