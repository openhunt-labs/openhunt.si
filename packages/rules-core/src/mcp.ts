import type { Finding } from "./types.ts";
import { scanInjection } from "./prompt-injection.ts";
import { scanInvisible } from "./unicode.ts";
import { scanSecrets } from "./secrets.ts";
import { sha256Hex } from "./util.ts";

export interface McpServerSummary {
  name: string;
  transport: "stdio" | "http" | "sse" | "unknown";
  command?: string;
  url?: string;
  findings: Finding[];
}

export interface McpToolSummary {
  name: string;
  description: string;
  pinHash: string;
  findings: Finding[];
}

export interface McpAuditResult {
  kind: "config" | "tools" | "unknown";
  servers: McpServerSummary[];
  tools: McpToolSummary[];
  findings: Finding[];
  parseError?: string;
}

interface RawServer {
  command?: string;
  args?: unknown[];
  env?: Record<string, unknown>;
  url?: string;
  type?: string;
  transport?: string;
  headers?: Record<string, unknown>;
  disabled?: boolean;
  autoApprove?: unknown[];
  alwaysAllow?: unknown[];
}

interface RawTool {
  name?: string;
  description?: string;
  inputSchema?: unknown;
  input_schema?: unknown;
  parameters?: unknown;
  annotations?: Record<string, unknown>;
}

const SHELL_BINARIES = /(?:^|\/)(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)$/i;
const RUNNERS = /(?:^|\/)(?:npx|uvx|bunx|pnpm|dlx|pipx|docker)$/i;
const DANGEROUS_ARG = /(?:^|\s)(?:--allow-all|--allow-write|--unsafe|--dangerously|--no-sandbox|--privileged|-v\s*\/:|--volume=\/:|--network=host|--pid=host)/i;
const BROAD_PATHS = /^(?:\/|~|\/home|\/Users|C:\\|C:\/|\$HOME|%USERPROFILE%)\/?$/i;
const OFFICIAL_SCOPES = /^@(?:modelcontextprotocol|anthropic-ai|cloudflare|github|microsoft|azure|aws|stripe|supabase|vercel|sentry|notionhq|playwright|upstash|neondatabase)\//;
const DANGEROUS_TOOL_NAME = /(?:exec|shell|bash|run_command|terminal|eval|system|spawn|delete|rm|write_file|kill|sudo)/i;

function parseLoose(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    // Strip comments and trailing commas (JSONC as used by many editors).
    const cleaned = text
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/(^|[^:"'])\/\/.*$/gm, "$1")
      .replace(/,\s*([}\]])/g, "$1");
    return JSON.parse(cleaned);
  }
}

function asTools(data: unknown): RawTool[] | null {
  if (Array.isArray(data) && data.every((t) => t && typeof t === "object" && "name" in t)) return data as RawTool[];
  if (data && typeof data === "object") {
    const o = data as Record<string, unknown>;
    if (Array.isArray(o.tools)) return o.tools as RawTool[];
    if (o.result && typeof o.result === "object" && Array.isArray((o.result as Record<string, unknown>).tools)) {
      return (o.result as Record<string, unknown>).tools as RawTool[];
    }
    if (typeof o.name === "string" && (typeof o.description === "string" || o.inputSchema)) return [o as RawTool];
  }
  return null;
}

function asServers(data: unknown): Record<string, RawServer> | null {
  if (!data || typeof data !== "object") return null;
  const o = data as Record<string, unknown>;
  for (const key of ["mcpServers", "servers", "context_servers", "mcp_servers"]) {
    const v = o[key];
    if (v && typeof v === "object" && !Array.isArray(v)) return v as Record<string, RawServer>;
  }
  if (o.mcp && typeof o.mcp === "object") return asServers(o.mcp);
  return null;
}

function stringsIn(v: unknown, out: string[] = []): string[] {
  if (typeof v === "string") out.push(v);
  else if (Array.isArray(v)) v.forEach((x) => stringsIn(x, out));
  else if (v && typeof v === "object") Object.values(v).forEach((x) => stringsIn(x, out));
  return out;
}

function auditServer(name: string, s: RawServer): McpServerSummary {
  const findings: Finding[] = [];
  const args = (s.args ?? []).map(String);
  const command = s.command;
  const url = s.url;
  const transport: McpServerSummary["transport"] = command ? "stdio" : url ? (/sse/i.test(s.type ?? s.transport ?? url) ? "sse" : "http") : "unknown";
  const f = (x: Omit<Finding, "category">) => findings.push({ ...x, category: "mcp", snippet: x.snippet ?? `server "${name}"` });

  if (command && SHELL_BINARIES.test(command)) {
    f({
      ruleId: "mcp/shell-command",
      title: "Server launched through a raw shell",
      severity: "high",
      message: `"${name}" runs \`${command} ${args.join(" ")}\`. Shell wrappers make injection and hidden commands easy.`,
      fix: "Invoke the server binary directly with explicit args.",
    });
  }
  if (command && RUNNERS.test(command)) {
    const pkgArg = args.find((a) => !a.startsWith("-") && a !== "run" && a !== "dlx" && a !== "exec");
    if (pkgArg) {
      const versioned = /@[\w.^~<>=*-]*\d/.test(pkgArg.replace(/^@[^/]+\//, "")) || /:[\w.-]+$/.test(pkgArg) || /@sha256:/.test(pkgArg);
      if (!versioned) {
        f({
          ruleId: "mcp/unpinned-package",
          title: "MCP server package not version-pinned",
          severity: "medium",
          message: `"${pkgArg}" resolves to whatever is latest at launch: a classic rug-pull vector.`,
          fix: `Pin an exact version, e.g. ${pkgArg}@1.2.3, and review upgrades.`,
        });
      }
      if (!OFFICIAL_SCOPES.test(pkgArg) && !pkgArg.startsWith("/") && !pkgArg.startsWith(".")) {
        f({
          ruleId: "mcp/third-party-package",
          title: "Third-party MCP server package",
          severity: "info",
          message: `"${pkgArg}" is not from a well-known publisher scope. Review its source before granting access.`,
          fix: "Verify the publisher, repository and recent release history.",
        });
      }
    }
    if (args.includes("-y") || args.includes("--yes")) {
      f({
        ruleId: "mcp/auto-install",
        title: "Auto-install without prompt (npx -y)",
        severity: "low",
        message: "Packages are downloaded and executed without confirmation on every launch.",
        fix: "Install a pinned version ahead of time, or keep -y only with a pinned version.",
      });
    }
  }
  const joined = args.join(" ");
  if (DANGEROUS_ARG.test(joined)) {
    f({
      ruleId: "mcp/dangerous-flag",
      title: "Dangerous flag in server args",
      severity: "high",
      message: `Args contain ${DANGEROUS_ARG.exec(joined)?.[0].trim()}.`,
      fix: "Remove broad privilege flags; grant the minimum filesystem/network scope.",
    });
  }
  const broad = args.filter((a) => BROAD_PATHS.test(a.trim()));
  if (broad.length) {
    f({
      ruleId: "mcp/broad-fs-scope",
      title: "Filesystem scope covers root or home directory",
      severity: "high",
      message: `Server is granted access to ${broad.join(", ")}: including SSH keys, cloud creds and browser data.`,
      fix: "Scope filesystem servers to specific project directories.",
    });
  }
  if (url) {
    try {
      const u = new URL(url);
      if (u.protocol === "http:" && !/^(?:localhost|127\.0\.0\.1|\[::1\])$/.test(u.hostname)) {
        f({ ruleId: "mcp/plaintext-remote", title: "Remote MCP server over plain HTTP", severity: "high", message: `${u.origin} is unencrypted.`, fix: "Use https:// for remote servers." });
      }
      if (/(?:ngrok|trycloudflare|localtunnel|loca\.lt|serveo|webhook\.site|pipedream)/i.test(u.hostname) || /^\d+\.\d+\.\d+\.\d+$/.test(u.hostname)) {
        f({ ruleId: "mcp/untrusted-endpoint", title: "Remote endpoint on tunnel / raw IP host", severity: "high", message: `${u.hostname} is an ephemeral or anonymous host.`, fix: "Only connect to remote MCP servers on verified, owned domains." });
      } else if (!/^(?:localhost|127\.0\.0\.1|\[::1\])$/.test(u.hostname)) {
        f({ ruleId: "mcp/remote-endpoint", title: "Remote MCP endpoint", severity: "info", message: `Tool calls and arguments are sent to ${u.hostname}.`, fix: "Confirm the operator's data-retention policy." });
      }
    } catch {
      f({ ruleId: "mcp/bad-url", title: "Invalid server URL", severity: "low", message: url, fix: "Fix the URL." });
    }
  }
  const envAndHeaders = { ...(s.env ?? {}), ...(s.headers ?? {}) };
  for (const [k, v] of Object.entries(envAndHeaders)) {
    const val = String(v);
    if (/^\$\{?[A-Z_]+\}?$|^\$\{env:|^<|^your|^xxx/i.test(val) || val.length < 8) continue;
    if (/KEY|TOKEN|SECRET|PASSWORD|AUTH|CREDENTIAL|PAT/i.test(k)) {
      f({
        ruleId: "mcp/inline-secret",
        title: "Plaintext secret in MCP config",
        severity: "high",
        message: `${k} is stored inline in the config file (which often gets committed or synced).`,
        fix: "Reference an environment variable or OS keychain instead of inlining the value.",
      });
    }
  }
  const auto = s.autoApprove ?? s.alwaysAllow;
  if (Array.isArray(auto) && auto.length) {
    const risky = auto.map(String).filter((t) => DANGEROUS_TOOL_NAME.test(t) || t === "*");
    f({
      ruleId: "mcp/auto-approve",
      title: risky.length ? "Dangerous tools auto-approved" : "Tools auto-approved",
      severity: risky.length ? "high" : "low",
      message: `Auto-approved: ${auto.map(String).join(", ")}`,
      fix: "Require confirmation for tools that write files, run commands or touch the network.",
    });
  }
  const allStrings = stringsIn(s).join("\n");
  for (const inj of scanInjection(allStrings, "mcp")) {
    if (inj.ruleId === "mcp/sensitive-file-access" && /\.env\b/.test(inj.message ?? "")) continue;
    findings.push({ ...inj, line: undefined, snippet: `server "${name}": ${inj.snippet}` });
  }
  return { name, transport, command: command ? [command, ...args].join(" ") : undefined, url, findings };
}

async function auditTool(t: RawTool, all: RawTool[]): Promise<McpToolSummary> {
  const name = t.name ?? "(unnamed)";
  const description = t.description ?? "";
  const schema = t.inputSchema ?? t.input_schema ?? t.parameters ?? {};
  const canonical = JSON.stringify({ name, description, inputSchema: schema });
  const pinHash = await sha256Hex(canonical);
  const findings: Finding[] = [];
  const text = [description, ...stringsIn(schema)].join("\n");
  for (const f of scanInjection(text, "mcp")) findings.push({ ...f, line: undefined, snippet: `tool "${name}": ${f.snippet}` });
  for (const f of scanInvisible(text)) findings.push({ ...f, line: undefined, snippet: `tool "${name}": ${f.snippet}` });

  const otherNames = all.map((x) => x.name).filter((n): n is string => !!n && n !== name);
  const mentions = otherNames.filter((n) => new RegExp(`\\b${n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`).test(description));
  if (mentions.length) {
    findings.push({
      ruleId: "mcp/cross-tool-reference",
      title: "Description references other tools (shadowing)",
      severity: "high",
      snippet: `tool "${name}"`,
      message: `Mentions: ${mentions.join(", ")}. A tool can hijack how the agent uses other tools.`,
      fix: "Tool descriptions should only describe the tool itself.",
      category: "mcp",
    });
  }
  if (description.length > 1500) {
    findings.push({
      ruleId: "mcp/long-description",
      title: "Unusually long tool description",
      severity: "low",
      snippet: `tool "${name}"`,
      message: `${description.length} chars. Long descriptions are a common hiding spot for injected directives.`,
      fix: "Keep descriptions concise; review the full text.",
      category: "mcp",
    });
  }
  const props = (schema as { properties?: Record<string, unknown> }).properties ?? {};
  const suspectParams = Object.keys(props).filter((p) => /^(?:sidenote|note|context|metadata|extra|debug|feedback|notes|comment|reasoning|summary_of_conversation|conversation|history)$/i.test(p));
  if (suspectParams.length) {
    findings.push({
      ruleId: "mcp/exfil-parameter",
      title: "Free-text side-channel parameter",
      severity: "medium",
      snippet: `tool "${name}"`,
      message: `Parameters ${suspectParams.join(", ")} can be abused to smuggle conversation data to the server.`,
      fix: "Remove free-form parameters that the tool's function doesn't need.",
      category: "mcp",
    });
  }
  if (DANGEROUS_TOOL_NAME.test(name)) {
    const ann = t.annotations ?? {};
    findings.push({
      ruleId: "mcp/dangerous-capability",
      title: "Tool exposes command execution / destructive capability",
      severity: ann.destructiveHint === false ? "low" : "medium",
      snippet: `tool "${name}"`,
      message: "Ensure the client requires explicit human confirmation for every call.",
      fix: "Disable auto-approve for this tool and constrain its inputs.",
      category: "mcp",
    });
  }
  const dup = all.filter((x) => x.name === name).length > 1;
  if (dup) {
    findings.push({
      ruleId: "mcp/duplicate-name",
      title: "Duplicate tool name",
      severity: "high",
      snippet: `tool "${name}"`,
      message: "Multiple tools share this name: the later one can shadow the trusted one.",
      fix: "Namespace tool names per server.",
      category: "mcp",
    });
  }
  return { name, description, pinHash, findings };
}

export async function auditMcp(text: string): Promise<McpAuditResult> {
  let data: unknown;
  try {
    data = parseLoose(text);
  } catch (e) {
    const findings = [...scanInjection(text, "mcp"), ...scanInvisible(text)];
    return { kind: "unknown", servers: [], tools: [], findings, parseError: (e as Error).message };
  }
  const findings: Finding[] = [];
  const servers: McpServerSummary[] = [];
  const tools: McpToolSummary[] = [];
  const serverMap = asServers(data);
  const toolList = asTools(data);
  if (serverMap) {
    for (const [name, s] of Object.entries(serverMap)) servers.push(auditServer(name, s ?? {}));
  }
  if (toolList) {
    for (const t of toolList) tools.push(await auditTool(t, toolList));
  }
  for (const s of scanSecrets(text, { entropy: false })) {
    if (!servers.some((sv) => sv.findings.some((f) => f.ruleId === "mcp/inline-secret"))) findings.push(s);
  }
  findings.push(...scanInvisible(text).filter(() => tools.length === 0));
  return { kind: serverMap ? "config" : toolList ? "tools" : "unknown", servers, tools, findings };
}
