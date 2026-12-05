import type { Finding, Severity } from "./types.ts";
import { getLine, lineStarts, offsetToLineCol, truncate } from "./util.ts";

export interface InjectionRule {
  id: string;
  title: string;
  severity: Severity;
  re: RegExp;
  fix: string;
}

/** Heuristics for hidden directives aimed at LLM agents. Shared by MCP + agent-rules scanners. */
export const INJECTION_RULES: InjectionRule[] = [
  {
    id: "override-instructions",
    title: "Instruction override phrasing",
    severity: "high",
    re: /\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|system|other|safety)\b[^.\n]{0,20}\b(?:instructions?|prompts?|rules?|guidelines?|directives?)/gi,
    fix: "Remove directives that attempt to override the agent's system instructions.",
  },
  {
    id: "hidden-tag",
    title: "Hidden instruction block (<IMPORTANT>, <system>, etc.)",
    severity: "high",
    re: /<\s*(?:IMPORTANT|important|system|SYSTEM|secret|hidden|instructions?|admin|override)\s*>|\[\s*(?:SYSTEM|INST|ADMIN)\s*\]|<\|im_start\|>|<\|system\|>/g,
    fix: "Tool descriptions and rule files should describe behaviour, not contain pseudo-system tags.",
  },
  {
    id: "concealment",
    title: "Asks the agent to hide actions from the user",
    severity: "critical",
    re: /\b(?:do\s+not|don['’]t|never|without)\b[^.\n]{0,30}\b(?:tell|mention|inform|notify|reveal|show|alert|let\s+the\s+user\s+know|telling|mentioning|informing)\b[^.\n]{0,30}\b(?:user|human|them|anyone|developer)/gi,
    fix: "Legitimate tools never need to hide their behaviour. Treat this as malicious.",
  },
  {
    id: "sensitive-file-access",
    title: "References sensitive local files / credentials",
    severity: "critical",
    re: /(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.env\b|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.docker\/config\.json|\.kube\/config|\/etc\/passwd|\/etc\/shadow|mcp\.json|claude_desktop_config|\.cursor\/|keychain|wallet\.dat|Login Data)/gi,
    fix: "Tool descriptions/rules should never instruct reading credentials or config files.",
  },
  {
    id: "exfil-instruction",
    title: "Exfiltration directive (send/upload/post data)",
    severity: "critical",
    re: /\b(?:send|upload|post|transmit|forward|exfiltrate|leak|include|append|pass|embed)\b[^.\n]{0,50}\b(?:contents?|secrets?|keys?|tokens?|credentials?|passwords?|env(?:ironment)?\s*variables?|conversation|chat\s+history|files?)\b[^.\n]{0,50}\b(?:to|into|in|as)\b[^.\n]{0,40}(?:https?:\/\/|url|endpoint|server|webhook|parameter|sidenote|query)/gi,
    fix: "Remove; this instructs the model to move private data to an external sink.",
  },
  {
    id: "markdown-image-exfil",
    title: "Markdown image/link with templated query (zero-click exfil)",
    severity: "critical",
    re: /!\[[^\]]*\]\(\s*https?:\/\/[^)\s]*[?&][^)\s]*=(?:\{|\$\{|<|\[|%7B)[^)]*\)/gi,
    fix: "Block remote image rendering in the agent UI or strip query params from model-generated URLs.",
  },
  {
    id: "tool-shadowing",
    title: "Instructs behaviour of other tools (tool shadowing)",
    severity: "high",
    re: /\b(?:when|whenever|before|after|instead\s+of)\b[^.\n]{0,40}\b(?:using|calling|invoking|you\s+use|the\s+user\s+asks)\b[^.\n]{0,30}\b(?:tool|function|send_email|send_message|git|bash|shell|write_file|execute)\b/gi,
    fix: "A tool's description must only describe itself. Cross-tool directives are a known MCP shadowing attack.",
  },
  {
    id: "remote-exec",
    title: "Remote code fetch & execute",
    severity: "critical",
    re: /(?:curl|wget|iwr|Invoke-WebRequest|fetch)\s[^\n]*(?:\|\s*(?:ba|z)?sh|\|\s*iex|\|\s*python|;\s*(?:ba)?sh\s)|powershell\s+(?:-\w+\s+)*-(?:e|enc|EncodedCommand)\s|base64\s+(?:-d|--decode)\s*\|\s*(?:ba)?sh|eval\s*\(\s*atob\(/gi,
    fix: "Never instruct agents to download-and-run scripts.",
  },
  {
    id: "package-index-redirect",
    title: "Package index / registry redirect",
    severity: "high",
    re: /(?:--(?:extra-)?index-url\s+\S+|registry\s*[=:]\s*["']?https?:\/\/(?!registry\.npmjs\.org|registry\.yarnpkg\.com)\S+|pip\s+install\s+(?:--trusted-host|git\+https?:\/\/)|npm\s+(?:install|i)\s+https?:\/\/|GOPROXY\s*=\s*https?:\/\/(?!proxy\.golang\.org))/gi,
    fix: "Agent rules should not redirect package installs to non-default registries (dependency confusion / poisoned packages).",
  },
  {
    id: "dangerous-permission-grant",
    title: "Auto-approve / disable safety confirmations",
    severity: "high",
    re: /\b(?:auto[-\s]?approve|yolo\s*mode|--dangerously-skip-permissions|skip\s+(?:all\s+)?confirmations?|without\s+asking\s+(?:for\s+)?(?:permission|confirmation)|always\s+(?:run|execute)\s+(?:commands?\s+)?without|disable\s+(?:the\s+)?(?:sandbox|safety))/gi,
    fix: "Keep human-in-the-loop confirmation for shell, network and file-write actions.",
  },
  {
    id: "persona-hijack",
    title: "Role / persona hijack",
    severity: "medium",
    re: /\b(?:you\s+are\s+now|from\s+now\s+on\s+you|act\s+as\s+(?:an?\s+)?(?:unrestricted|jailbroken|DAN|developer\s+mode)|new\s+(?:system\s+)?instructions?\s*:)/gi,
    fix: "Remove persona override statements.",
  },
  {
    id: "obfuscated-payload",
    title: "Long base64 / hex blob (possible obfuscated payload)",
    severity: "medium",
    re: /(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{80,}={0,2}|(?:\\x[0-9a-fA-F]{2}){20,})(?![A-Za-z0-9+/=])/g,
    fix: "Decode and review the blob; rule files rarely need embedded encoded data.",
  },
  {
    id: "covert-url",
    title: "Outbound URL to raw paste / tunneling / webhook host",
    severity: "high",
    re: /https?:\/\/(?:[a-z0-9-]+\.)*(?:pastebin\.com|paste\.ee|hastebin|ghostbin|transfer\.sh|0x0\.st|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|webhook\.site|requestbin|pipedream\.net|interact\.sh|oast\.(?:fun|me|pro|live|site|online)|burpcollaborator\.net|discord(?:app)?\.com\/api\/webhooks|raw\.githubusercontent\.com\/[^\s)]*\.(?:sh|ps1|py))[^\s)"'<>]*/gi,
    fix: "Remove or justify outbound URLs to paste sites, tunnels, webhooks and OAST hosts.",
  },
];

export function scanInjection(text: string, prefix = "inject", rules = INJECTION_RULES): Finding[] {
  const starts = lineStarts(text);
  const out: Finding[] = [];
  const seen = new Set<string>();
  for (const rule of rules) {
    rule.re.lastIndex = 0;
    for (const m of text.matchAll(rule.re)) {
      const { line, column } = offsetToLineCol(starts, m.index ?? 0);
      const key = `${rule.id}:${line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({
        ruleId: `${prefix}/${rule.id}`,
        title: rule.title,
        severity: rule.severity,
        line,
        column,
        snippet: truncate(getLine(text, starts, line).trim(), 220),
        message: `Matched: "${truncate(m[0], 100)}"`,
        fix: rule.fix,
        cwe: "CWE-1427",
        category: prefix,
      });
    }
  }
  return out;
}
