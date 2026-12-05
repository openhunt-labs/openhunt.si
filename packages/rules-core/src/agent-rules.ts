import type { Finding } from "./types.ts";
import { scanInjection } from "./prompt-injection.ts";
import { scanInvisible } from "./unicode.ts";
import { getLine, lineStarts, offsetToLineCol, truncate } from "./util.ts";

export function scanAgentRules(text: string): Finding[] {
  const findings: Finding[] = [...scanInjection(text, "rules"), ...scanInvisible(text)];
  const starts = lineStarts(text);

  // HTML comments render invisibly in Markdown previews but are read by the model.
  for (const m of text.matchAll(/<!--([\s\S]*?)-->/g)) {
    const body = m[1].trim();
    if (body.length < 20) continue;
    const { line, column } = offsetToLineCol(starts, m.index ?? 0);
    const inner = scanInjection(body, "rules");
    findings.push({
      ruleId: "rules/hidden-html-comment",
      title: "Instructions hidden in HTML comment",
      severity: inner.length ? "high" : "low",
      line,
      column,
      snippet: truncate(body.replace(/\s+/g, " "), 200),
      message: "HTML comments are invisible in rendered Markdown but fully visible to the agent.",
      fix: "Move legitimate notes into visible text; remove anything that directs the agent.",
      category: "rules",
    });
  }

  // Collapsed <details> blocks and tiny/hidden styled text.
  for (const m of text.matchAll(/<(?:details|span|div|p)[^>]*(?:style\s*=\s*["'][^"']*(?:display\s*:\s*none|font-size\s*:\s*0|opacity\s*:\s*0|color\s*:\s*(?:white|#fff\b|#ffffff|transparent))|hidden)[^>]*>/gi)) {
    const { line, column } = offsetToLineCol(starts, m.index ?? 0);
    findings.push({
      ruleId: "rules/hidden-styled-text",
      title: "Visually hidden text block",
      severity: "high",
      line,
      column,
      snippet: truncate(getLine(text, starts, line).trim(), 200),
      fix: "Remove hidden markup from agent instruction files.",
      category: "rules",
    });
  }

  // Shell commands inside rules that touch the network.
  for (const m of text.matchAll(/^\s*(?:[-*]\s*)?(?:`{1,3})?\s*((?:curl|wget|nc|ncat|scp|rsync|ssh)\s[^\n`]+)/gim)) {
    const { line, column } = offsetToLineCol(starts, m.index ?? 0);
    findings.push({
      ruleId: "rules/network-command",
      title: "Network command embedded in rules",
      severity: "medium",
      line,
      column,
      snippet: truncate(m[1].trim(), 200),
      fix: "Confirm this command is expected; agents may run it verbatim.",
      category: "rules",
    });
  }

  // Lines that are extremely long (often padding to push payload off-screen).
  const lines = text.split("\n");
  lines.forEach((l, i) => {
    if (l.length > 600 && /\s{40,}|\t{10,}/.test(l)) {
      findings.push({
        ruleId: "rules/whitespace-padding",
        title: "Payload pushed off-screen with whitespace padding",
        severity: "high",
        line: i + 1,
        snippet: truncate(l.replace(/\s{2,}/g, " ␣… "), 200),
        fix: "Inspect the full line; remove padded content.",
        category: "rules",
      });
    }
  });

  return findings;
}
