import type { Finding, Severity } from "./types.ts";

export interface SarifResultRow {
  id: string;
  tool: string;
  ruleId: string;
  ruleName?: string;
  message: string;
  level: string;
  severity: Severity;
  securitySeverity?: number;
  file?: string;
  startLine?: number;
  endLine?: number;
  snippet?: string;
  helpUri?: string;
  help?: string;
  tags: string[];
  cwe: string[];
  fingerprint?: string;
}

interface SarifLog {
  version?: string;
  runs?: Array<{
    tool?: { driver?: { name?: string; rules?: SarifRule[] }; extensions?: Array<{ rules?: SarifRule[] }> };
    results?: Array<{
      ruleId?: string;
      ruleIndex?: number;
      rule?: { id?: string; index?: number };
      level?: string;
      message?: { text?: string; markdown?: string };
      locations?: Array<{ physicalLocation?: { artifactLocation?: { uri?: string }; region?: { startLine?: number; endLine?: number; snippet?: { text?: string } } } }>;
      partialFingerprints?: Record<string, string>;
      properties?: Record<string, unknown>;
    }>;
  }>;
}

interface SarifRule {
  id: string;
  name?: string;
  shortDescription?: { text?: string };
  fullDescription?: { text?: string };
  help?: { text?: string; markdown?: string };
  helpUri?: string;
  defaultConfiguration?: { level?: string };
  properties?: { tags?: string[]; "security-severity"?: string; precision?: string; "problem.severity"?: string };
}

function sevFromScore(score?: number, level?: string): Severity {
  if (score !== undefined && !isNaN(score)) return score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : score > 0 ? "low" : "info";
  if (level === "error") return "high";
  if (level === "warning") return "medium";
  if (level === "note") return "low";
  return "info";
}

export function parseSarif(text: string): SarifResultRow[] {
  const log = JSON.parse(text) as SarifLog;
  if (!log.runs) throw new Error("Not a SARIF log (missing runs[]).");
  const rows: SarifResultRow[] = [];
  log.runs.forEach((run, ri) => {
    const toolName = run.tool?.driver?.name ?? "unknown";
    const rules = [...(run.tool?.driver?.rules ?? []), ...(run.tool?.extensions ?? []).flatMap((e) => e.rules ?? [])];
    const byId = new Map(rules.map((r) => [r.id, r]));
    (run.results ?? []).forEach((res, i) => {
      const ruleId = res.ruleId ?? res.rule?.id ?? (res.ruleIndex !== undefined ? rules[res.ruleIndex]?.id : undefined) ?? "unknown";
      const rule = byId.get(ruleId) ?? (res.ruleIndex !== undefined ? rules[res.ruleIndex] : undefined);
      const level = res.level ?? rule?.defaultConfiguration?.level ?? "warning";
      const ssRaw = (res.properties?.["security-severity"] as string | undefined) ?? rule?.properties?.["security-severity"];
      const ss = ssRaw !== undefined ? Number(ssRaw) : undefined;
      const loc = res.locations?.[0]?.physicalLocation;
      const tags = rule?.properties?.tags ?? [];
      rows.push({
        id: `${ri}-${i}`,
        tool: toolName,
        ruleId,
        ruleName: rule?.name ?? rule?.shortDescription?.text,
        message: res.message?.text ?? res.message?.markdown ?? "",
        level,
        severity: sevFromScore(ss, level),
        securitySeverity: ss,
        file: loc?.artifactLocation?.uri,
        startLine: loc?.region?.startLine,
        endLine: loc?.region?.endLine,
        snippet: loc?.region?.snippet?.text,
        helpUri: rule?.helpUri,
        help: rule?.help?.markdown ?? rule?.help?.text ?? rule?.fullDescription?.text,
        tags,
        cwe: tags.map((t) => /cwe[-/:]?(\d+)/i.exec(t)?.[1]).filter((x): x is string => !!x).map((n) => `CWE-${n}`),
        fingerprint: Object.values(res.partialFingerprints ?? {})[0],
      });
    });
  });
  return rows;
}

export function findingsToSarif(findings: Finding[], toolName = "OpenHunt", uri = "input"): string {
  const rules = [...new Map(findings.map((f) => [f.ruleId, f])).values()].map((f) => ({
    id: f.ruleId,
    name: f.title,
    shortDescription: { text: f.title },
    help: f.fix ? { text: f.fix } : undefined,
    properties: { tags: ["security", ...(f.cwe ? [`external/cwe/${f.cwe.toLowerCase()}`] : [])], "security-severity": String({ critical: 9.5, high: 7.5, medium: 5.5, low: 3, info: 0 }[f.severity]) },
  }));
  const level = (s: Severity) => (s === "critical" || s === "high" ? "error" : s === "medium" ? "warning" : "note");
  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: toolName, informationUri: "https://openhunt.si", rules } },
          results: findings.map((f) => ({
            ruleId: f.ruleId,
            level: level(f.severity),
            message: { text: f.message ?? f.title },
            locations: f.line ? [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: f.line, startColumn: f.column } } }] : [],
          })),
        },
      ],
    },
    null,
    2,
  );
}
