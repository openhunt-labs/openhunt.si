export type Cvss31Metric = "AV" | "AC" | "PR" | "UI" | "S" | "C" | "I" | "A";

export const CVSS31_METRICS: Array<{ key: Cvss31Metric; label: string; options: Array<{ v: string; label: string }> }> = [
  { key: "AV", label: "Attack Vector", options: [{ v: "N", label: "Network" }, { v: "A", label: "Adjacent" }, { v: "L", label: "Local" }, { v: "P", label: "Physical" }] },
  { key: "AC", label: "Attack Complexity", options: [{ v: "L", label: "Low" }, { v: "H", label: "High" }] },
  { key: "PR", label: "Privileges Required", options: [{ v: "N", label: "None" }, { v: "L", label: "Low" }, { v: "H", label: "High" }] },
  { key: "UI", label: "User Interaction", options: [{ v: "N", label: "None" }, { v: "R", label: "Required" }] },
  { key: "S", label: "Scope", options: [{ v: "U", label: "Unchanged" }, { v: "C", label: "Changed" }] },
  { key: "C", label: "Confidentiality", options: [{ v: "H", label: "High" }, { v: "L", label: "Low" }, { v: "N", label: "None" }] },
  { key: "I", label: "Integrity", options: [{ v: "H", label: "High" }, { v: "L", label: "Low" }, { v: "N", label: "None" }] },
  { key: "A", label: "Availability", options: [{ v: "H", label: "High" }, { v: "L", label: "Low" }, { v: "N", label: "None" }] },
];

export type Cvss31Vector = Record<Cvss31Metric, string>;

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

/** CVSS v3.1 "Roundup" per spec Appendix A (avoids floating-point drift). */
function roundup(x: number): number {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

export function cvss31Score(v: Cvss31Vector): { score: number; impact: number; exploitability: number; rating: string } {
  const changed = v.S === "C";
  const pr = v.PR === "N" ? 0.85 : v.PR === "L" ? (changed ? 0.68 : 0.62) : changed ? 0.5 : 0.27;
  const iss = 1 - (1 - W.CIA[v.C as "H"]) * (1 - W.CIA[v.I as "H"]) * (1 - W.CIA[v.A as "H"]);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability = 8.22 * W.AV[v.AV as "N"] * W.AC[v.AC as "L"] * pr * W.UI[v.UI as "N"];
  let score = 0;
  if (impact > 0) score = changed ? roundup(Math.min(1.08 * (impact + exploitability), 10)) : roundup(Math.min(impact + exploitability, 10));
  return { score, impact: +impact.toFixed(1), exploitability: +exploitability.toFixed(1), rating: rating(score) };
}

export function rating(score: number): string {
  if (score === 0) return "None";
  if (score < 4) return "Low";
  if (score < 7) return "Medium";
  if (score < 9) return "High";
  return "Critical";
}

export function cvss31VectorString(v: Cvss31Vector): string {
  return "CVSS:3.1/" + CVSS31_METRICS.map((m) => `${m.key}:${v[m.key]}`).join("/");
}

export function parseCvss31(s: string): Cvss31Vector | null {
  const m = /^CVSS:3\.[01]\/(.+)$/.exec(s.trim());
  if (!m) return null;
  const out: Partial<Cvss31Vector> = {};
  for (const part of m[1].split("/")) {
    const [k, val] = part.split(":");
    if (CVSS31_METRICS.some((x) => x.key === k)) out[k as Cvss31Metric] = val;
  }
  return CVSS31_METRICS.every((x) => out[x.key]) ? (out as Cvss31Vector) : null;
}

/** CVSS v4.0 base metrics: builder & parser. */
export const CVSS40_METRICS: Array<{ key: string; label: string; options: Array<{ v: string; label: string }> }> = [
  { key: "AV", label: "Attack Vector", options: [{ v: "N", label: "Network" }, { v: "A", label: "Adjacent" }, { v: "L", label: "Local" }, { v: "P", label: "Physical" }] },
  { key: "AC", label: "Attack Complexity", options: [{ v: "L", label: "Low" }, { v: "H", label: "High" }] },
  { key: "AT", label: "Attack Requirements", options: [{ v: "N", label: "None" }, { v: "P", label: "Present" }] },
  { key: "PR", label: "Privileges Required", options: [{ v: "N", label: "None" }, { v: "L", label: "Low" }, { v: "H", label: "High" }] },
  { key: "UI", label: "User Interaction", options: [{ v: "N", label: "None" }, { v: "P", label: "Passive" }, { v: "A", label: "Active" }] },
  { key: "VC", label: "Vulnerable System Confidentiality", options: [{ v: "H", label: "High" }, { v: "L", label: "Low" }, { v: "N", label: "None" }] },
  { key: "VI", label: "Vulnerable System Integrity", options: [{ v: "H", label: "High" }, { v: "L", label: "Low" }, { v: "N", label: "None" }] },
  { key: "VA", label: "Vulnerable System Availability", options: [{ v: "H", label: "High" }, { v: "L", label: "Low" }, { v: "N", label: "None" }] },
  { key: "SC", label: "Subsequent System Confidentiality", options: [{ v: "H", label: "High" }, { v: "L", label: "Low" }, { v: "N", label: "None" }] },
  { key: "SI", label: "Subsequent System Integrity", options: [{ v: "H", label: "High" }, { v: "L", label: "Low" }, { v: "N", label: "None" }] },
  { key: "SA", label: "Subsequent System Availability", options: [{ v: "H", label: "High" }, { v: "L", label: "Low" }, { v: "N", label: "None" }] },
];

export function cvss40VectorString(v: Record<string, string>): string {
  return "CVSS:4.0/" + CVSS40_METRICS.map((m) => `${m.key}:${v[m.key]}`).join("/");
}

export interface AdvisoryInput {
  title: string;
  package?: string;
  affected?: string;
  patched?: string;
  cwe?: string;
  cvssVector?: string;
  cvssScore?: number;
  description: string;
  impact?: string;
  poc?: string;
  remediation?: string;
  references?: string[];
  format: "github" | "hackerone" | "jira";
}

export function buildAdvisory(a: AdvisoryInput): string {
  const sev = a.cvssScore !== undefined ? `${rating(a.cvssScore)} (${a.cvssScore.toFixed(1)})` : "TBD";
  if (a.format === "jira") {
    return [
      `h2. ${a.title}`,
      `*Severity:* ${sev}${a.cvssVector ? `: {{${a.cvssVector}}}` : ""}`,
      a.cwe ? `*Weakness:* ${a.cwe}` : "",
      a.package ? `*Component:* ${a.package} ${a.affected ?? ""}` : "",
      `h3. Description\n${a.description}`,
      a.impact ? `h3. Impact\n${a.impact}` : "",
      a.poc ? `h3. Steps to reproduce\n{code}\n${a.poc}\n{code}` : "",
      a.remediation ? `h3. Remediation\n${a.remediation}` : "",
      a.references?.length ? `h3. References\n${a.references.map((r) => `* ${r}`).join("\n")}` : "",
    ].filter(Boolean).join("\n\n");
  }
  if (a.format === "hackerone") {
    return [
      `## Summary\n${a.description}`,
      `**Severity:** ${sev}${a.cvssVector ? `  \n**CVSS:** \`${a.cvssVector}\`` : ""}${a.cwe ? `  \n**Weakness:** ${a.cwe}` : ""}`,
      a.poc ? `## Steps To Reproduce\n\`\`\`\n${a.poc}\n\`\`\`` : "## Steps To Reproduce\n1. ",
      a.impact ? `## Impact\n${a.impact}` : "",
      a.remediation ? `## Suggested Fix\n${a.remediation}` : "",
      a.references?.length ? `## Supporting Material/References\n${a.references.map((r) => `- ${r}`).join("\n")}` : "",
    ].filter(Boolean).join("\n\n");
  }
  return [
    `### Summary\n${a.description}`,
    a.package ? `### Affected\n| Package | Affected versions | Patched versions |\n|---|---|---|\n| ${a.package} | ${a.affected ?? "?"} | ${a.patched ?? "None"} |` : "",
    a.poc ? `### Proof of Concept\n\`\`\`\n${a.poc}\n\`\`\`` : "",
    `### Impact\n${a.impact ?? "_Describe who is impacted and how._"}`,
    a.remediation ? `### Remediation\n${a.remediation}` : "",
    `### Severity\n${sev}${a.cvssVector ? `\n\n\`${a.cvssVector}\`` : ""}${a.cwe ? `\n\n**CWE:** ${a.cwe}` : ""}`,
    a.references?.length ? `### References\n${a.references.map((r) => `- ${r}`).join("\n")}` : "",
  ].filter(Boolean).join("\n\n");
}
