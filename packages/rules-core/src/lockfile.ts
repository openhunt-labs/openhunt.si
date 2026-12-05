export type Ecosystem = "npm" | "PyPI" | "Go" | "crates.io" | "RubyGems" | "Packagist" | "Maven" | "NuGet";

export interface Dependency {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  dev?: boolean;
}

export type LockfileKind =
  | "package-lock.json"
  | "pnpm-lock.yaml"
  | "yarn.lock"
  | "requirements.txt"
  | "poetry.lock"
  | "Pipfile.lock"
  | "uv.lock"
  | "go.sum"
  | "Cargo.lock"
  | "Gemfile.lock"
  | "composer.lock"
  | "package.json";

export function detectLockfile(text: string, filename?: string): LockfileKind | null {
  const base = filename?.split("/").pop()?.toLowerCase();
  const byName: Record<string, LockfileKind> = {
    "package-lock.json": "package-lock.json",
    "npm-shrinkwrap.json": "package-lock.json",
    "pnpm-lock.yaml": "pnpm-lock.yaml",
    "yarn.lock": "yarn.lock",
    "poetry.lock": "poetry.lock",
    "pipfile.lock": "Pipfile.lock",
    "uv.lock": "uv.lock",
    "go.sum": "go.sum",
    "cargo.lock": "Cargo.lock",
    "gemfile.lock": "Gemfile.lock",
    "composer.lock": "composer.lock",
    "package.json": "package.json",
  };
  if (base && byName[base]) return byName[base];
  if (base && /requirements.*\.txt$/.test(base)) return "requirements.txt";
  const t = text.trimStart();
  if (/"lockfileVersion"\s*:/.test(t) && /"(?:packages|dependencies)"\s*:/.test(t)) return "package-lock.json";
  if (/^lockfileVersion:\s*['"]?\d/m.test(t)) return "pnpm-lock.yaml";
  if (/^# yarn lockfile v1|^__metadata:\s*$/m.test(t)) return "yarn.lock";
  if (/"_meta"\s*:\s*\{[\s\S]*"pipfile-spec"/.test(t)) return "Pipfile.lock";
  if (/"packages"\s*:\s*\[[\s\S]*"dist"\s*:/.test(t) && /"content-hash"/.test(t)) return "composer.lock";
  if (/^\[\[package\]\]\s*$/m.test(t)) {
    if (/^source\s*=\s*"registry\+https:\/\/github\.com\/rust-lang/m.test(t) || /^checksum\s*=\s*"[a-f0-9]{64}"/m.test(t)) return "Cargo.lock";
    if (/^\[package\.source\]|^source\s*=\s*\{\s*registry\s*=/m.test(t) && /^requires-python/m.test(t)) return "uv.lock";
    return "poetry.lock";
  }
  if (/^\S+\s+v\d+\.\d+\.\d+\S*(?:\/go\.mod)?\s+h1:/m.test(t)) return "go.sum";
  if (/^GEM\s*$/m.test(t) && /^\s+specs:\s*$/m.test(t)) return "Gemfile.lock";
  if (/"(?:dependencies|devDependencies)"\s*:\s*\{/.test(t) && /"name"\s*:/.test(t)) return "package.json";
  if (/^[A-Za-z0-9_.\-\[\]]+\s*(?:==|>=|~=|<=)\s*[\w.*+!-]+/m.test(t)) return "requirements.txt";
  return null;
}

function parsePackageLock(text: string): Dependency[] {
  const data = JSON.parse(text);
  const out: Dependency[] = [];
  if (data.packages) {
    for (const [path, info] of Object.entries<Record<string, unknown>>(data.packages)) {
      if (!path || info.link) continue;
      const name = (info.name as string) ?? path.split("node_modules/").pop()!;
      if (info.version) out.push({ ecosystem: "npm", name, version: String(info.version), dev: !!info.dev });
    }
  } else if (data.dependencies) {
    const walk = (deps: Record<string, Record<string, unknown>>) => {
      for (const [name, info] of Object.entries(deps)) {
        if (info.version && !String(info.version).startsWith("file:")) out.push({ ecosystem: "npm", name, version: String(info.version), dev: !!info.dev });
        if (info.dependencies) walk(info.dependencies as Record<string, Record<string, unknown>>);
      }
    };
    walk(data.dependencies);
  }
  return out;
}

function parsePnpmLock(text: string): Dependency[] {
  const out: Dependency[] = [];
  const section = /^packages:\s*$([\s\S]*?)(?=^\S|(?![\s\S]))/m.exec(text)?.[1] ?? text;
  for (const m of section.matchAll(/^ {2}['"]?\/?((?:@[^/\s]+\/)?[^@/\s'"(]+)[@/]([0-9][^:'"(\s]*)(?:\([^)]*\))*['"]?:\s*$/gm)) {
    out.push({ ecosystem: "npm", name: m[1], version: m[2] });
  }
  return out;
}

function parseYarnLock(text: string): Dependency[] {
  const out: Dependency[] = [];
  const blocks = text.split(/\n(?=\S)/);
  for (const b of blocks) {
    const header = b.split("\n")[0];
    if (header.startsWith("#") || header.startsWith("__metadata")) continue;
    const nameMatch = /^"?((?:@[^@/"]+\/)?[^@"]+)@/.exec(header);
    const ver = /^\s+version:?\s+"?([^"\s]+)"?/m.exec(b)?.[1];
    if (nameMatch && ver && !/@(?:workspace|link|portal|patch):/.test(header)) out.push({ ecosystem: "npm", name: nameMatch[1], version: ver });
  }
  return out;
}

function parseRequirements(text: string): Dependency[] {
  const out: Dependency[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.split("#")[0].trim();
    if (!line || line.startsWith("-")) continue;
    const m = /^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9_.+!-]+)/.exec(line);
    if (m) out.push({ ecosystem: "PyPI", name: m[1].toLowerCase(), version: m[2] });
  }
  return out;
}

function parseTomlPackages(text: string, eco: Ecosystem): Dependency[] {
  const out: Dependency[] = [];
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = /^name\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    const cat = /^category\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    if (/^source\s*=\s*\{\s*(?:editable|virtual|path)\s*=/m.test(block)) continue;
    if (name && version) out.push({ ecosystem: eco, name: eco === "PyPI" ? name.toLowerCase() : name, version, dev: cat === "dev" });
  }
  return out;
}

function parsePipfileLock(text: string): Dependency[] {
  const data = JSON.parse(text);
  const out: Dependency[] = [];
  for (const [section, dev] of [["default", false], ["develop", true]] as const) {
    for (const [name, info] of Object.entries<Record<string, string>>(data[section] ?? {})) {
      const v = info.version?.replace(/^==/, "");
      if (v) out.push({ ecosystem: "PyPI", name: name.toLowerCase(), version: v, dev });
    }
  }
  return out;
}

function parseGoSum(text: string): Dependency[] {
  const seen = new Map<string, Dependency>();
  for (const m of text.matchAll(/^(\S+)\s+(v[^\s/]+)(?:\/go\.mod)?\s+h1:/gm)) {
    const key = `${m[1]}@${m[2]}`;
    if (!seen.has(key)) seen.set(key, { ecosystem: "Go", name: m[1], version: m[2] });
  }
  return [...seen.values()];
}

function parseGemfileLock(text: string): Dependency[] {
  const out: Dependency[] = [];
  const specs = /^GEM[\s\S]*?^\s+specs:\s*$([\s\S]*?)(?=^\S)/m.exec(text + "\nEND")?.[1] ?? "";
  for (const m of specs.matchAll(/^ {4}([A-Za-z0-9_.-]+) \(([^)]+)\)\s*$/gm)) out.push({ ecosystem: "RubyGems", name: m[1], version: m[2].split("-")[0] });
  return out;
}

function parseComposerLock(text: string): Dependency[] {
  const data = JSON.parse(text);
  const out: Dependency[] = [];
  for (const [key, dev] of [["packages", false], ["packages-dev", true]] as const) {
    for (const p of data[key] ?? []) out.push({ ecosystem: "Packagist", name: p.name, version: String(p.version).replace(/^v/, ""), dev });
  }
  return out;
}

function parsePackageJson(text: string): Dependency[] {
  const data = JSON.parse(text);
  const out: Dependency[] = [];
  for (const [key, dev] of [["dependencies", false], ["devDependencies", true], ["optionalDependencies", false]] as const) {
    for (const [name, range] of Object.entries<string>(data[key] ?? {})) {
      const v = /(\d+\.\d+\.\d+[\w.+-]*)/.exec(range)?.[1];
      if (v) out.push({ ecosystem: "npm", name, version: v, dev });
    }
  }
  return out;
}

export function parseLockfile(text: string, filename?: string): { kind: LockfileKind | null; deps: Dependency[] } {
  const kind = detectLockfile(text, filename);
  let deps: Dependency[] = [];
  switch (kind) {
    case "package-lock.json": deps = parsePackageLock(text); break;
    case "pnpm-lock.yaml": deps = parsePnpmLock(text); break;
    case "yarn.lock": deps = parseYarnLock(text); break;
    case "requirements.txt": deps = parseRequirements(text); break;
    case "poetry.lock":
    case "uv.lock": deps = parseTomlPackages(text, "PyPI"); break;
    case "Pipfile.lock": deps = parsePipfileLock(text); break;
    case "Cargo.lock": deps = parseTomlPackages(text, "crates.io"); break;
    case "go.sum": deps = parseGoSum(text); break;
    case "Gemfile.lock": deps = parseGemfileLock(text); break;
    case "composer.lock": deps = parseComposerLock(text); break;
    case "package.json": deps = parsePackageJson(text); break;
  }
  const seen = new Set<string>();
  deps = deps.filter((d) => {
    const k = `${d.ecosystem}:${d.name}@${d.version}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  return { kind, deps };
}

export function purl(d: Dependency): string {
  const enc = (s: string) => encodeURIComponent(s).replace(/%2F/g, "/");
  switch (d.ecosystem) {
    case "npm": {
      const [scope, name] = d.name.startsWith("@") ? d.name.split("/") : [null, d.name];
      return `pkg:npm/${scope ? enc(scope) + "/" : ""}${enc(name)}@${enc(d.version)}`;
    }
    case "PyPI": return `pkg:pypi/${enc(d.name.replace(/_/g, "-"))}@${enc(d.version)}`;
    case "Go": return `pkg:golang/${enc(d.name)}@${enc(d.version)}`;
    case "crates.io": return `pkg:cargo/${enc(d.name)}@${enc(d.version)}`;
    case "RubyGems": return `pkg:gem/${enc(d.name)}@${enc(d.version)}`;
    case "Packagist": return `pkg:composer/${enc(d.name)}@${enc(d.version)}`;
    case "Maven": return `pkg:maven/${enc(d.name.replace(":", "/"))}@${enc(d.version)}`;
    case "NuGet": return `pkg:nuget/${enc(d.name)}@${enc(d.version)}`;
  }
}

export interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: Array<{ type: string; score: string }>;
  database_specific?: { severity?: string };
  affected?: Array<{ package?: { name: string; ecosystem: string }; ranges?: Array<{ events: Array<Record<string, string>> }> }>;
  references?: Array<{ type: string; url: string }>;
}

export interface DepVulns {
  dep: Dependency;
  vulns: OsvVuln[];
}

/** Sends only {ecosystem, name, version} tuples to api.osv.dev: never file contents. */
export async function queryOsv(deps: Dependency[], onProgress?: (done: number, total: number) => void): Promise<DepVulns[]> {
  const results: DepVulns[] = [];
  const idsByDep = new Map<number, string[]>();
  const BATCH = 500;
  for (let i = 0; i < deps.length; i += BATCH) {
    const chunk = deps.slice(i, i + BATCH);
    const res = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ queries: chunk.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version })) }),
    });
    if (!res.ok) throw new Error(`OSV returned HTTP ${res.status}`);
    const data = (await res.json()) as { results: Array<{ vulns?: Array<{ id: string }> }> };
    data.results.forEach((r, j) => {
      if (r.vulns?.length) idsByDep.set(i + j, r.vulns.map((v) => v.id));
    });
    onProgress?.(Math.min(i + BATCH, deps.length), deps.length);
  }
  const uniqueIds = [...new Set([...idsByDep.values()].flat())];
  const details = new Map<string, OsvVuln>();
  const CONC = 8;
  for (let i = 0; i < uniqueIds.length; i += CONC) {
    await Promise.all(
      uniqueIds.slice(i, i + CONC).map(async (id) => {
        try {
          const r = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`);
          if (r.ok) details.set(id, await r.json());
          else details.set(id, { id });
        } catch {
          details.set(id, { id });
        }
      }),
    );
  }
  for (const [idx, ids] of idsByDep) results.push({ dep: deps[idx], vulns: ids.map((id) => details.get(id) ?? { id }) });
  return results;
}

export function osvSeverity(v: OsvVuln): "critical" | "high" | "medium" | "low" | "info" {
  const ds = v.database_specific?.severity?.toLowerCase();
  if (ds === "critical" || ds === "high" || ds === "low") return ds;
  if (ds === "moderate" || ds === "medium") return "medium";
  const cvss = v.severity?.find((s) => s.type.startsWith("CVSS"))?.score;
  if (cvss) {
    const num = Number(cvss);
    if (!isNaN(num)) return num >= 9 ? "critical" : num >= 7 ? "high" : num >= 4 ? "medium" : "low";
  }
  return "medium";
}

export function fixedVersions(v: OsvVuln, dep: Dependency): string[] {
  const out = new Set<string>();
  for (const a of v.affected ?? []) {
    if (a.package && a.package.name.toLowerCase() !== dep.name.toLowerCase()) continue;
    for (const r of a.ranges ?? []) for (const e of r.events) if (e.fixed) out.add(e.fixed);
  }
  return [...out];
}

export function toCycloneDx(deps: Dependency[], vulns: DepVulns[] = [], appName = "openhunt-scan"): string {
  const components = deps.map((d) => ({
    type: "library",
    "bom-ref": purl(d),
    name: d.name,
    version: d.version,
    purl: purl(d),
    scope: d.dev ? "optional" : "required",
  }));
  const vulnerabilities = vulns.flatMap(({ dep, vulns }) =>
    vulns.map((v) => ({
      id: v.id,
      source: { name: "OSV", url: `https://osv.dev/vulnerability/${v.id}` },
      description: v.summary,
      ratings: [{ severity: osvSeverity(v) }],
      affects: [{ ref: purl(dep) }],
    })),
  );
  return JSON.stringify(
    {
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      serialNumber: `urn:uuid:${crypto.randomUUID()}`,
      version: 1,
      metadata: { timestamp: new Date().toISOString(), tools: [{ vendor: "OpenHunt", name: "openhunt.si Lockfile Scanner" }], component: { type: "application", name: appName } },
      components,
      ...(vulnerabilities.length ? { vulnerabilities } : {}),
    },
    null,
    2,
  );
}

export function toSpdx(deps: Dependency[], appName = "openhunt-scan"): string {
  const pkgs = deps.map((d, i) => ({
    SPDXID: `SPDXRef-Package-${i + 1}`,
    name: d.name,
    versionInfo: d.version,
    downloadLocation: "NOASSERTION",
    filesAnalyzed: false,
    licenseConcluded: "NOASSERTION",
    licenseDeclared: "NOASSERTION",
    copyrightText: "NOASSERTION",
    externalRefs: [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: purl(d) }],
  }));
  return JSON.stringify(
    {
      spdxVersion: "SPDX-2.3",
      dataLicense: "CC0-1.0",
      SPDXID: "SPDXRef-DOCUMENT",
      name: appName,
      documentNamespace: `https://openhunt.si/spdx/${crypto.randomUUID()}`,
      creationInfo: { created: new Date().toISOString(), creators: ["Tool: openhunt.si"] },
      packages: pkgs,
      relationships: pkgs.map((p) => ({ spdxElementId: "SPDXRef-DOCUMENT", relationshipType: "DESCRIBES", relatedSpdxElement: p.SPDXID })),
    },
    null,
    2,
  );
}
