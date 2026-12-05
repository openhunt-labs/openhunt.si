import type { Finding, Severity } from "./types.ts";
import { getLine, lineStarts, offsetToLineCol, truncate } from "./util.ts";

interface LineRule {
  id: string;
  title: string;
  severity: Severity;
  re: RegExp;
  fix: string;
  cwe?: string;
  message?: (m: RegExpMatchArray) => string;
}

function runLineRules(text: string, rules: LineRule[], prefix: string): Finding[] {
  const starts = lineStarts(text);
  const out: Finding[] = [];
  for (const rule of rules) {
    rule.re.lastIndex = 0;
    for (const m of text.matchAll(rule.re)) {
      const { line, column } = offsetToLineCol(starts, m.index ?? 0);
      const lineText = getLine(text, starts, line);
      if (/^\s*#/.test(lineText) && !rule.id.includes("comment")) continue;
      out.push({
        ruleId: `${prefix}/${rule.id}`,
        title: rule.title,
        severity: rule.severity,
        line,
        column,
        snippet: truncate(lineText.trim(), 200),
        message: rule.message?.(m),
        fix: rule.fix,
        cwe: rule.cwe,
        category: prefix,
      });
    }
  }
  return out;
}

const FIRST_PARTY_OWNERS = new Set(["actions", "github"]);

export function scanGithubActions(yaml: string): Finding[] {
  const findings: Finding[] = [];
  const hasPRT = /^\s*pull_request_target\s*:|on:\s*\[?[^\n]*pull_request_target/m.test(yaml);
  const hasWorkflowRun = /^\s*workflow_run\s*:/m.test(yaml);
  const checksOutHead =
    /ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}|ref:\s*\$\{\{\s*github\.head_ref\s*\}\}|refs\/pull\/\$\{\{[^}]*\}\}\/(?:head|merge)/.test(yaml);

  findings.push(
    ...runLineRules(
      yaml,
      [
        {
          id: "script-injection",
          title: "Script injection via untrusted github.event context",
          severity: "critical",
          re: /\$\{\{\s*(?:github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)|comment\.body|review\.body|review_comment\.body|pages\.[^}]*page_name|commits\.[^}]*(?:message|author\.(?:email|name))|head_commit\.(?:message|author\.(?:email|name))|workflow_run\.(?:head_branch|head_commit\.message|display_title)|discussion\.(?:title|body))|github\.head_ref)\s*\}\}/g,
          fix: "Pass the value through an environment variable (env: TITLE: ${{ github.event.issue.title }}) and reference it as \"$TITLE\" in the script.",
          cwe: "CWE-94",
          message: (m) => `${m[0]} is attacker-controlled and expanded before the shell runs.`,
        },
        {
          id: "unpinned-action",
          title: "Third-party action not pinned to a full commit SHA",
          severity: "medium",
          re: /uses:\s*["']?([\w.-]+)\/([\w./-]+)@(?![0-9a-f]{40}\b)([\w./-]+)/g,
          fix: "Pin to a full 40-char commit SHA (e.g. uses: owner/action@<sha> # v4.1.0) and let Dependabot update it.",
          cwe: "CWE-829",
          message: (m) => `${m[1]}/${m[2]}@${m[3]} can be moved by the action owner (tag/branch).`,
        },
        {
          id: "write-all-permissions",
          title: "Over-privileged GITHUB_TOKEN (write-all)",
          severity: "high",
          re: /permissions:\s*write-all/g,
          fix: "Set top-level `permissions: contents: read` and grant write scopes per-job only where needed.",
          cwe: "CWE-250",
        },
        {
          id: "self-hosted-runner",
          title: "Self-hosted runner (risky on public repos)",
          severity: "low",
          re: /runs-on:\s*\[?[^\n]*self-hosted/g,
          fix: "Avoid self-hosted runners for workflows triggered by forks; use ephemeral, isolated runners.",
        },
        {
          id: "curl-pipe-shell",
          title: "Remote script piped to shell",
          severity: "medium",
          re: /(?:curl|wget)\s[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/g,
          fix: "Download, verify checksum/signature, then execute.",
          cwe: "CWE-494",
        },
        {
          id: "hardcoded-secret",
          title: "Hardcoded credential in workflow",
          severity: "high",
          re: /(?:password|token|secret|api[_-]?key)\s*:\s*["']?(?!\$\{\{)[A-Za-z0-9_\-/+=]{12,}["']?\s*$/gim,
          fix: "Store in GitHub Encrypted Secrets and reference via ${{ secrets.NAME }}.",
          cwe: "CWE-798",
        },
        {
          id: "secrets-inherit",
          title: "Reusable workflow inherits all secrets",
          severity: "low",
          re: /secrets:\s*inherit/g,
          fix: "Pass only the specific secrets the called workflow needs.",
        },
        {
          id: "persist-credentials",
          title: "actions/checkout persists credentials by default",
          severity: "info",
          re: /uses:\s*actions\/checkout@/g,
          fix: "Add `with: persist-credentials: false` unless later steps need to push.",
        },
        {
          id: "set-env-deprecated",
          title: "Deprecated ::set-env / ::add-path workflow commands",
          severity: "high",
          re: /::(?:set-env|add-path)\s/g,
          fix: "Use $GITHUB_ENV and $GITHUB_PATH files.",
        },
        {
          id: "untrusted-env-write",
          title: "Untrusted input written to GITHUB_ENV / GITHUB_OUTPUT",
          severity: "high",
          re: /\$\{\{\s*github\.(?:event|head_ref)[^}]*\}\}[^\n]*>>\s*["']?\$GITHUB_(?:ENV|OUTPUT|PATH)/g,
          fix: "Sanitize values before writing them to GITHUB_ENV; an attacker can inject newline-delimited variables (e.g. LD_PRELOAD).",
        },
      ],
      "gha",
    ).filter((f) => {
      if (f.ruleId !== "gha/unpinned-action") return true;
      const owner = /uses:\s*["']?([\w.-]+)\//.exec(f.snippet ?? "")?.[1] ?? "";
      if (FIRST_PARTY_OWNERS.has(owner)) {
        f.severity = "info";
        f.title = "First-party action pinned to tag (consider SHA pin)";
      }
      return true;
    }),
  );

  if (hasPRT) {
    const starts = lineStarts(yaml);
    const idx = yaml.search(/pull_request_target/);
    const { line } = offsetToLineCol(starts, idx);
    findings.push({
      ruleId: "gha/pull-request-target",
      title: checksOutHead
        ? "pull_request_target checks out untrusted PR code ('pwn request')"
        : "pull_request_target trigger runs with write token & secrets",
      severity: checksOutHead ? "critical" : "medium",
      line,
      snippet: getLine(yaml, starts, line).trim(),
      message: checksOutHead
        ? "Forked PR code is checked out and executed with access to secrets and a write-scoped GITHUB_TOKEN."
        : "This trigger runs in the base repo context. Never build/run code from the PR head in this workflow.",
      fix: "Use `pull_request` for building untrusted code. If you need pull_request_target (labels/comments), do not check out the PR head, or split into a pull_request + workflow_run pair with no secrets in the build step.",
      cwe: "CWE-829",
      category: "gha",
    });
  }
  if (hasWorkflowRun && /actions\/download-artifact|github\.event\.workflow_run/.test(yaml)) {
    findings.push({
      ruleId: "gha/workflow-run-artifact",
      title: "workflow_run consumes artifacts from an untrusted run",
      severity: "medium",
      message: "Artifacts from fork-triggered runs are attacker-controlled. Treat them as untrusted data.",
      fix: "Validate artifact contents strictly and never execute them; extract to a temp dir outside the workspace.",
      category: "gha",
    });
  }
  if (!/^\s*permissions\s*:/m.test(yaml)) {
    findings.push({
      ruleId: "gha/missing-permissions",
      title: "No explicit permissions block",
      severity: "low",
      message: "GITHUB_TOKEN falls back to the repository default, which may be read/write for all scopes.",
      fix: "Add a top-level `permissions: contents: read` and widen per job.",
      category: "gha",
    });
  }
  return findings;
}

export function scanDockerfile(text: string): Finding[] {
  const findings = runLineRules(
    text,
    [
      {
        id: "latest-tag",
        title: "Base image uses :latest or no tag",
        severity: "medium",
        re: /^\s*FROM\s+(?:--platform=\S+\s+)?(?!scratch\b)([^\s:@]+)(?::latest)?(?:\s+AS\s+\S+)?\s*$/gim,
        fix: "Pin to a specific version tag and ideally a digest (FROM node:22.11-alpine@sha256:…).",
        cwe: "CWE-1357",
      },
      {
        id: "unpinned-digest",
        title: "Base image not pinned by digest",
        severity: "info",
        re: /^\s*FROM\s+(?:--platform=\S+\s+)?(?!scratch\b)[^\s@]+:[^\s@]+(?:\s+AS\s+\S+)?\s*$/gim,
        fix: "Pin by digest for reproducible, tamper-resistant builds.",
      },
      {
        id: "secret-in-env",
        title: "Secret baked into image via ENV/ARG",
        severity: "high",
        re: /^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY)[A-Z0-9_]*(?:\s*=\s*|\s+)\S+/gim,
        fix: "Use BuildKit secrets (RUN --mount=type=secret,id=…) or inject at runtime. ENV/ARG values persist in image history.",
        cwe: "CWE-798",
      },
      {
        id: "curl-pipe-shell",
        title: "Remote script piped to shell",
        severity: "medium",
        re: /(?:curl|wget)\s[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/g,
        fix: "Download, verify checksum, then execute.",
        cwe: "CWE-494",
      },
      {
        id: "add-remote",
        title: "ADD with remote URL",
        severity: "low",
        re: /^\s*ADD\s+https?:\/\//gim,
        fix: "Use curl/wget with checksum verification, or ADD --checksum=sha256:….",
      },
      {
        id: "add-instead-of-copy",
        title: "ADD used for local files",
        severity: "info",
        re: /^\s*ADD\s+(?!https?:\/\/)(?!--checksum)\S+/gim,
        fix: "Prefer COPY; ADD auto-extracts archives which can be surprising.",
      },
      {
        id: "sudo",
        title: "sudo used in RUN",
        severity: "low",
        re: /^\s*RUN\s+.*\bsudo\b/gim,
        fix: "Build steps already run as root; drop sudo and switch to a non-root USER at the end.",
      },
      {
        id: "chmod-777",
        title: "World-writable permissions",
        severity: "medium",
        re: /chmod\s+(?:-R\s+)?(?:0?777|a\+w)/g,
        fix: "Grant the minimum permissions to a specific user/group.",
        cwe: "CWE-732",
      },
      {
        id: "ssh-port",
        title: "SSH port exposed",
        severity: "medium",
        re: /^\s*EXPOSE\s+(?:.*\s)?22(?:\/tcp)?\b/gim,
        fix: "Don't run SSH in containers; use docker exec / kubectl exec.",
      },
      {
        id: "apt-no-pin",
        title: "Package install without --no-install-recommends / cleanup",
        severity: "info",
        re: /apt-get\s+install(?![^\n]*--no-install-recommends)/g,
        fix: "Use apt-get install --no-install-recommends and rm -rf /var/lib/apt/lists/* to reduce attack surface.",
      },
      {
        id: "insecure-tls",
        title: "TLS verification disabled during build",
        severity: "high",
        re: /(?:curl\s[^\n]*(?:-k\b|--insecure)|wget\s[^\n]*--no-check-certificate|pip\s[^\n]*--trusted-host|npm\s+config\s+set\s+strict-ssl\s+false|GIT_SSL_NO_VERIFY)/g,
        fix: "Keep TLS verification on; add your corporate CA to the trust store instead.",
        cwe: "CWE-295",
      },
    ],
    "docker",
  );
  const users = [...text.matchAll(/^\s*USER\s+(\S+)/gim)].map((m) => m[1]);
  const lastUser = users.at(-1);
  if (!lastUser || /^(?:root|0)(?::|$)/.test(lastUser)) {
    findings.push({
      ruleId: "docker/root-user",
      title: lastUser ? "Container explicitly runs as root" : "No USER instruction: container runs as root",
      severity: "high",
      message: "A process compromise inside the container gets root, easing container escapes.",
      fix: "Create an unprivileged user and switch to it: RUN adduser -D app && USER app (or USER 10001).",
      cwe: "CWE-250",
      category: "docker",
    });
  }
  if (!/^\s*HEALTHCHECK\s/im.test(text)) {
    findings.push({
      ruleId: "docker/no-healthcheck",
      title: "No HEALTHCHECK defined",
      severity: "info",
      fix: "Add a HEALTHCHECK so orchestrators can detect hung containers.",
      category: "docker",
    });
  }
  return findings.filter(
    (f) => !(f.ruleId === "docker/unpinned-digest" && findings.some((g) => g.ruleId === "docker/latest-tag" && g.line === f.line)),
  );
}

export function detectCicdKind(text: string): "github-actions" | "dockerfile" | "unknown" {
  if (/^\s*FROM\s+\S+/im.test(text) && /^\s*(?:RUN|CMD|ENTRYPOINT|COPY|WORKDIR)\s/im.test(text)) return "dockerfile";
  if (/^\s*(?:on|jobs)\s*:/m.test(text) && /runs-on|uses:|steps:/.test(text)) return "github-actions";
  return "unknown";
}
