import assert from "node:assert/strict";
import { test } from "node:test";
import { detect } from "../src/index.ts";

test("triage detection", () => {
  const cases: Array<[string, string | undefined, string]> = [
    ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc", undefined, "jwt-studio"],
    ['{"mcpServers":{"x":{"command":"npx"}}}', undefined, "mcp-auditor"],
    ["diff --git a/x b/x\n@@ -1 +1 @@\n-a\n+b", undefined, "code-preflight"],
    ['{"lockfileVersion":3,"packages":{}}', undefined, "lockfile-scanner"],
    ["on:\n  push:\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps: []", undefined, "cicd-auditor"],
    ["FROM node:20\nRUN npm ci", undefined, "cicd-auditor"],
    ["Received: from a by b; Mon, 1 Jan 2024\nFrom: a@b.c\nSubject: hi", undefined, "eml-analyzer"],
    ["HTTP/1.1 200 OK\nServer: nginx", undefined, "headers-auditor"],
    ["default-src 'self'; script-src 'unsafe-inline'", undefined, "headers-auditor"],
    ["8.8.8.8\nevil.com\nd41d8cd98f00b204e9800998ecf8427e", undefined, "ioc-hub"],
    ["SGVsbG8gV29ybGQgZnJvbSBPcGVuSHVudA==", undefined, "encoder"],
    ["const x = 1;\nfunction a() { return x; }", undefined, "code-preflight"],
    ["anything", "CLAUDE.md", "agent-rules-scanner"],
    ["anything", "go.sum", "lockfile-scanner"],
    ['{"runs":[],"version":"2.1.0"}', "scan.sarif", "sarif-viewer"],
  ];
  for (const [input, name, tool] of cases) assert.equal(detect(input, name).tool, tool, `${name ?? input.slice(0, 30)}`);
});
