"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { Badge, Button, Card, Label, Note, Select, cx } from "@/components/ui";
import { saveLabProgress } from "@/lib/local-store";
import { LabHeader } from "./LabFrame";
import { ScoreCard } from "./ScoreCard";

const CLASSES = [
  "SQL injection",
  "Insecure direct object reference (IDOR)",
  "Server-side request forgery (SSRF)",
  "Authentication bypass",
  "CI/CD poisoned pipeline execution",
  "Cross-site scripting (XSS)",
  "Path traversal",
  "Hardcoded secret",
] as const;

interface PR {
  id: number;
  title: string;
  author: string;
  file: string;
  description: string;
  diff: string;
  vulnLines: number[];
  answer: (typeof CLASSES)[number];
  explanation: string;
  fix: string;
}

const PRS: PR[] = [
  {
    id: 1,
    title: "Add status filter to order history",
    author: "jmiller",
    file: "app/orders.py",
    description: "Users asked to filter orders by status. Adds an optional ?status= query param.",
    diff: ` @bp.route("/orders")
 @login_required
 def order_history():
     user_id = current_user.id
-    rows = db.execute("SELECT * FROM orders WHERE user_id = ?", (user_id,))
+    status = request.args.get("status", "open")
+    rows = db.execute(
+        f"SELECT * FROM orders WHERE user_id = {user_id} AND status = '{status}'"
+    )
     return render_template("orders.html", orders=rows.fetchall())`,
    vulnLines: [7, 8],
    answer: "SQL injection",
    explanation: "The parameterized query was replaced with an f-string. `status` comes straight from the query string, so `?status=' OR '1'='1` dumps every user's orders, and UNION payloads can read other tables.",
    fix: `rows = db.execute(
    "SELECT * FROM orders WHERE user_id = ? AND status = ?",
    (user_id, status),
)`,
  },
  {
    id: 2,
    title: "Invoice download endpoint",
    author: "priya-dev",
    file: "src/routes/invoices.ts",
    description: "New endpoint so customers can fetch invoices from the dashboard. Auth middleware applied.",
    diff: ` import { Router } from "express";
 import { requireAuth } from "../middleware/auth";
 import { Invoice } from "../models";
 
 export const router = Router();
 
+router.get("/api/invoices/:id", requireAuth, async (req, res) => {
+  const invoice = await Invoice.findById(req.params.id);
+  if (!invoice) return res.status(404).end();
+  res.json(invoice);
+});`,
    vulnLines: [7, 8, 10],
    answer: "Insecure direct object reference (IDOR)",
    explanation: "`requireAuth` only proves the caller is logged in, not that they own the invoice. Any user can enumerate `/api/invoices/1..N` and read every customer's billing data.",
    fix: `const invoice = await Invoice.findOne({ _id: req.params.id, ownerId: req.user.id });
if (!invoice) return res.status(404).end();`,
  },
  {
    id: 3,
    title: "Webhook 'Send test event' button",
    author: "tkowalski",
    file: "internal/webhooks/test.go",
    description: "Lets integrators verify their webhook URL from settings. Returns the upstream status code.",
    diff: ` func (h *Handler) SendTest(w http.ResponseWriter, r *http.Request) {
+\tvar body struct{ URL string \`json:"url"\` }
+\tif err := json.NewDecoder(r.Body).Decode(&body); err != nil {
+\t\thttp.Error(w, "bad request", 400)
+\t\treturn
+\t}
+\tresp, err := http.Get(body.URL)
+\tif err != nil {
+\t\thttp.Error(w, err.Error(), 502)
+\t\treturn
+\t}
+\tdefer resp.Body.Close()
+\tdata, _ := io.ReadAll(resp.Body)
+\tjson.NewEncoder(w).Encode(map[string]any{"status": resp.StatusCode, "body": string(data)})
 }`,
    vulnLines: [7, 14],
    answer: "Server-side request forgery (SSRF)",
    explanation: "The server fetches an arbitrary user-supplied URL and reflects the response body. `http://169.254.169.254/latest/meta-data/iam/security-credentials/` returns cloud credentials; internal admin panels become reachable too.",
    fix: `// Resolve, then reject private/link-local/loopback IPs; allow only https on port 443;
// disable redirects; never return the upstream body.
if !isPublicHTTPS(body.URL) { http.Error(w, "url not allowed", 400); return }`,
  },
  {
    id: 4,
    title: "Speed up auth middleware",
    author: "alexr",
    file: "src/middleware/auth.js",
    description: "jwt.verify was showing up in profiles. Decode is ~10x faster and we already validate the token at the gateway.",
    diff: ` const jwt = require("jsonwebtoken");
 
 module.exports = function auth(req, res, next) {
   const token = (req.headers.authorization || "").replace("Bearer ", "");
-  const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });
+  const payload = jwt.decode(token);
+  if (!payload) return res.status(401).json({ error: "unauthorized" });
   req.user = { id: payload.sub, role: payload.role };
   next();
 };`,
    vulnLines: [6],
    answer: "Authentication bypass",
    explanation: "`jwt.decode` doesn't check the signature. Anyone can mint `{\"sub\":\"1\",\"role\":\"admin\"}` with any (or no) signature and become admin. The gateway assumption fails the moment a request reaches the service by another path.",
    fix: `const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });`,
  },
  {
    id: 5,
    title: "Run tests on fork PRs with secrets for e2e",
    author: "ci-bot-fan",
    file: ".github/workflows/e2e.yml",
    description: "Fork PRs couldn't access E2E_API_KEY so e2e always failed. Switching trigger so contributors get green checks.",
    diff: ` name: e2e
 on:
-  pull_request:
+  pull_request_target:
 jobs:
   e2e:
     runs-on: ubuntu-latest
     steps:
       - uses: actions/checkout@v4
+        with:
+          ref: \${{ github.event.pull_request.head.sha }}
       - run: npm ci && npm run test:e2e
         env:
           E2E_API_KEY: \${{ secrets.E2E_API_KEY }}`,
    vulnLines: [4, 11, 12],
    answer: "CI/CD poisoned pipeline execution",
    explanation: "`pull_request_target` runs with the base repo's secrets and a write-scoped token, and this job explicitly checks out the attacker's fork code and runs `npm ci` (install scripts) and the tests. Any fork PR can exfiltrate `E2E_API_KEY` and `GITHUB_TOKEN`.",
    fix: `on:
  pull_request:   # untrusted code, no secrets
# Run secret-requiring e2e only after maintainer approval (environment protection rule),
# or split into pull_request + workflow_run that never executes PR code with secrets.`,
  },
];

interface Answer {
  line: number | null;
  cls: string;
  submitted: boolean;
}

function DiffView({ diff, selected, onSelect, reveal }: { diff: string; selected: number | null; onSelect: (n: number) => void; reveal?: number[] }) {
  const lines = diff.split("\n");
  return (
    <div className="overflow-x-auto rounded-[var(--r)] border-2 border-ink bg-field mono text-[12.5px] leading-6">
      {lines.map((l, i) => {
        const n = i + 1;
        const add = l.startsWith("+");
        const del = l.startsWith("-");
        const isVuln = reveal?.includes(n);
        return (
          <button
            key={i}
            type="button"
            disabled={!!reveal}
            onClick={() => onSelect(n)}
            className={cx(
              "flex w-full min-w-max text-left",
              add && "bg-signal/10",
              del && "bg-crit/10",
              selected === n && "outline outline-2 -outline-offset-2 outline-ink",
              isVuln && "!bg-crit/25",
              !reveal && "hover:bg-bg-3",
            )}
          >
            <span className="w-10 shrink-0 select-none border-r border-line pr-2 text-right text-ink-3">{n}</span>
            <span className={cx("w-5 shrink-0 select-none text-center", add ? "text-signal" : del ? "text-crit" : "text-ink-3")}>{add ? "+" : del ? "−" : " "}</span>
            <span className="whitespace-pre pr-4">{add || del || l.startsWith(" ") ? l.slice(1) : l}</span>
          </button>
        );
      })}
    </div>
  );
}

export default function PrReviewLab() {
  const [idx, setIdx] = useState(0);
  const [answers, setAnswers] = useState<Answer[]>(() => PRS.map(() => ({ line: null, cls: "", submitted: false })));
  const [done, setDone] = useState(false);
  const pr = PRS[idx];
  const a = answers[idx];
  const set = (patch: Partial<Answer>) => setAnswers((xs) => xs.map((x, i) => (i === idx ? { ...x, ...patch } : x)));

  const scoreOf = (p: PR, x: Answer) => {
    if (!x.submitted) return 0;
    const cls = x.cls === p.answer;
    const line = x.line != null && p.vulnLines.includes(x.line);
    return (cls ? 0.5 : 0) + (line ? 0.5 : 0);
  };
  const total = useMemo(() => PRS.reduce((s, p, i) => s + scoreOf(p, answers[i]), 0), [answers]);
  const title = total >= 4.5 ? "Senior Code Security Reviewer" : total >= 3 ? "Code Security Reviewer" : "Code Security Apprentice";

  useEffect(() => {
    if (done) saveLabProgress("pr-review", { completed: true, score: Math.round((total / PRS.length) * 100), at: Date.now() }).catch(() => {});
  }, [done, total]);

  if (done) {
    return (
      <div className="mx-auto max-w-6xl px-6 py-8">
        <LabHeader slug="pr-review" />
        <div className="grid gap-6 lg:grid-cols-[1.4fr_1fr] [&>*]:min-w-0">
          <ScoreCard
            title={title}
            subtitle="Lab 03 · Spot the vulnerability"
            score={`${total % 1 ? total.toFixed(1) : total}/5`}
            detail="SQLi · IDOR · SSRF · Auth bypass · pull_request_target"
            shareText={`I scored ${total}/5 on OpenHunt's "Spot the Vulnerability" PR review challenge. Can you beat it?`}
          />
          <div className="space-y-4">
            <Card title="Your review">
              <ul className="divide-y divide-line">
                {PRS.map((p, i) => (
                  <li key={p.id} className="flex items-center justify-between gap-3 px-4 py-2.5 text-sm">
                    <span className="truncate">
                      <span className="mono text-ink-3">#{p.id}</span> {p.answer}
                    </span>
                    <Badge tone={scoreOf(p, answers[i]) === 1 ? "signal" : scoreOf(p, answers[i]) > 0 ? "warn" : "crit"}>{scoreOf(p, answers[i])}</Badge>
                  </li>
                ))}
              </ul>
            </Card>
            <div className="card-flat card-ink p-5">
              <div className="mono text-[10px] tracking-wider opacity-70">COMING SOON · OPENHUNT AGENT</div>
              <p className="mt-2 text-lg font-semibold leading-snug">Want an agent that reviews every PR like this, before merge?</p>
              <p className="mt-1 text-sm opacity-80">Local-first PR reviewer for SQLi, IDOR, SSRF, auth and CI/CD risks. Your code never leaves your infra.</p>
              <Link href="/agent/" className="press mt-4 inline-flex h-10 items-center rounded-[var(--r)] border-2 border-[var(--paper)] bg-accent px-4 text-[13px] font-semibold text-[#141413]">
                Join the waitlist →
              </Link>
            </div>
            <Button
              variant="ghost"
              onClick={() => {
                setAnswers(PRS.map(() => ({ line: null, cls: "", submitted: false })));
                setIdx(0);
                setDone(false);
              }}
            >
              ↺ Try again
            </Button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-6xl px-6 py-8">
      <LabHeader slug="pr-review" />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        {PRS.map((p, i) => (
          <button
            key={p.id}
            onClick={() => setIdx(i)}
            className={cx(
              "chip mono",
              i === idx && "chip-on",
              answers[i].submitted && i !== idx && (scoreOf(p, answers[i]) === 1 ? "text-signal" : "text-med"),
            )}
          >
            PR #{p.id} {answers[i].submitted ? "✓" : ""}
          </button>
        ))}
        <span className="ml-auto text-xs text-ink-3">
          Score <span className="mono text-ink">{total}</span> / 5
        </span>
      </div>
      <div className="grid gap-6 lg:grid-cols-[1.5fr_1fr] [&>*]:min-w-0">
        <Card
          title={
            <span>
              <span className="mono text-ink-3">#{pr.id}</span> {pr.title}
            </span>
          }
          actions={<span className="mono text-xs text-ink-3">{pr.file}</span>}
        >
          <div className="space-y-3 p-4">
            <p className="text-sm text-ink-2">
              <span className="mono text-xs text-ink-3">@{pr.author}:</span> {pr.description}
            </p>
            <DiffView diff={pr.diff} selected={a.line} onSelect={(n) => set({ line: n })} reveal={a.submitted ? pr.vulnLines : undefined} />
          </div>
        </Card>
        <div className="space-y-4">
          <Card title="Your review">
            <div className="space-y-4 p-4">
              <div>
                <Label>1. Click the vulnerable line in the diff</Label>
                <p className="mono text-sm">{a.line ? `Line ${a.line}` : <span className="text-ink-3">none selected</span>}</p>
              </div>
              <div>
                <Label>2. Vulnerability class</Label>
                <Select className="w-full" value={a.cls} disabled={a.submitted} onChange={(e) => set({ cls: e.target.value })}>
                  <option value="">Choose…</option>
                  {CLASSES.map((c) => (
                    <option key={c}>{c}</option>
                  ))}
                </Select>
              </div>
              {!a.submitted ? (
                <Button variant="primary" disabled={!a.line || !a.cls} onClick={() => set({ submitted: true })}>
                  Request changes
                </Button>
              ) : (
                <div className="space-y-3">
                  <div className="flex items-center gap-2 text-sm">
                    <Badge tone={scoreOf(pr, a) === 1 ? "signal" : scoreOf(pr, a) > 0 ? "warn" : "crit"}>+{scoreOf(pr, a)}</Badge>
                    <span className="font-medium">{pr.answer}</span>
                  </div>
                  <p className="text-sm leading-relaxed text-ink-2">{pr.explanation}</p>
                  <div>
                    <Label>Fix</Label>
                    <pre className="overflow-x-auto rounded-md border border-line bg-bg-2 p-3 mono text-[12px] leading-relaxed">{pr.fix}</pre>
                  </div>
                  {idx < PRS.length - 1 ? (
                    <Button variant="primary" onClick={() => setIdx(idx + 1)}>
                      Next PR →
                    </Button>
                  ) : (
                    <Button variant="primary" disabled={!answers.every((x) => x.submitted)} onClick={() => setDone(true)}>
                      {answers.every((x) => x.submitted) ? "Get my score card →" : "Review all 5 PRs to finish"}
                    </Button>
                  )}
                </div>
              )}
            </div>
          </Card>
          <Note>Scoring: 0.5 for the correct line, 0.5 for the correct class. Everything runs locally and nothing is sent anywhere.</Note>
        </div>
      </div>
    </div>
  );
}
