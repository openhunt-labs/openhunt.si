import type { Metadata } from "next";
import { PageHead } from "@/components/ui";
import { WaitlistForm } from "./WaitlistForm";

export const metadata: Metadata = {
  title: "OpenHunt Agent: Zero-Retention AI Code Review",
  description: "An open-core AI code-review agent that runs locally or in your VPC. Reviews every PR for SQLi, IDOR, SSRF, auth bypass, secrets and CI/CD risks. Join the waitlist.",
  alternates: { canonical: "/agent/" },
};

const FEATURES: Array<[string, string, string]> = [
  ["Runs where your code lives", "Local CLI (npx openhunt review), a single binary, or self-hosted in your VPC. Bring your own LLM key, or use Ollama/vLLM.", "01"],
  ["Reviews every PR", "Diff-aware analysis for injection, broken access control, SSRF, auth flaws, secrets, vulnerable dependencies and CI/CD misconfigurations.", "02"],
  ["Reports you already use", "SARIF and Markdown output, plus inline GitHub/GitLab PR comments.", "03"],
  ["Enterprise when you need it", "Air-gapped deployment, org-wide policy gates, SSO/RBAC, audit logs, and Jira/Linear/Slack/SIEM integrations.", "04"],
];

export default function AgentPage() {
  return (
    <div className="mx-auto max-w-[1080px] px-4 py-8 sm:px-6 lg:py-10">
      <div className="grid items-start gap-10 lg:grid-cols-[1.2fr_1fr]">
        <div>
          <PageHead label="Early access · Open core" title="AI code review that keeps your code">
            The checks you run by hand on OpenHunt, automated on every GitHub/GitLab PR, without sending your source code to a third-party SaaS.
          </PageHead>
          <dl className="grid gap-3 sm:grid-cols-2">
            {FEATURES.map(([k, v, color]) => (
              <div key={k} className="card-flat p-4">
                <span className="mono mb-2 block text-[12px] font-semibold text-accent">{color}</span>
                <dt className="text-[15px] font-bold">{k}</dt>
                <dd className="mt-1 text-[13.5px] leading-snug text-ink-2">{v}</dd>
              </div>
            ))}
          </dl>
        </div>
        <div className="lg:sticky lg:top-20">
          <WaitlistForm />
        </div>
      </div>
    </div>
  );
}
