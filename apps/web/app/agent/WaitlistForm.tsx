"use client";

import { useState, type FormEvent } from "react";
import { Button, ErrorNote, Input, Label, Select } from "@/components/ui";
import { SITE } from "@/lib/site";

const DEPLOY = ["Local CLI on developer machines", "Self-hosted in our VPC / on-prem", "Air-gapped environment", "Managed cloud is fine"];
const TEAM = ["Just me", "2–10 engineers", "11–50 engineers", "51–250 engineers", "250+ engineers"];

export function WaitlistForm() {
  const [email, setEmail] = useState("");
  const [deploy, setDeploy] = useState("");
  const [team, setTeam] = useState("");
  const [state, setState] = useState<"idle" | "sending" | "done" | "mailto">("idle");
  const [error, setError] = useState("");

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    const payload = { email, deploy, team, source: "openhunt.si/agent" };
    if (!SITE.waitlistEndpoint) {
      const body = `Email: ${email}\nDeployment: ${deploy}\nTeam size: ${team}`;
      window.location.href = `mailto:${SITE.contactEmail}?subject=${encodeURIComponent("OpenHunt Agent waitlist")}&body=${encodeURIComponent(body)}`;
      setState("mailto");
      return;
    }
    setState("sending");
    try {
      const r = await fetch(SITE.waitlistEndpoint, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      setState("done");
    } catch (err) {
      setError(`Couldn't submit (${(err as Error).message}). You can email ${SITE.contactEmail} instead.`);
      setState("idle");
    }
  };

  if (state === "done" || state === "mailto") {
    return (
      <div className="card p-6">
        <div className="label text-ink">● {state === "done" ? "You're on the list" : "Almost there"}</div>
        <p className="mt-2 text-[14px] leading-relaxed font-medium text-ink-2">
          {state === "done" ? "Thanks! We'll reach out personally, design-partner spots are limited." : "Your mail app should have opened with a pre-filled message. Hit send and you're on the list."}
        </p>
      </div>
    );
  }

  return (
    <form onSubmit={submit} className="card space-y-4 p-6">
      <div>
        <div className="text-[20px] leading-tight font-bold tracking-[-0.03em]">Join the waitlist</div>
        <p className="mt-1 text-xs text-ink-3">Work emails get priority for paid design-partner pilots.</p>
      </div>
      <div>
        <Label>Work email</Label>
        <Input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" />
      </div>
      <div>
        <Label>How would you deploy it?</Label>
        <Select className="w-full" required value={deploy} onChange={(e) => setDeploy(e.target.value)}>
          <option value="">Choose…</option>
          {DEPLOY.map((d) => (
            <option key={d}>{d}</option>
          ))}
        </Select>
      </div>
      <div>
        <Label>How many engineers would use it?</Label>
        <Select className="w-full" required value={team} onChange={(e) => setTeam(e.target.value)}>
          <option value="">Choose…</option>
          {TEAM.map((d) => (
            <option key={d}>{d}</option>
          ))}
        </Select>
      </div>
      {error && <ErrorNote>{error}</ErrorNote>}
      <Button type="submit" variant="primary" size="lg" className="w-full" disabled={state === "sending"}>
        {state === "sending" ? "Sending…" : "Request early access"}
      </Button>
      <p className="text-[11px] leading-relaxed text-ink-3">We only use your email to contact you about OpenHunt Agent. No newsletters, and no third parties.</p>
    </form>
  );
}
