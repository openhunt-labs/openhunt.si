"use client";

import Link from "next/link";
import { useEffect } from "react";
import { ArrowRight, Coffee, Star } from "lucide-react";
import { SITE } from "@/lib/site";
import { cx } from "./ui";

export const RESULT_EVENT = "oh-result";

export function CoffeeButton({ className, size = "md", onClick }: { className?: string; size?: "sm" | "md" | "lg"; onClick?: () => void }) {
  return (
    <a
      href={SITE.coffee}
      target="_blank"
      rel="noopener noreferrer"
      onClick={onClick}
      className={cx(
        "press inline-flex items-center justify-center gap-2 rounded-[var(--r)] border-2 border-ink bg-accent font-semibold whitespace-nowrap text-[#141413] shadow-[var(--sh-sm)]",
        size === "sm" && "h-9 px-3 text-[13px]",
        size === "md" && "h-10 px-4 text-[14px]",
        size === "lg" && "h-11 px-5 text-[15px]",
        className,
      )}
    >
      <Coffee className="size-4" strokeWidth={2.5} />
      Buy me a coffee
    </a>
  );
}

/** Shown only after a tool produced a useful result; also nudges the support popup. */
export function CoffeeBanner() {
  useEffect(() => {
    window.dispatchEvent(new Event(RESULT_EVENT));
  }, []);
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-[var(--r-lg)] border-2 border-dashed border-ink-4 px-4 py-3">
      <p className="text-[13px] text-ink-2">
        <span className="mono me-2 text-[11px] font-semibold text-signal">0 bytes uploaded.</span>
        Saved you some time? Help keep OpenHunt free and open source.
      </p>
      <CoffeeButton size="sm" />
    </div>
  );
}

export function AgentCTA({ rules, ms }: { rules?: number; ms?: number }) {
  return (
    <div className="card-flat card-ink p-5">
      <div className="label mb-2 text-[var(--paper)] opacity-60">OpenHunt Agent · early access</div>
      <p className="text-[16px] leading-snug font-semibold">
        {rules !== undefined && (
          <>
            Checked <span className="mono">{rules}</span> static patterns locally{ms !== undefined && <> in <span className="mono">{(ms / 1000).toFixed(2)}s</span></>}.{" "}
          </>
        )}
        Want cross-file reasoning, business-logic review and fix PRs in CI?
      </p>
      <p className="mt-1.5 text-[13px] opacity-75">Zero-retention AI code review. Run it locally or self-host in your VPC.</p>
      <div className="mt-4 flex flex-wrap gap-2">
        <Link href="/agent/" className="press inline-flex h-10 items-center gap-2 rounded-[var(--r)] border-2 border-[var(--paper)] bg-accent px-4 text-[13px] font-semibold text-[#141413]">
          Join early access <ArrowRight className="size-4" strokeWidth={2.5} />
        </Link>
        <a href={SITE.github} target="_blank" rel="noopener noreferrer" className="inline-flex h-10 items-center gap-2 rounded-[var(--r)] border-2 border-[var(--paper)] px-4 text-[13px] font-semibold">
          <Star className="size-4" strokeWidth={2.5} /> Star on GitHub
        </a>
      </div>
    </div>
  );
}
