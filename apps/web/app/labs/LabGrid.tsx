"use client";

import Link from "next/link";
import { CatIcon } from "@/components/icons";
import { LABS } from "@/lib/tools";
import { useLabProgress } from "@/lib/local-store";

export function LabGrid() {
  const progress = useLabProgress();
  return (
    <div className="grid gap-4 md:grid-cols-3">
      {LABS.map((l) => {
        const p = progress[l.slug];
        return (
          <Link key={l.slug} href={`/labs/${l.slug}/`} className="card press group flex flex-col gap-3 p-5">
            <div className="flex items-center justify-between">
              <CatIcon cat="labs" slug={l.slug} className="transition-colors group-hover:bg-accent group-hover:text-[#141413]" />
              {p?.completed ? (
                <span className="label text-signal">Completed{p.score != null && l.slug === "pr-review" ? ` · ${p.score}%` : ""}</span>
              ) : (
                <span className="label">
                  Lab {l.num} · {l.minutes} min
                </span>
              )}
            </div>
            <h2 className="text-[17px] leading-snug font-semibold tracking-[-0.015em]">{l.name}</h2>
            <p className="flex-1 text-[13px] leading-snug text-ink-3">{l.description}</p>
            <span className="mono text-[12px] font-medium">{p?.completed ? "Replay →" : "Start lab →"}</span>
          </Link>
        );
      })}
    </div>
  );
}
