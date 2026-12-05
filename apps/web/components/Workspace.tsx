"use client";

import Link from "next/link";
import { Clock, Star } from "lucide-react";
import { clearList, useFavorites, useRecents } from "@/lib/local-store";
import { toolBySlug, type Tool } from "@/lib/tools";
import { ToolCard } from "./Cards";
import { CatIcon } from "./icons";

const resolve = (slugs: string[]) => slugs.map(toolBySlug).filter((t): t is Tool => !!t);

function EmptySlot({ icon, title, children }: { icon: React.ReactNode; title: string; children: React.ReactNode }) {
  return (
    <div className="flex min-h-[160px] flex-col items-center justify-center gap-2 rounded-[var(--r-lg)] border-2 border-dashed border-ink-4 px-5 py-8 text-center">
      <span className="text-ink-3 [&>svg]:size-5">{icon}</span>
      <div className="text-[15px] font-semibold">{title}</div>
      <p className="max-w-xs text-[13px] text-ink-3">{children}</p>
    </div>
  );
}

function Pill({ t, starred }: { t: Tool; starred?: boolean }) {
  return (
    <Link href={`/tools/${t.slug}/`} className="press inline-flex h-9 items-center gap-2 rounded-[var(--r)] border-2 border-ink bg-surface ps-1 pe-3 text-[13px] font-medium">
      <CatIcon cat={t.category} slug={t.slug} size="xs" className="border-0" />
      {t.short}
      {starred && <Star className="size-3 fill-accent text-accent" />}
    </Link>
  );
}

export function HomeWorkspace() {
  const favs = resolve(useFavorites());
  const recents = resolve(useRecents()).filter((t) => !favs.includes(t)).slice(0, 6);
  if (!favs.length && !recents.length) return null;
  return (
    <section className="mt-12">
      <div className="label mb-3 flex items-center justify-between">
        Pick up where you left off
        <Link href="/recent/" className="normal-case tracking-normal hover:text-ink">
          History →
        </Link>
      </div>
      <div className="flex flex-wrap gap-2.5">
        {favs.map((t) => (
          <Pill key={t.slug} t={t} starred />
        ))}
        {recents.map((t) => (
          <Pill key={t.slug} t={t} />
        ))}
      </div>
    </section>
  );
}

export function ToolListPage({ kind }: { kind: "recents" | "favorites" }) {
  const recents = useRecents();
  const favs = useFavorites();
  const tools = resolve(kind === "recents" ? recents : favs);
  if (!tools.length) {
    return kind === "recents" ? (
      <EmptySlot icon={<Clock />} title="No recent tools">
        Open any tool and it will appear here. The list never leaves this browser.
      </EmptySlot>
    ) : (
      <EmptySlot icon={<Star />} title="No favorites yet">
        Use the star in any tool header to pin it here and in the sidebar.
      </EmptySlot>
    );
  }
  return (
    <div className="space-y-4">
      <div className="flex justify-end">
        <button onClick={() => clearList(kind)} className="btn btn-ghost btn-sm">
          Clear {kind === "recents" ? "history" : "favorites"}
        </button>
      </div>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        {tools.map((t) => (
          <ToolCard key={t.slug} tool={t} />
        ))}
      </div>
    </div>
  );
}
