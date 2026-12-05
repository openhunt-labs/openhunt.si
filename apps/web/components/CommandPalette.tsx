"use client";

import { useRouter } from "next/navigation";
import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowRight, FileText, Search } from "lucide-react";
import { CATEGORIES, LABS, TOOLS, categoryHref, type CategoryId } from "@/lib/tools";
import { CatIcon } from "./icons";
import { cx } from "./ui";

interface Item {
  href: string;
  title: string;
  sub: string;
  group: string;
  keywords: string;
  cat?: CategoryId;
  slug?: string;
}

const PAGES: Array<[string, string, string, string]> = [
  ["/", "Home · Drop anything", "Auto-detect any input locally", "home dashboard dropzone triage"],
  ["/tools/", "All tools", "Every tool and lab in one place", "browse all tools"],
  ["/recent/", "Recent", "Tools you opened lately (stored on this device)", "recent history"],
  ["/favorites/", "Favorites", "Your starred tools", "favorites starred pinned"],
  ["/privacy/", "Privacy & zero-retention proof", "Browser capability checks and erase local data", "privacy erase data trust"],
  ["/settings/", "Settings", "Theme, popup and local data", "settings theme dark light preferences"],
  ["/contact/", "Contact", "DM me on X or send an email", "contact twitter x email feedback bug"],
  ["/agent/", "OpenHunt Agent", "Zero-retention AI code review, early access", "agent waitlist ci code review enterprise"],
  ["/sponsor/", "Sponsor OpenHunt", "Zero-tracker sponsorship slots", "sponsor advertise"],
];

const ITEMS: Item[] = [
  ...TOOLS.map((t) => ({
    href: `/tools/${t.slug}/`,
    title: t.name,
    sub: t.description,
    group: CATEGORIES.find((c) => c.id === t.category)!.name,
    keywords: `${t.short} ${t.keywords.join(" ")}`.toLowerCase(),
    cat: t.category,
    slug: t.slug,
  })),
  ...LABS.map((l) => ({ href: `/labs/${l.slug}/`, title: `Lab ${l.num}: ${l.name}`, sub: l.description, group: "Browser Labs", keywords: l.keywords.join(" "), cat: "labs" as const, slug: l.slug })),
  ...CATEGORIES.map((c) => ({ href: categoryHref(c), title: c.name, sub: c.blurb, group: "Category", keywords: c.title.toLowerCase(), cat: c.id })),
  ...PAGES.map(([href, title, sub, keywords]) => ({ href, title, sub, group: "Page", keywords })),
];

function score(item: Item, q: string): number {
  if (!q) return item.slug ? 1 : 0;
  const t = item.title.toLowerCase();
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  let s = 0;
  for (const w of words) {
    if (t.startsWith(w)) s += 5;
    else if (t.includes(w)) s += 3;
    else if (item.keywords.includes(w)) s += 2;
    else if (item.sub.toLowerCase().includes(w)) s += 1;
    else return 0;
  }
  return s;
}

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [q, setQ] = useState("");
  const [idx, setIdx] = useState(0);
  const router = useRouter();
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const results = useMemo(
    () =>
      ITEMS.map((i) => ({ i, s: score(i, q) }))
        .filter((x) => x.s > 0)
        .sort((a, b) => b.s - a.s)
        .map((x) => x.i)
        .slice(0, 14),
    [q],
  );

  useEffect(() => {
    if (open) {
      setQ("");
      setIdx(0);
      setTimeout(() => input.current?.focus(), 10);
    }
  }, [open]);

  useEffect(() => {
    list.current?.querySelector(`[data-idx="${idx}"]`)?.scrollIntoView({ block: "nearest" });
  }, [idx]);

  if (!open) return null;
  const go = (it: Item) => {
    onClose();
    router.push(it.href);
  };

  return (
    <div className="fixed inset-0 z-[200] flex items-start justify-center bg-black/40 px-3 pt-[10vh]" onMouseDown={onClose}>
      <div className="anim-rise w-full max-w-[620px] overflow-hidden rounded-[var(--r-lg)] border-2 border-ink bg-surface shadow-[var(--sh-xl)]" onMouseDown={(e) => e.stopPropagation()} role="dialog" aria-label="Search">
        <div className="flex items-center gap-3 border-b-2 border-ink px-4">
          <Search className="size-5 shrink-0" strokeWidth={2.5} />
          <input
            ref={input}
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setIdx(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") (e.preventDefault(), setIdx((i) => Math.min(i + 1, results.length - 1)));
              else if (e.key === "ArrowUp") (e.preventDefault(), setIdx((i) => Math.max(i - 1, 0)));
              else if (e.key === "Enter" && results[idx]) go(results[idx]);
              else if (e.key === "Escape") onClose();
            }}
            placeholder={`Search ${TOOLS.length} tools, ${LABS.length} labs and pages…`}
            className="h-14 flex-1 bg-transparent text-[16px] font-semibold outline-none placeholder:text-ink-4"
          />
          <kbd className="kbd">ESC</kbd>
        </div>
        <ul ref={list} className="max-h-[56vh] overflow-y-auto p-2">
          {results.length === 0 && <li className="px-3 py-8 text-center text-sm font-semibold text-ink-3">No matches for “{q}”</li>}
          {results.map((it, i) => (
            <li key={it.href}>
              <button
                data-idx={i}
                onMouseEnter={() => setIdx(i)}
                onClick={() => go(it)}
                className={cx("flex w-full items-center gap-3 rounded-[var(--r)] border-2 px-2.5 py-2 text-left", i === idx ? "border-ink bg-paper" : "border-transparent")}
              >
                {it.cat ? (
                  <CatIcon cat={it.cat} slug={it.slug} size="sm" />
                ) : (
                  <span className="cat-icon size-7 bg-surface-2 text-ink">
                    <FileText className="size-4" strokeWidth={2.4} />
                  </span>
                )}
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[14px] font-bold">{it.title}</span>
                  <span className="block truncate text-[12px] text-ink-3">{it.sub}</span>
                </span>
                <span className="label hidden shrink-0 text-[10px] text-ink-3 sm:block">{it.group}</span>
                {i === idx && <ArrowRight className="size-4 shrink-0" strokeWidth={2.5} />}
              </button>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
