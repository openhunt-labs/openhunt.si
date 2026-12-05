"use client";

import dynamic from "next/dynamic";
import Link from "next/link";
import { useEffect, useRef, useState, type ComponentType } from "react";
import { ChevronDown, Star } from "lucide-react";
import { categoryById, categoryHref, toolBySlug, toolsIn } from "@/lib/tools";
import { pushRecent, toggleFavorite, useFavorites } from "@/lib/local-store";
import { TopBar } from "./AppShell";
import { CatIcon } from "./icons";
import { Note, Spinner, cx } from "./ui";

const loading = () => (
  <div className="flex h-40 items-center justify-center">
    <Spinner />
  </div>
);

const TOOL_COMPONENTS: Record<string, ComponentType> = {
  "code-preflight": dynamic(() => import("@/tools/CodePreflight"), { ssr: false, loading }),
  "secret-scanner": dynamic(() => import("@/tools/SecretScanner"), { ssr: false, loading }),
  "lockfile-scanner": dynamic(() => import("@/tools/LockfileScanner"), { ssr: false, loading }),
  "cicd-auditor": dynamic(() => import("@/tools/CicdAuditor"), { ssr: false, loading }),
  "sarif-viewer": dynamic(() => import("@/tools/SarifViewer"), { ssr: false, loading }),
  "mcp-auditor": dynamic(() => import("@/tools/McpAuditor"), { ssr: false, loading }),
  "agent-rules-scanner": dynamic(() => import("@/tools/AgentRulesScanner"), { ssr: false, loading }),
  "unicode-inspector": dynamic(() => import("@/tools/UnicodeInspector"), { ssr: false, loading }),
  "log-redactor": dynamic(() => import("@/tools/LogRedactor"), { ssr: false, loading }),
  "jwt-studio": dynamic(() => import("@/tools/JwtStudio"), { ssr: false, loading }),
  encoder: dynamic(() => import("@/tools/Encoder"), { ssr: false, loading }),
  "headers-auditor": dynamic(() => import("@/tools/HeadersAuditor"), { ssr: false, loading }),
  "eml-analyzer": dynamic(() => import("@/tools/EmlAnalyzer"), { ssr: false, loading }),
  "file-triage": dynamic(() => import("@/tools/FileTriage"), { ssr: false, loading }),
  "ioc-hub": dynamic(() => import("@/tools/IocHub"), { ssr: false, loading }),
};

function RelatedMenu({ slug }: { slug: string }) {
  const tool = toolBySlug(slug)!;
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const related = toolsIn(tool.category).filter((t) => t.slug !== slug);

  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => !box.current?.contains(e.target as Node) && setOpen(false);
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);

  if (!related.length) return null;
  return (
    <div ref={box} className="relative hidden md:block">
      <button onClick={() => setOpen(!open)} aria-expanded={open} className="btn btn-secondary btn-sm">
        Related <ChevronDown className={cx("size-3.5 transition-transform", open && "rotate-180")} strokeWidth={2.6} />
      </button>
      {open && (
        <ul className="anim-rise absolute start-0 top-[calc(100%+8px)] z-50 w-72 overflow-hidden rounded-[var(--r-lg)] border-2 border-ink bg-surface p-1.5 shadow-[var(--sh-lg)]">
          {related.map((t) => (
            <li key={t.slug}>
              <Link href={`/tools/${t.slug}/`} onClick={() => setOpen(false)} className="flex items-center gap-2.5 rounded-[var(--r)] px-2 py-1.5 hover:bg-hover">
                <CatIcon cat={t.category} slug={t.slug} size="sm" />
                <span className="truncate text-[13.5px] font-medium">{t.short}</span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function ToolFrame({ slug }: { slug: string }) {
  const tool = toolBySlug(slug)!;
  const cat = categoryById(tool.category);
  const favs = useFavorites();
  const fav = favs.includes(slug);
  const Comp = TOOL_COMPONENTS[slug];

  useEffect(() => {
    pushRecent(slug).catch(() => {});
  }, [slug]);

  return (
    <div data-cat={tool.category}>
      <TopBar mobileLogo={false}>
        <CatIcon cat={tool.category} slug={slug} className="max-sm:size-8" />
        <div className="min-w-0">
          <Link href={categoryHref(cat)} className="label block truncate text-[10.5px] hover:text-ink">
            {cat.name}
          </Link>
          <h1 className="truncate text-[15px] leading-tight font-bold tracking-[-0.02em] sm:text-[16px]">{tool.name}</h1>
        </div>
        <button
          onClick={() => toggleFavorite(slug)}
          aria-pressed={fav}
          aria-label={fav ? "Remove from favorites" : "Add to favorites"}
          title={fav ? "Remove from favorites" : "Add to favorites"}
          className={cx("inline-flex size-8 shrink-0 items-center justify-center rounded-[var(--r)] border-2", fav ? "border-ink bg-accent text-[#141413]" : "border-transparent text-ink-3 hover:border-ink hover:text-ink")}
        >
          <Star className={cx("size-4", fav && "fill-current")} strokeWidth={2.5} />
        </button>
        <RelatedMenu slug={slug} />
      </TopBar>
      <div className="mx-auto max-w-[1280px] px-4 py-6 sm:px-6 lg:px-8">
        <div className="mb-6 flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
          <p className="max-w-3xl text-[15px] leading-relaxed text-ink-2">{tool.description}</p>
          <span className="label flex shrink-0 items-center gap-1.5 self-start pt-1">
            <span className={cx("size-1.5 rounded-full", tool.network === "local" ? "bg-signal" : "bg-med")} />
            {tool.network === "local" ? "100% local" : "Local + opt-in lookups"}
          </span>
        </div>
        {tool.networkNote && (
          <div className="mb-6">
            <Note>{tool.networkNote}</Note>
          </div>
        )}
        {Comp ? <Comp /> : null}
      </div>
    </div>
  );
}
