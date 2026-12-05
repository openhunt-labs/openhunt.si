import Link from "next/link";
import { ArrowRight } from "lucide-react";
import { categoryHref, toolsIn, LABS, type Category, type Lab, type Tool } from "@/lib/tools";
import { cx } from "@/lib/cx";
import { CatIcon } from "./icons";

export function ToolCard({ tool, className }: { tool: Tool; className?: string }) {
  return (
    <Link href={`/tools/${tool.slug}/`} className={cx("card press group flex flex-col gap-3 p-4", className)}>
      <div className="flex items-center justify-between">
        <CatIcon cat={tool.category} slug={tool.slug} size="sm" className="transition-colors group-hover:bg-accent group-hover:text-[#141413]" />
        <span className="label text-[10px]">{tool.network === "local" ? "local" : "local + lookup"}</span>
      </div>
      <div className="min-w-0">
        <h3 className="text-[15px] leading-snug font-semibold tracking-[-0.01em]">{tool.name}</h3>
        <p className="mt-1 line-clamp-2 text-[13px] leading-snug text-ink-3">{tool.description}</p>
      </div>
    </Link>
  );
}

function LabCard({ lab, className }: { lab: Lab; className?: string }) {
  return (
    <Link href={`/labs/${lab.slug}/`} className={cx("card press group flex flex-col gap-3 p-4", className)}>
      <div className="flex items-center justify-between">
        <CatIcon cat="labs" slug={lab.slug} size="sm" className="transition-colors group-hover:bg-accent group-hover:text-[#141413]" />
        <span className="label text-[10px]">
          Lab {lab.num} · {lab.minutes} min
        </span>
      </div>
      <div className="min-w-0">
        <h3 className="text-[15px] leading-snug font-semibold tracking-[-0.01em]">{lab.name}</h3>
        <p className="mt-1 line-clamp-2 text-[13px] leading-snug text-ink-3">{lab.description}</p>
      </div>
    </Link>
  );
}

const countOf = (c: Category) => (c.id === "labs" ? LABS.length : toolsIn(c.id).length);

export function CategoryHeader({ c, as: H = "h2" }: { c: Category; as?: "h1" | "h2" }) {
  const big = H === "h1";
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-4 border-b-2 border-ink pb-3">
      <div className="min-w-0 max-w-2xl">
        <div className="label mb-1.5">
          <span className="text-accent">{c.num}</span> / {c.name}
        </div>
        <H className={cx("leading-[1.05] font-bold tracking-[-0.035em]", big ? "text-[clamp(32px,4.4vw,48px)] font-extrabold" : "text-[26px]")}>{c.title}</H>
        <p className={cx("text-ink-3", big ? "mt-3 text-[16px]" : "mt-1 text-[14px]")}>{c.blurb}</p>
      </div>
      {H === "h2" ? (
        <Link href={categoryHref(c)} className="group mono inline-flex items-center gap-1.5 text-[12px] font-medium text-ink-2 hover:text-ink">
          {countOf(c)} {c.id === "labs" ? "labs" : "tools"}
          <ArrowRight className="size-3.5 transition-transform group-hover:translate-x-0.5" strokeWidth={2.2} />
        </Link>
      ) : (
        <span className="mono text-[12px] text-ink-3">
          {countOf(c)} {c.id === "labs" ? "labs" : "tools"}
        </span>
      )}
    </div>
  );
}

export function CategoryGrid({ c }: { c: Category }) {
  return (
    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
      {c.id === "labs" ? LABS.map((l) => <LabCard key={l.slug} lab={l} />) : toolsIn(c.id).map((t) => <ToolCard key={t.slug} tool={t} />)}
    </div>
  );
}
