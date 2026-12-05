import Link from "next/link";
import { CategoryGrid, CategoryHeader } from "@/components/Cards";
import { Dropzone } from "@/components/Dropzone";
import { CoffeeButton } from "@/components/Promo";
import { SponsorRail } from "@/components/Sponsors";
import { HomeWorkspace } from "@/components/Workspace";
import { CATEGORIES, LABS, TOOLS } from "@/lib/tools";

export default function Home() {
  return (
    <div className="mx-auto max-w-[1240px] px-4 py-8 sm:px-6 lg:px-10 lg:py-12">
      <section className="grid items-start gap-10 lg:grid-cols-[1.25fr_1fr] lg:gap-14">
        <div className="min-w-0">
          <div className="label flex items-center gap-2">
            <span className="size-2 bg-accent" /> Open source · Zero retention
          </div>
          <h1 className="mt-4 text-[clamp(38px,5.2vw,60px)] leading-[1] font-extrabold tracking-[-0.05em] text-balance">
            Security tools that run in <span className="mark">your browser.</span>
          </h1>
          <p className="mt-5 max-w-xl text-[16px] leading-relaxed text-ink-2">
            Audit code, lockfiles, MCP configs, JWTs, emails and IOCs without uploading a byte. No account, no tracking, works offline.
          </p>
          <div className="mt-6 flex flex-wrap items-center gap-2.5">
            <CoffeeButton />
            <Link href="/contact/" className="btn btn-secondary h-10">
              Contact
            </Link>
            <span className="mono ms-1 text-[12px] text-ink-3">
              {TOOLS.length} tools · {LABS.length} labs · 0 uploads
            </span>
          </div>
          <div className="mt-8">
            <Dropzone />
          </div>
        </div>
        <aside className="min-w-0 lg:pt-1">
          <SponsorRail />
        </aside>
      </section>

      <HomeWorkspace />

      {CATEGORIES.map((c) => (
        <section key={c.id} id={c.slug} className="mt-16 scroll-mt-20">
          <CategoryHeader c={c} />
          <CategoryGrid c={c} />
        </section>
      ))}
    </div>
  );
}
