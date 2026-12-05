import Link from "next/link";
import { ArrowUpRight, Plus } from "lucide-react";
import { SITE } from "@/lib/site";
import { POWERED_BY, SPONSORS, SPONSOR_REACH, type Sponsor } from "@/lib/sponsors";

const REL = "sponsored noopener noreferrer";

function SponsorLogo({ s, size }: { s: Sponsor; size: number }) {
  return s.logo ? (
    <img src={s.logo} alt="" width={size} height={size} className="shrink-0 rounded-[var(--r)] border-2 border-ink bg-white object-contain" style={{ width: size, height: size }} />
  ) : (
    <span className="inline-flex shrink-0 items-center justify-center rounded-[var(--r)] border-2 border-ink bg-surface-2 text-[15px] font-bold" style={{ width: size, height: size }}>
      {s.name[0]}
    </span>
  );
}

function OpenSlot({ title, desc, className = "" }: { title: string; desc: React.ReactNode; className?: string }) {
  return (
    <Link href="/sponsor/" className={`group flex items-center gap-3 rounded-[var(--r-lg)] border-2 border-dashed border-ink-4 p-3.5 transition-colors hover:border-ink hover:bg-surface ${className}`}>
      <span className="inline-flex size-9 shrink-0 items-center justify-center rounded-[var(--r)] border-2 border-dashed border-ink-4 text-ink-3 group-hover:border-ink group-hover:text-ink">
        <Plus className="size-4" strokeWidth={2.2} />
      </span>
      <span className="min-w-0">
        <span className="block text-[14px] leading-tight font-semibold">{title}</span>
        <span className="mt-0.5 block text-[12.5px] leading-snug text-ink-3">{desc}</span>
      </span>
    </Link>
  );
}

function PoweredBy() {
  if (!POWERED_BY) return <OpenSlot title="Powered by: your brand" desc="One premium slot at the top of the home page" />;
  return (
    <a href={POWERED_BY.href} target="_blank" rel={REL} className="press flex items-center gap-3 rounded-[var(--r-lg)] border-2 border-ink bg-surface px-3.5 py-3">
      <SponsorLogo s={POWERED_BY} size={34} />
      <span className="min-w-0">
        <span className="label block">Powered by</span>
        <span className="block truncate text-[14px] font-semibold">
          {POWERED_BY.name} <span className="font-normal text-ink-3">· {POWERED_BY.tagline}</span>
        </span>
      </span>
    </a>
  );
}

function SponsorGrid() {
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
      {SPONSORS.map((s) => (
        <a key={s.name} href={s.href} target="_blank" rel={REL} className="press flex items-start gap-3 rounded-[var(--r-lg)] border-2 border-ink bg-surface p-3.5">
          <SponsorLogo s={s} size={36} />
          <span className="min-w-0">
            <span className="block truncate text-[14px] leading-tight font-semibold">{s.name}</span>
            <span className="mt-0.5 line-clamp-2 block text-[12.5px] leading-snug text-ink-3">{s.tagline}</span>
          </span>
        </a>
      ))}
      <OpenSlot
        title="Your brand here"
        desc={
          <>
            {SPONSOR_REACH} · <span className="font-medium text-ink underline underline-offset-2">Contact</span>
          </>
        }
        className={SPONSORS.length % 2 === 0 ? "sm:col-span-2" : ""}
      />
    </div>
  );
}

export function DmOnX() {
  return (
    <a href={SITE.twitter} target="_blank" rel="noopener noreferrer" className="press on-cat flex items-center gap-4 rounded-[var(--r-lg)] border-2 border-ink bg-accent p-4 shadow-[var(--sh)]">
      <img src="/x-avatar.jpg" alt={`@${SITE.twitterHandle}`} width={56} height={56} className="size-14 shrink-0 rounded-full border-2 border-ink object-cover" />
      <span className="min-w-0 flex-1">
        <span className="label block text-ink-2">Want one of these slots?</span>
        <span className="block text-[22px] leading-tight font-bold tracking-[-0.03em]">DM me on X</span>
        <span className="mono mt-0.5 block text-[12px] text-ink-2">@{SITE.twitterHandle}</span>
      </span>
      <ArrowUpRight className="size-5 shrink-0" strokeWidth={2.2} />
    </a>
  );
}

export function SponsorRail() {
  return (
    <div className="flex flex-col gap-6">
      <PoweredBy />
      <div>
        <div className="label mb-2.5">Sponsored by</div>
        <SponsorGrid />
      </div>
      <div>
        <div className="label mb-2.5">Sponsor slots</div>
        <DmOnX />
      </div>
    </div>
  );
}
