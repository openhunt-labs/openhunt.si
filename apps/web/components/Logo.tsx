export function LogoMark({ className = "size-7" }: { className?: string }) {
  return (
    <span className={`inline-flex shrink-0 items-center justify-center rounded-[var(--r)] bg-ink text-paper ${className}`}>
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="none" className="size-[72%]" aria-hidden>
        <path
          d="M5 11V7a2 2 0 0 1 2-2h4M21 5h4a2 2 0 0 1 2 2v4M27 21v4a2 2 0 0 1-2 2h-4M11 27H7a2 2 0 0 1-2-2v-4"
          stroke="currentColor"
          strokeWidth="3"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <circle cx="16" cy="16" r="4.5" fill="var(--accent)" />
      </svg>
    </span>
  );
}

import { SITE } from "@/lib/site";

export function Wordmark() {
  return (
    <span className="inline-flex items-center gap-2">
      <LogoMark />
      <span className="text-[16px] leading-none font-bold tracking-[-0.03em]">
        OpenHunt<span className="text-ink-4">.si</span>
      </span>
      <span className="mono rounded-[3px] border-[1.5px] border-ink-4 px-1 py-px text-[10px] leading-none font-medium text-ink-3">{SITE.version}</span>
    </span>
  );
}
