import type { Metadata } from "next";
import { Check } from "lucide-react";
import { DmOnX } from "@/components/Sponsors";
import { PageHead, SectionHead } from "@/components/ui";
import { SITE } from "@/lib/site";

export const metadata: Metadata = {
  title: "Sponsor OpenHunt",
  description: "Reach AppSec, DevSecOps and AI engineers with a static, zero-tracker sponsor card. Transparent pricing and public traffic stats.",
  alternates: { canonical: "/sponsor/" },
};

const LADDER: Array<[string, string, string]> = [
  ["10k – 25k", "$500 – $1,200", "per month, home-page sponsor card"],
  ["25k – 75k", "$1,500 – $3,000", "per month"],
  ["75k – 200k+", "$3,500 – $7,500+", "per month, or the Powered-by slot"],
];

const AUDIENCE = ["AppSec engineers", "DevSecOps & platform teams", "Senior software engineers", "AI / agent builders", "SOC & DFIR analysts"];

const SLOTS: Array<[string, string]> = [
  ["Powered by", "One premium slot above the sponsor grid on the home page: logo, name and a one-line pitch."],
  ["Sponsored by", "A card in the home-page sponsor grid: 40px logo, name and tagline, linking straight to your site."],
];

export default function SponsorPage() {
  const mail = `mailto:${SITE.sponsorEmail}?subject=${encodeURIComponent("OpenHunt sponsorship")}&body=${encodeURIComponent("Company:\nProduct URL:\nPreferred slot (Powered by / Sponsored by):\nStart month:\n")}`;
  return (
    <div className="mx-auto max-w-[1080px] px-4 py-8 sm:px-6 lg:py-10">
      <PageHead label="Sponsorship" title="Reach engineers who ship security">
        OpenHunt is used by AppSec, DevSecOps and AI engineers while they work. Sponsor slots are static HTML cards, no ad network, no tracking pixels, no third-party JavaScript, nothing for
        ad-blockers to strip.
      </PageHead>

      <div className="grid items-start gap-8 lg:grid-cols-[1.2fr_1fr]">
        <div className="space-y-10">
          <section>
            <SectionHead>Slots</SectionHead>
            <ol className="grid gap-3">
              {SLOTS.map(([k, v], i) => (
                <li key={k} className="card-flat flex gap-3 p-4">
                  <span className="mono pt-0.5 text-[12px] font-semibold text-accent">0{i + 1}</span>
                  <div>
                    <div className="text-[16px] font-bold">{k}</div>
                    <p className="text-[13.5px] text-ink-2">{v}</p>
                  </div>
                </li>
              ))}
            </ol>
          </section>
          <section>
            <SectionHead>Audience</SectionHead>
            <ul className="grid gap-2 sm:grid-cols-2">
              {AUDIENCE.map((a) => (
                <li key={a} className="flex items-center gap-2 text-[14px] font-bold">
                  <span className="inline-flex size-5 items-center justify-center rounded-[3px] bg-ink text-paper">
                    <Check className="size-3" strokeWidth={3.5} />
                  </span>
                  {a}
                </li>
              ))}
            </ul>
          </section>
          <section>
            <SectionHead>Pricing</SectionHead>
            <div className="card-flat overflow-hidden">
              <div className="label grid grid-cols-3 border-b-2 border-ink bg-surface-2 px-4 py-2">
                <span>Monthly visits</span>
                <span>Price</span>
                <span>Notes</span>
              </div>
              {LADDER.map(([v, p, n]) => (
                <div key={v} className="grid grid-cols-3 border-b-2 border-ink px-4 py-3 text-[14px] last:border-0">
                  <span className="mono font-bold">{v}</span>
                  <span className="font-bold">{p}</span>
                  <span className="text-ink-3">{n}</span>
                </div>
              ))}
            </div>
            <p className="mt-3 text-[12.5px] text-ink-3">Only code, AI, infrastructure and security products. No people-search, spyware or offensive-for-hire offerings.</p>
          </section>
        </div>

        <aside className="space-y-5 lg:sticky lg:top-20">
          <div className="label">Book a slot</div>
          <DmOnX />
          <a href={mail} className="btn btn-secondary btn-lg w-full">
            Or email {SITE.sponsorEmail}
          </a>
          {SITE.statsUrl ? (
            <a href={SITE.statsUrl} target="_blank" rel="noopener noreferrer" className="btn btn-ghost w-full">
              Live public traffic stats ↗
            </a>
          ) : (
            <p className="text-center text-[12.5px] font-semibold text-ink-3">Public traffic stats on request.</p>
          )}
          <p className="text-[12.5px] text-ink-3">
            Delivered as a self-hosted image plus a plain <span className="mono">rel=&quot;sponsored&quot;</span> link. Measure click-throughs with your own UTM parameters.
          </p>
        </aside>
      </div>
    </div>
  );
}
