import type { Metadata } from "next";
import { GitBranch, Mail } from "lucide-react";
import { CoffeeButton } from "@/components/Promo";
import { DmOnX } from "@/components/Sponsors";
import { PageHead } from "@/components/ui";
import { SITE } from "@/lib/site";

export const metadata: Metadata = {
  title: "Contact",
  description: `Contact the maker of OpenHunt. DM @${SITE.twitterHandle} on X or send an email.`,
  alternates: { canonical: "/contact/" },
};

export default function ContactPage() {
  return (
    <div className="mx-auto max-w-[860px] px-4 py-8 sm:px-6 lg:py-10">
      <PageHead label="Feedback · Bugs · Sponsorships" title="Say hi">
        Found a bug, want a feature, or want to sponsor a slot? The fastest way is a DM on X.
      </PageHead>
      <div className="grid gap-4">
        <DmOnX />
        <div className="grid gap-4 sm:grid-cols-2">
          <a href={`mailto:${SITE.contactEmail}`} className="card press flex items-center gap-3 p-4">
            <span className="cat-icon size-10">
              <Mail className="size-5" strokeWidth={2.4} />
            </span>
            <span className="min-w-0">
              <span className="label block">Email</span>
              <span className="block truncate text-[15px] font-bold">{SITE.contactEmail}</span>
            </span>
          </a>
          <a href={`${SITE.github}/issues`} target="_blank" rel="noopener noreferrer" className="card press flex items-center gap-3 p-4">
            <span className="cat-icon size-10">
              <GitBranch className="size-5" strokeWidth={2.4} />
            </span>
            <span className="min-w-0">
              <span className="label block">GitHub</span>
              <span className="block truncate text-[15px] font-bold">Open an issue ↗</span>
            </span>
          </a>
        </div>
        <div className="card-flat flex flex-wrap items-center justify-between gap-3 p-4">
          <p className="text-[14px] font-semibold text-ink-2">OpenHunt is free and has no ads that track you. Coffee keeps it that way.</p>
          <CoffeeButton />
        </div>
      </div>
    </div>
  );
}
