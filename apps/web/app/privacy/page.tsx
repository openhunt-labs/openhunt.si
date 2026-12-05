import type { Metadata } from "next";
import Link from "next/link";
import { PageHead, SectionHead } from "@/components/ui";
import { CatIcon } from "@/components/icons";
import { TOOLS } from "@/lib/tools";
import { PrivacyChecks } from "./PrivacyChecks";

export const metadata: Metadata = {
  title: "Privacy & Zero Retention",
  description: "How OpenHunt works without servers: the browser APIs we use, live capability checks, and a one-click button to erase all local data.",
  alternates: { canonical: "/privacy/" },
};

const APIS: Array<[string, string]> = [
  ["File API / FileReader", "Read files you drop, in memory. Never uploaded."],
  ["Web Workers", "Run heavy scans (SAST, secrets, zip archives) off the main thread."],
  ["Web Crypto (SubtleCrypto)", "SHA-256 hashing, JWT signature verification and HMAC signing."],
  ["WebAssembly", "Not used today. Reserved for future parsers such as Tree-sitter."],
  ["IndexedDB", "Stores only favorites, recents and lab completion, never your inputs."],
  ["localStorage", "Stores only UI preferences: theme, sidebar collapsed state and the coffee-popup snooze date."],
  ["sessionStorage", "Counts seconds of active use in this tab so the coffee popup isn't shown instantly. Cleared when the tab closes."],
  ["Canvas", "Renders lab score cards as PNGs locally."],
  ["Service Worker + Cache Storage", "Caches the app shell so tools work offline."],
  ["PerformanceObserver (Resource Timing)", "Powers the LOCAL pill in the top bar, which lists every external host this tab contacted."],
];

export default function PrivacyPage() {
  const keyless = TOOLS.filter((t) => t.network !== "local");
  return (
    <div className="mx-auto max-w-[960px] px-4 py-8 sm:px-6 lg:py-10">
      <PageHead label="Zero retention" title="Your data never leaves this tab">
        OpenHunt is a static site. There is no backend, no database, no account system, no analytics script and no ad network. Everything you paste or drop is processed by JavaScript on your
        device and disappears when you close the tab.
      </PageHead>

      <section>
        <SectionHead>Live checks</SectionHead>
        <PrivacyChecks />
      </section>

      <section className="mt-12">
        <SectionHead>Browser APIs we use</SectionHead>
        <dl className="card-flat divide-y-2 divide-ink">
          {APIS.map(([k, v]) => (
            <div key={k} className="grid gap-1 px-4 py-3 sm:grid-cols-[260px_1fr]">
              <dt className="mono text-[12.5px] font-bold">{k}</dt>
              <dd className="text-[14px] text-ink-2">{v}</dd>
            </div>
          ))}
        </dl>
      </section>

      <section className="mt-12">
        <SectionHead>Opt-in keyless lookups</SectionHead>
        <p className="mb-4 text-[15px] leading-relaxed text-ink-2">
          A few tools can query public, keyless APIs, but <b className="text-ink">only when you click the lookup button</b>, directly from your browser (no OpenHunt proxy). Only the minimum is sent:
          package names and versions, a domain name, or a file hash, never file contents.
        </p>
        <ul className="grid gap-3">
          {keyless.map((t) => (
            <li key={t.slug}>
              <Link href={`/tools/${t.slug}/`} className="card press flex items-start gap-3 p-3.5">
                <CatIcon cat={t.category} slug={t.slug} size="sm" />
                <span className="min-w-0">
                  <span className="block text-[14px] font-semibold">{t.name}</span>
                  {t.networkNote && <span className="block text-[13px] text-ink-3">{t.networkNote}</span>}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      </section>

      <section className="prose-oh mt-12">
        <SectionHead>Hosting</SectionHead>
        <p>
          Static files are served by Cloudflare Pages, which, like any host, sees standard request metadata (IP, user agent) for the pages themselves. A strict Content-Security-Policy limits
          outbound connections to the keyless APIs listed above. Sponsor cards are plain links with local images: no pixels, no third-party scripts.
        </p>
        <p>The code is open source, verify these claims yourself.</p>
      </section>
    </div>
  );
}
