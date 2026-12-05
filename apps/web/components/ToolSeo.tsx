import Link from "next/link";
import { Check } from "lucide-react";
import { SITE } from "@/lib/site";
import { categoryById, categoryHref, toolsIn, type Tool } from "@/lib/tools";
import { CatIcon } from "./icons";

function faqFor(tool: Tool): Array<[string, string]> {
  return [
    [`Is ${tool.name} free?`, "Yes. It's free and open-source (MIT) with no account, no usage limits and no watermark."],
    [
      "Is my data uploaded anywhere?",
      tool.network === "local"
        ? "No. Everything is processed inside your browser tab. The tool makes zero network requests with your content, you can verify it in DevTools or with the LOCAL indicator."
        : `No. Your content is analysed inside your browser. ${tool.networkNote ?? "Only the keyless lookups you explicitly trigger leave the tab."}`,
    ],
    ["Does it work offline?", tool.network === "local" ? "Yes. After the first visit OpenHunt is cached by a service worker, so it keeps working with the network off." : "The analysis works offline after the first visit; only the optional lookups need a connection."],
    [`What can I use ${tool.short} with?`, `Paste or drop ${tool.input}. Files are read with the browser's File API and never leave your device.`],
  ];
}

export function ToolSeo({ tool }: { tool: Tool }) {
  const cat = categoryById(tool.category);
  const related = toolsIn(tool.category).filter((t) => t.slug !== tool.slug);
  const faq = faqFor(tool);
  const url = `${SITE.url}/tools/${tool.slug}/`;
  const jsonLd = [
    {
      "@context": "https://schema.org",
      "@type": "WebApplication",
      name: tool.name,
      url,
      description: tool.description,
      applicationCategory: "SecurityApplication",
      operatingSystem: "Any (web browser)",
      isAccessibleForFree: true,
      offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
      author: { "@type": "Person", name: SITE.author, url: SITE.twitter },
    },
    {
      "@context": "https://schema.org",
      "@type": "FAQPage",
      mainEntity: faq.map(([q, a]) => ({ "@type": "Question", name: q, acceptedAnswer: { "@type": "Answer", text: a } })),
    },
    {
      "@context": "https://schema.org",
      "@type": "BreadcrumbList",
      itemListElement: [
        { "@type": "ListItem", position: 1, name: "OpenHunt", item: SITE.url },
        { "@type": "ListItem", position: 2, name: cat.name, item: `${SITE.url}${categoryHref(cat)}` },
        { "@type": "ListItem", position: 3, name: tool.name, item: url },
      ],
    },
  ];
  const steps: Array<[string, string]> = [
    ["Paste or drop", `Paste or drop ${tool.input}. It is read by your browser. Nothing is uploaded.`],
    [
      "Analyze locally",
      tool.network === "local" ? `${tool.short} runs on your own device with zero network requests.` : `${tool.short} runs on your device; only the keyless lookups you click are sent.`,
    ],
    ["Review & export", "Inspect the findings, then copy or export the results (SARIF / Markdown / JSON where available)."],
  ];

  return (
    <section className="mt-16 border-t-2 border-ink bg-paper">
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }} />
      <div className="mx-auto max-w-[960px] px-4 py-12 sm:px-6">
        <div className="label">{cat.name} tools · Free · No upload · No sign-up</div>
        <h2 className="mt-3 text-[clamp(26px,3.4vw,34px)] leading-[1.08] font-bold tracking-[-0.04em] text-balance">How to use {tool.short} for free, with no upload</h2>
        <ol className="mt-6 grid gap-4 md:grid-cols-3">
          {steps.map(([t, d], i) => (
            <li key={t} className="card-flat p-4">
              <span className="mono text-[12px] font-semibold text-accent">0{i + 1}</span>
              <h3 className="mt-2 text-[16px] font-semibold tracking-[-0.01em]">{t}</h3>
              <p className="mt-1 text-[13.5px] leading-snug text-ink-2">{d}</p>
            </li>
          ))}
        </ol>

        <p className="mt-6 flex flex-wrap items-center gap-1.5 text-[13px] font-semibold text-ink-2">
          <span className="font-semibold text-ink">Also useful for:</span>
          {tool.keywords.map((k) => (
            <span key={k} className="mono rounded-[3px] border-[1.5px] border-ink-4 px-1.5 py-0.5 text-[11px] text-ink-2">
              {k}
            </span>
          ))}
        </p>

        <ul className="mt-6 grid gap-2 sm:grid-cols-3">
          {["Free, no sign-up, no limits", "Your files never leave this device", "Works offline after the first visit"].map((b) => (
            <li key={b} className="flex items-center gap-2 text-[14px] font-bold">
              <span className="inline-flex size-5 items-center justify-center rounded-[3px] bg-ink text-paper">
                <Check className="size-3" strokeWidth={3.5} />
              </span>
              {b}
            </li>
          ))}
        </ul>

        <h2 className="mt-12 text-[22px] font-bold tracking-[-0.03em]">FAQ</h2>
        <dl className="mt-3 divide-y-2 divide-ink rounded-[var(--r-lg)] border-2 border-ink bg-surface">
          {faq.map(([q, a]) => (
            <div key={q} className="px-4 py-3.5">
              <dt className="text-[15px] font-semibold">{q}</dt>
              <dd className="mt-1 text-[14px] leading-relaxed text-ink-2">{a}</dd>
            </div>
          ))}
        </dl>

        <p className="mt-8 text-[14px] font-medium text-ink-2">
          Missing a feature or found a bug in {tool.short}? Tell me on{" "}
          <a href={SITE.twitter} target="_blank" rel="noopener noreferrer" className="font-semibold text-ink underline decoration-[1.5px] underline-offset-[3px]">
            X (@{SITE.twitterHandle})
          </a>{" "}
          or by{" "}
          <a href={`mailto:${SITE.contactEmail}?subject=${encodeURIComponent(`OpenHunt: ${tool.short}`)}`} className="font-semibold text-ink underline decoration-[1.5px] underline-offset-[3px]">
            email
          </a>
          .
        </p>

        {related.length > 0 && (
          <>
            <h2 className="mt-12 text-[22px] font-bold tracking-[-0.03em]">Related tools</h2>
            <ul className="mt-3 grid gap-3 sm:grid-cols-2">
              {related.map((t) => (
                <li key={t.slug}>
                  <Link href={`/tools/${t.slug}/`} className="card press group flex items-center gap-3 p-3">
                    <CatIcon cat={t.category} slug={t.slug} size="sm" />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[14px] font-semibold">{t.name}</span>
                    </span>
                    <span className="font-bold text-ink-3">→</span>
                  </Link>
                </li>
              ))}
            </ul>
          </>
        )}
      </div>
    </section>
  );
}
