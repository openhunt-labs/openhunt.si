import type { MetadataRoute } from "next";
import { SITE } from "@/lib/site";
import { CATEGORIES, LABS, TOOLS, categoryHref } from "@/lib/tools";

export const dynamic = "force-static";

export default function sitemap(): MetadataRoute.Sitemap {
  const paths = [
    "/",
    "/tools/",
    ...CATEGORIES.map(categoryHref),
    "/privacy/",
    "/sponsor/",
    "/agent/",
    "/contact/",
    ...TOOLS.map((t) => `/tools/${t.slug}/`),
    ...LABS.map((l) => `/labs/${l.slug}/`),
  ];
  return [...new Set(paths)].map((p) => ({ url: `${SITE.url}${p}`, changeFrequency: "weekly", priority: p === "/" ? 1 : p.startsWith("/tools/") && p !== "/tools/" ? 0.8 : 0.6 }));
}
