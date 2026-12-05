import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { CategoryGrid, CategoryHeader } from "@/components/Cards";
import { CATEGORIES, categoryHref } from "@/lib/tools";

export const dynamicParams = false;

const PAGES = CATEGORIES.filter((c) => c.id !== "labs");
const bySlug = (slug: string) => PAGES.find((c) => c.slug === slug);

export function generateStaticParams() {
  return PAGES.map((c) => ({ category: c.slug }));
}

export async function generateMetadata({ params }: { params: Promise<{ category: string }> }): Promise<Metadata> {
  const c = bySlug((await params).category);
  if (!c) return {};
  return {
    title: `${c.name}: free, local ${c.title.toLowerCase()}`,
    description: `${c.blurb} Free, no upload, no sign-up, runs entirely in your browser.`,
    alternates: { canonical: categoryHref(c) },
  };
}

export default async function CategoryPage({ params }: { params: Promise<{ category: string }> }) {
  const c = bySlug((await params).category);
  if (!c) notFound();
  return (
    <div className="mx-auto max-w-[1280px] px-4 py-8 sm:px-6 lg:px-8 lg:py-10">
      <CategoryHeader c={c} as="h1" />
      <CategoryGrid c={c} />
    </div>
  );
}
