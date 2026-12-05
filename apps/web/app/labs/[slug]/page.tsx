import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { LabLoader } from "@/labs/LabLoader";
import { LABS, labBySlug } from "@/lib/tools";

export const dynamicParams = false;

export function generateStaticParams() {
  return LABS.map((l) => ({ slug: l.slug }));
}

export async function generateMetadata({ params }: { params: Promise<{ slug: string }> }): Promise<Metadata> {
  const { slug } = await params;
  const lab = labBySlug(slug);
  if (!lab) return {};
  return {
    title: `${lab.name} · Browser Lab`,
    description: `${lab.description} Free, no signup, 100% in your browser.`,
    keywords: lab.keywords,
    alternates: { canonical: `/labs/${slug}/` },
  };
}

export default async function LabPage({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  if (!labBySlug(slug)) notFound();
  return <LabLoader slug={slug} />;
}
