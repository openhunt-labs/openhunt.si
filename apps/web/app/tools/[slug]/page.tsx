import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { ToolFrame } from "@/components/ToolFrame";
import { ToolSeo } from "@/components/ToolSeo";
import { TOOLS, toolBySlug } from "@/lib/tools";

export const dynamicParams = false;

export function generateStaticParams() {
  return TOOLS.map((t) => ({ slug: t.slug }));
}

export async function generateMetadata({ params }: { params: Promise<{ slug: string }> }): Promise<Metadata> {
  const { slug } = await params;
  const tool = toolBySlug(slug);
  if (!tool) return {};
  return {
    title: tool.name,
    description: `${tool.description} Runs locally in your browser, zero uploads.`,
    keywords: tool.keywords,
    alternates: { canonical: `/tools/${slug}/` },
  };
}

export default async function ToolPage({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  const tool = toolBySlug(slug);
  if (!tool) notFound();
  return (
    <>
      <ToolFrame slug={slug} />
      <ToolSeo tool={tool} />
    </>
  );
}
