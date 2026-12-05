import type { Metadata } from "next";
import { CategoryGrid, CategoryHeader } from "@/components/Cards";
import { PageHead } from "@/components/ui";
import { CATEGORIES, LABS, TOOLS } from "@/lib/tools";

export const metadata: Metadata = {
  title: "All Tools",
  description: "Every OpenHunt tool: code & secrets, supply chain, AI agent security, crypto & encoding, web & email forensics, threat intel. All local-first.",
  alternates: { canonical: "/tools/" },
};

export default function ToolsIndex() {
  return (
    <div className="mx-auto max-w-[1280px] px-4 py-8 sm:px-6 lg:px-8 lg:py-10">
      <PageHead label="Browse · Free · No upload · No sign-up" title={`All ${TOOLS.length + LABS.length} tools`}>
        Every tool runs inside your browser tab. Pick a category or hit <kbd className="kbd">Ctrl</kbd> <kbd className="kbd">K</kbd> to search.
      </PageHead>
      <div className="space-y-16">
        {CATEGORIES.map((c) => (
          <section key={c.id}>
            <CategoryHeader c={c} />
            <CategoryGrid c={c} />
          </section>
        ))}
      </div>
    </div>
  );
}
