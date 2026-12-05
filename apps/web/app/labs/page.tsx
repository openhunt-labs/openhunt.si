import type { Metadata } from "next";
import { CategoryHeader } from "@/components/Cards";
import { categoryById } from "@/lib/tools";
import { LabGrid } from "./LabGrid";

export const metadata: Metadata = {
  title: "Browser Labs: AI & Code Security",
  description: "Hands-on, zero-signup security labs that run entirely in your browser: MCP tool poisoning, indirect prompt injection, and a PR review challenge.",
  alternates: { canonical: "/labs/" },
};

export default function LabsIndex() {
  return (
    <div className="mx-auto max-w-[1280px] px-4 py-8 sm:px-6 lg:px-8 lg:py-10">
      <CategoryHeader c={categoryById("labs")} as="h1" />
      <p className="-mt-2 mb-8 max-w-2xl text-[14px] font-medium text-ink-3">
        Each lab is a deterministic simulation, no accounts, no servers, no real targets. Finish a lab to get a shareable PNG card.
      </p>
      <LabGrid />
    </div>
  );
}
