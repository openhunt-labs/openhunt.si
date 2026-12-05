"use client";

import dynamic from "next/dynamic";
import type { ComponentType } from "react";
import { Spinner } from "@/components/ui";

const loading = () => (
  <div className="flex h-60 items-center justify-center">
    <Spinner />
  </div>
);

const LAB_COMPONENTS: Record<string, ComponentType> = {
  "mcp-poisoning": dynamic(() => import("./McpPoisoningLab"), { ssr: false, loading }),
  "prompt-injection": dynamic(() => import("./PromptInjectionLab"), { ssr: false, loading }),
  "pr-review": dynamic(() => import("./PrReviewLab"), { ssr: false, loading }),
};

export function LabLoader({ slug }: { slug: string }) {
  const Comp = LAB_COMPONENTS[slug];
  return Comp ? <Comp /> : null;
}
