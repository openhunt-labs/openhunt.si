"use client";

import { useEffect } from "react";
import { takeHandoff, type Handoff } from "./local-store";

/** Consume input routed from the home dropzone exactly once. */
export function useHandoff(tool: string, apply: (h: Handoff) => void) {
  useEffect(() => {
    const h = takeHandoff(tool);
    if (h) apply(h);
  }, [tool]);
}
