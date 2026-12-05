"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { cx } from "./ui";

/**
 * Watches the Resource Timing API for any request that leaves this origin.
 * Keyless lookups the user explicitly triggers (OSV, DoH, RDAP, CIRCL) are listed by host.
 */
function useExternalRequests(): string[] {
  const [hosts, setHosts] = useState<string[]>([]);
  useEffect(() => {
    const seen = new Set<string>();
    const consider = (name: string) => {
      try {
        const u = new URL(name, location.href);
        if (u.origin !== location.origin && /^https?:$/.test(u.protocol) && !seen.has(u.host)) {
          seen.add(u.host);
          setHosts([...seen]);
        }
      } catch {
        /* ignore */
      }
    };
    performance.getEntriesByType("resource").forEach((e) => consider(e.name));
    const obs = new PerformanceObserver((list) => list.getEntries().forEach((e) => consider(e.name)));
    obs.observe({ type: "resource", buffered: true });
    return () => obs.disconnect();
  }, []);
  return hosts;
}

export function LocalPill() {
  const hosts = useExternalRequests();
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const clean = hosts.length === 0;

  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => !box.current?.contains(e.target as Node) && setOpen(false);
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", esc);
    return () => {
      document.removeEventListener("mousedown", close);
      document.removeEventListener("keydown", esc);
    };
  }, [open]);

  return (
    <div ref={box} className="relative">
      <button
        onClick={() => setOpen(!open)}
        aria-expanded={open}
        title={clean ? "Everything runs on this device" : `Keyless lookups you triggered: ${hosts.join(", ")}`}
        className={cx(
          "mono inline-flex h-8 items-center gap-2 rounded-[var(--r)] border-2 border-ink bg-surface px-2.5 text-[11px] font-semibold tracking-[0.04em] uppercase",
        )}
      >
        <span className={cx("pulse-dot size-2 rounded-full", clean ? "bg-signal" : "bg-med")} />
        {clean ? "Local" : `${hosts.length} lookup${hosts.length > 1 ? "s" : ""}`}
      </button>
      {open && (
        <div className="anim-rise absolute end-0 top-[calc(100%+8px)] z-50 w-[300px] rounded-[var(--r-lg)] border-2 border-ink bg-surface p-4 shadow-[var(--sh-lg)]">
          <div className="label mb-1.5">Network</div>
          {clean ? (
            <p className="text-[13px] leading-snug">Everything runs on this device. No requests have left this tab, and nothing you paste is uploaded.</p>
          ) : (
            <>
              <p className="text-[13px] leading-snug">Your content stayed local. These keyless lookups were sent because you asked for them:</p>
              <ul className="mt-2 space-y-1">
                {hosts.map((h) => (
                  <li key={h} className="mono rounded-[3px] border-[1.5px] border-ink-4 bg-field px-2 py-1 text-[11.5px]">
                    {h}
                  </li>
                ))}
              </ul>
            </>
          )}
          <Link href="/privacy/" onClick={() => setOpen(false)} className="mt-3 inline-block text-[12px] font-semibold underline decoration-[1.5px] underline-offset-[3px]">
            How we prove it →
          </Link>
        </div>
      )}
    </div>
  );
}
