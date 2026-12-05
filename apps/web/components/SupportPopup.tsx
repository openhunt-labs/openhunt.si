"use client";

import { useEffect, useState } from "react";
import { Coffee, X } from "lucide-react";
import { CoffeeButton, RESULT_EVENT } from "./Promo";

const SNOOZE_KEY = "oh-support-snooze";
const ACTIVE_KEY = "oh-active-seconds";
/** Seconds of visible time on the site (across pages, per tab session) before the popup appears. */
const SHOW_AFTER_S = 40;
/** Delay after a tool produced a result, so the user sees the result first. */
const AFTER_RESULT_MS = 6000;
const DAY = 86_400_000;

export function snoozeSupport(days: number) {
  try {
    localStorage.setItem(SNOOZE_KEY, String(Date.now() + days * DAY));
  } catch {
    /* storage disabled */
  }
}

export function resetSupportPopup() {
  try {
    localStorage.removeItem(SNOOZE_KEY);
    sessionStorage.removeItem(ACTIVE_KEY);
  } catch {
    /* storage disabled */
  }
}

function snoozed() {
  try {
    return Number(localStorage.getItem(SNOOZE_KEY) ?? 0) > Date.now();
  } catch {
    return true;
  }
}

export function SupportPopup() {
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (snoozed()) return;
    let shown = false;
    let resultTimer: ReturnType<typeof setTimeout> | undefined;
    const show = () => {
      if (shown || snoozed()) return;
      shown = true;
      setOpen(true);
    };

    let active = 0;
    try {
      active = Number(sessionStorage.getItem(ACTIVE_KEY) ?? 0);
    } catch {
      /* storage disabled */
    }
    const tick = setInterval(() => {
      if (document.visibilityState !== "visible") return;
      active += 1;
      try {
        sessionStorage.setItem(ACTIVE_KEY, String(active));
      } catch {
        /* storage disabled */
      }
      if (active >= SHOW_AFTER_S) show();
    }, 1000);

    const onResult = () => {
      clearTimeout(resultTimer);
      resultTimer = setTimeout(show, AFTER_RESULT_MS);
    };
    window.addEventListener(RESULT_EVENT, onResult);
    return () => {
      clearInterval(tick);
      clearTimeout(resultTimer);
      window.removeEventListener(RESULT_EVENT, onResult);
    };
  }, []);

  if (!open) return null;
  const dismiss = (days: number) => {
    snoozeSupport(days);
    setOpen(false);
  };

  return (
    <aside
      role="dialog"
      aria-labelledby="support-popup-title"
      className="anim-rise fixed end-5 bottom-5 z-[150] w-[min(360px,calc(100vw-24px))] rounded-[var(--r-lg)] border-2 border-ink bg-surface p-4 shadow-[var(--sh-lg)] max-lg:end-3 max-lg:bottom-20"
    >
      <button
        onClick={() => dismiss(7)}
        aria-label="Close"
        className="absolute end-3 top-3 inline-flex size-8 items-center justify-center rounded-[var(--r)] border-2 border-transparent text-ink-2 hover:border-ink hover:bg-surface-2 hover:text-ink"
      >
        <X className="size-4" strokeWidth={2.5} />
      </button>
      <div className="flex items-start gap-3 pe-8">
        <span className="inline-flex size-10 shrink-0 items-center justify-center rounded-[var(--r)] border-2 border-ink bg-accent text-[#141413]">
          <Coffee className="size-5" strokeWidth={2.5} />
        </span>
        <div className="min-w-0">
          <h2 id="support-popup-title" className="text-[17px] leading-tight font-bold tracking-[-0.02em]">
            Enjoying OpenHunt?
          </h2>
          <p className="mt-1 text-[13px] leading-snug text-ink-2">Support me on Buy Me a Coffee so I can keep it free forever. No sign-up, no uploads.</p>
        </div>
      </div>
      <div className="mt-4 flex flex-wrap gap-2">
        <CoffeeButton size="sm" onClick={() => dismiss(30)} />
        <button onClick={() => dismiss(3)} className="btn btn-ghost h-9">
          Maybe later
        </button>
      </div>
    </aside>
  );
}
