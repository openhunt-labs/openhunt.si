"use client";

import { useEffect, useState } from "react";
import { Moon, Sun } from "lucide-react";
import { cx } from "./ui";

export type ThemePref = "light" | "dark" | "system";

export const THEME_INIT_SCRIPT = `(function(){try{var t=localStorage.getItem("oh-theme");var d=t==="dark"||(t==="system"&&matchMedia("(prefers-color-scheme: dark)").matches);document.documentElement.dataset.theme=d?"dark":"light"}catch(e){document.documentElement.dataset.theme="light"}})();`;

export function readThemePref(): ThemePref {
  try {
    const t = localStorage.getItem("oh-theme");
    return t === "dark" || t === "system" ? t : "light";
  } catch {
    return "light";
  }
}

export function applyTheme(pref: ThemePref) {
  const dark = pref === "dark" || (pref === "system" && matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  try {
    localStorage.setItem("oh-theme", pref);
  } catch {
    /* storage disabled */
  }
  window.dispatchEvent(new Event("oh-theme"));
}

function useIsDark() {
  const [dark, setDark] = useState(false);
  useEffect(() => {
    const read = () => setDark(document.documentElement.dataset.theme === "dark");
    read();
    window.addEventListener("oh-theme", read);
    return () => window.removeEventListener("oh-theme", read);
  }, []);
  return dark;
}

export function ThemeToggle({ className }: { className?: string }) {
  const dark = useIsDark();
  return (
    <button
      onClick={() => applyTheme(dark ? "light" : "dark")}
      aria-label={dark ? "Switch to light theme" : "Switch to dark theme"}
      title={dark ? "Light theme" : "Dark theme"}
      className={cx(
        "inline-flex size-8 items-center justify-center rounded-[var(--r)] border-2 border-ink bg-surface text-ink shadow-[var(--sh-sm)] transition-transform hover:-translate-x-px hover:-translate-y-px active:translate-x-px active:translate-y-px active:shadow-none",
        className,
      )}
    >
      {dark ? <Sun className="size-4" strokeWidth={2.5} /> : <Moon className="size-4" strokeWidth={2.5} />}
    </button>
  );
}
