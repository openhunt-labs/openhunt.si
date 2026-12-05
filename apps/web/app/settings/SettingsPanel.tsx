"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Monitor, Moon, Sun } from "lucide-react";
import { applyTheme, readThemePref, type ThemePref } from "@/components/ThemeToggle";
import { resetSupportPopup, snoozeSupport } from "@/components/SupportPopup";
import { Button, Card, Kbd, cx } from "@/components/ui";
import { clearList, eraseAllLocalData } from "@/lib/local-store";

const THEMES: Array<{ id: ThemePref; label: string; icon: React.ReactNode }> = [
  { id: "light", label: "Light", icon: <Sun className="size-4" strokeWidth={2.5} /> },
  { id: "dark", label: "Dark", icon: <Moon className="size-4" strokeWidth={2.5} /> },
  { id: "system", label: "System", icon: <Monitor className="size-4" strokeWidth={2.5} /> },
];

function Row({ title, desc, children }: { title: string; desc: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-3 px-4 py-4 sm:flex-row sm:items-center sm:justify-between">
      <div className="min-w-0">
        <div className="text-[15px] font-semibold">{title}</div>
        <div className="text-[13px] text-ink-3">{desc}</div>
      </div>
      <div className="flex shrink-0 flex-wrap gap-2">{children}</div>
    </div>
  );
}

export function SettingsPanel() {
  const [theme, setTheme] = useState<ThemePref>("light");
  const [msg, setMsg] = useState("");
  useEffect(() => setTheme(readThemePref()), []);
  const flash = (m: string) => {
    setMsg(m);
    setTimeout(() => setMsg(""), 1800);
  };

  return (
    <div className="space-y-6">
      <Card title="Appearance">
        <Row title="Theme" desc="Follows your OS by default.">
          {THEMES.map((t) => (
            <button
              key={t.id}
              onClick={() => {
                setTheme(t.id);
                applyTheme(t.id);
              }}
              className={cx("chip", theme === t.id && "chip-on")}
            >
              {t.icon} {t.label}
            </button>
          ))}
        </Row>
      </Card>

      <Card title="Support popup">
        <div className="divide-y-2 divide-ink">
          <Row title="Coffee reminder" desc="A small bottom-right card after you've used OpenHunt for a bit. Only its snooze date is stored, locally.">
            <Button size="sm" onClick={() => (resetSupportPopup(), flash("Popup will show again"))}>
              Show again
            </Button>
            <Button size="sm" onClick={() => (snoozeSupport(365), flash("Hidden for a year"))}>
              Hide for a year
            </Button>
          </Row>
        </div>
      </Card>

      <Card title="Local data">
        <div className="divide-y-2 divide-ink">
          <Row title="Recent & favorites" desc="Kept in IndexedDB on this device only.">
            <Button size="sm" onClick={() => (clearList("recents"), flash("Recent cleared"))}>
              Clear recent
            </Button>
            <Button size="sm" onClick={() => (clearList("favorites"), flash("Favorites cleared"))}>
              Clear favorites
            </Button>
          </Row>
          <Row title="Erase everything" desc="Wipes IndexedDB, local/session storage, the offline cache and the service worker.">
            <Button size="sm" variant="danger" onClick={async () => (await eraseAllLocalData(), flash("All local data erased"))}>
              Erase all local data
            </Button>
          </Row>
        </div>
      </Card>

      <Card title="Keyboard shortcuts">
        <ul className="divide-y-2 divide-ink text-[14px] font-semibold">
          {[
            [["Ctrl", "K"], "Search"],
            [["Ctrl", "O"], "Open a file (dashboard)"],
            [["Ctrl", "V"], "Paste & auto-detect (dashboard)"],
            [["Esc"], "Close dialogs"],
          ].map(([keys, label]) => (
            <li key={label as string} className="flex items-center justify-between px-4 py-2.5">
              {label as string}
              <span className="flex gap-1">
                {(keys as string[]).map((k) => (
                  <Kbd key={k}>{k}</Kbd>
                ))}
              </span>
            </li>
          ))}
        </ul>
      </Card>

      <p className="text-[13px] font-medium text-ink-3">
        Want the proof? See the{" "}
        <Link href="/privacy/" className="font-semibold text-ink underline decoration-[1.5px] underline-offset-2">
          privacy checks
        </Link>
        .
      </p>
      {msg && (
        <div role="status" className="anim-rise fixed start-1/2 bottom-24 z-[160] -translate-x-1/2 rounded-[var(--r)] border-2 border-ink bg-ink px-4 py-2 text-[13px] font-medium text-paper shadow-[var(--sh)] lg:bottom-8">
          {msg}
        </div>
      )}
    </div>
  );
}
