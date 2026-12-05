"use client";

import { useEffect, useState } from "react";
import { Button } from "@/components/ui";
import { eraseAllLocalData } from "@/lib/local-store";

type Status = "checking" | "ok" | "missing";

async function checkWorker(): Promise<boolean> {
  if (typeof Worker === "undefined") return false;
  try {
    const url = URL.createObjectURL(new Blob(["postMessage(21*2)"], { type: "text/javascript" }));
    const w = new Worker(url);
    const ok = await new Promise<boolean>((res) => {
      const t = setTimeout(() => res(false), 1500);
      w.onmessage = (e) => (clearTimeout(t), res(e.data === 42));
      w.onerror = () => (clearTimeout(t), res(false));
    });
    w.terminate();
    URL.revokeObjectURL(url);
    return ok;
  } catch {
    return false;
  }
}

async function checkCrypto(): Promise<boolean> {
  try {
    const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("openhunt"));
    return d.byteLength === 32;
  } catch {
    return false;
  }
}

function checkWasm(): boolean {
  try {
    const bytes = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]);
    return typeof WebAssembly === "object" && WebAssembly.validate(bytes);
  } catch {
    return false;
  }
}

async function checkIdb(): Promise<boolean> {
  if (typeof indexedDB === "undefined") return false;
  return new Promise((res) => {
    try {
      const r = indexedDB.open("openhunt-probe");
      r.onsuccess = () => {
        r.result.close();
        indexedDB.deleteDatabase("openhunt-probe");
        res(true);
      };
      r.onerror = () => res(false);
    } catch {
      res(false);
    }
  });
}

const CHECKS: Array<[string, string, () => Promise<boolean> | boolean]> = [
  ["Web Workers", "Background scanning threads", checkWorker],
  ["Web Crypto", "SHA-256 / signature verification", checkCrypto],
  ["WebAssembly", "Fast native parsers", checkWasm],
  ["IndexedDB", "Favorites, recents & lab progress", checkIdb],
  ["Service Worker", "Offline support", () => "serviceWorker" in navigator],
];

export function PrivacyChecks() {
  const [status, setStatus] = useState<Status[]>(CHECKS.map(() => "checking"));
  const [erased, setErased] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    CHECKS.forEach(([, , fn], i) => {
      Promise.resolve(fn()).then((ok) => setStatus((s) => s.map((x, j) => (j === i ? (ok ? "ok" : "missing") : x))));
    });
  }, []);

  return (
    <div className="space-y-4">
      <ul className="card-flat divide-y-2 divide-ink">
        {CHECKS.map(([name, desc], i) => (
          <li key={name} className="flex items-center justify-between gap-3 px-4 py-3">
            <div>
              <div className="text-[14px] font-semibold">{name}</div>
              <div className="text-[12.5px] text-ink-3">{desc}</div>
            </div>
            <span
              className={`label flex items-center gap-1.5 ${status[i] === "ok" ? "text-signal" : status[i] === "missing" ? "text-med" : ""}`}
            >
              <span className={`size-1.5 rounded-full ${status[i] === "ok" ? "bg-signal" : status[i] === "missing" ? "bg-med" : "bg-ink-4"}`} />
              {status[i] === "ok" ? "Available" : status[i] === "missing" ? "Unavailable" : "Checking…"}
            </span>
          </li>
        ))}
      </ul>
      <div className="card-flat flex flex-wrap items-center gap-3 p-4">
        <div className="flex-1">
          <div className="text-[15px] font-semibold">Erase all local data</div>
          <div className="text-[12.5px] text-ink-3">Clears IndexedDB (favorites, recents, lab progress), localStorage, sessionStorage, offline caches and the service worker.</div>
        </div>
        <Button
          variant="danger"
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            try {
              await eraseAllLocalData();
              setErased(`Erased at ${new Date().toLocaleTimeString()}.`);
            } catch (e) {
              setErased(`Partial erase: ${(e as Error).message}`);
            } finally {
              setBusy(false);
            }
          }}
        >
          Erase All Local Data
        </Button>
        {erased && <p className="w-full text-xs text-signal">{erased}</p>}
      </div>
    </div>
  );
}
