"use client";

import { useEffect, useState, useSyncExternalStore } from "react";

const DB_NAME = "openhunt";
const STORE = "kv";

let dbPromise: Promise<IDBDatabase> | null = null;
/** After an erase, reads must not silently recreate the database; only the next write does. */
let erased = false;

function openDb(): Promise<IDBDatabase> {
  dbPromise ??= new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => {
      req.result.onversionchange = () => {
        req.result.close();
        dbPromise = null;
      };
      resolve(req.result);
    };
    req.onerror = () => {
      dbPromise = null;
      reject(req.error);
    };
  });
  return dbPromise;
}

async function idbGet<T>(key: string): Promise<T | undefined> {
  if (typeof indexedDB === "undefined" || erased) return undefined;
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const req = db.transaction(STORE, "readonly").objectStore(STORE).get(key);
    req.onsuccess = () => resolve(req.result as T | undefined);
    req.onerror = () => reject(req.error);
  });
}

async function idbSet<T>(key: string, value: T): Promise<void> {
  if (typeof indexedDB === "undefined") return;
  erased = false;
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    tx.objectStore(STORE).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function eraseAllLocalData(): Promise<void> {
  try {
    localStorage.clear();
    sessionStorage.clear();
  } catch {
    /* storage disabled */
  }
  if (typeof indexedDB !== "undefined") {
    erased = true;
    if (dbPromise) {
      (await dbPromise.catch(() => null))?.close();
      dbPromise = null;
    }
    await new Promise<void>((resolve) => {
      const req = indexedDB.deleteDatabase(DB_NAME);
      req.onsuccess = req.onerror = req.onblocked = () => resolve();
    });
  }
  if ("caches" in window) {
    for (const k of await caches.keys()) await caches.delete(k);
  }
  if ("serviceWorker" in navigator) {
    for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister();
  }
  notify();
}

// Tiny pub/sub so sidebar favourites/recents update across components.
const listeners = new Set<() => void>();
let version = 0;
function notify() {
  version++;
  listeners.forEach((l) => l());
}
function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}

function useIdbList(key: string): string[] {
  const v = useSyncExternalStore(subscribe, () => version, () => 0);
  const [list, setList] = useState<string[]>([]);
  useEffect(() => {
    let alive = true;
    idbGet<string[]>(key)
      .then((x) => alive && setList(x ?? []))
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [key, v]);
  return list;
}

export const useFavorites = () => useIdbList("favorites");
export const useRecents = () => useIdbList("recents");

export async function toggleFavorite(slug: string) {
  const cur = (await idbGet<string[]>("favorites")) ?? [];
  await idbSet("favorites", cur.includes(slug) ? cur.filter((s) => s !== slug) : [...cur, slug]);
  notify();
}

export async function pushRecent(slug: string) {
  const cur = (await idbGet<string[]>("recents")) ?? [];
  await idbSet("recents", [slug, ...cur.filter((s) => s !== slug)].slice(0, 12));
  notify();
}

export async function clearList(key: "recents" | "favorites") {
  await idbSet(key, []);
  notify();
}

interface LabProgress {
  completed: boolean;
  score?: number;
  at?: number;
}

export async function saveLabProgress(slug: string, p: LabProgress) {
  const cur = (await idbGet<Record<string, LabProgress>>("labs")) ?? {};
  await idbSet("labs", { ...cur, [slug]: p });
  notify();
}

export function useLabProgress(): Record<string, LabProgress> {
  const v = useSyncExternalStore(subscribe, () => version, () => 0);
  const [p, setP] = useState<Record<string, LabProgress>>({});
  useEffect(() => {
    idbGet<Record<string, LabProgress>>("labs").then((x) => setP(x ?? {})).catch(() => {});
  }, [v]);
  return p;
}

export interface Handoff {
  tool: string;
  text?: string;
  filename?: string;
  bytes?: Uint8Array;
}

// Held in memory only: survives client-side navigation but is never written to any storage.
let pendingHandoff: Handoff | null = null;

export function setHandoff(h: Handoff) {
  pendingHandoff = h;
}

export function takeHandoff(tool: string): Handoff | null {
  if (!pendingHandoff || pendingHandoff.tool !== tool) return null;
  const h = pendingHandoff;
  pendingHandoff = null;
  return h;
}
