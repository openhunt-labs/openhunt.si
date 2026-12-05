"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { ScanRequest, ScanResponse } from "@/workers/scan.worker";

export function useScanWorker() {
  const worker = useRef<Worker | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ScanResponse | null>(null);

  useEffect(() => () => worker.current?.terminate(), []);

  const run = useCallback((req: ScanRequest) => {
    worker.current?.terminate();
    const w = new Worker(new URL("../workers/scan.worker.ts", import.meta.url), { type: "module" });
    worker.current = w;
    setBusy(true);
    w.onmessage = (e: MessageEvent<ScanResponse>) => {
      setResult(e.data);
      setBusy(false);
      w.terminate();
    };
    w.onerror = (e) => {
      setResult({ files: [], scannedFiles: 0, skippedFiles: 0, rulesChecked: 0, ms: 0, error: e.message || "Worker failed" });
      setBusy(false);
    };
    w.postMessage(req, req.bytes ? [req.bytes.buffer] : []);
  }, []);

  return { run, busy, result, reset: () => setResult(null) };
}
