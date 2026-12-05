"use client";

import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { ArrowRight, ClipboardPaste, Upload } from "lucide-react";
import { detect, type TriageResult } from "@openhunt/triage-detect";
import { EXAMPLES, HERO_PILLS } from "@/lib/examples";
import { setHandoff } from "@/lib/local-store";
import { toolBySlug } from "@/lib/tools";
import { Kbd, cx } from "./ui";

const TEXT_LIMIT = 4 * 1024 * 1024;

const isEditable = (el: Element | null) => !!el && (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || (el as HTMLElement).isContentEditable);

export function Dropzone() {
  const router = useRouter();
  const [drag, setDrag] = useState(false);
  const [typing, setTyping] = useState(false);
  const [text, setText] = useState("");
  const [result, setResult] = useState<TriageResult | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const areaRef = useRef<HTMLTextAreaElement>(null);

  const route = (r: TriageResult, payload: { text?: string; filename?: string; bytes?: Uint8Array }) => {
    if (!r.tool) return;
    setHandoff({ tool: r.tool, ...payload });
    router.push(`/tools/${r.tool}/`);
  };

  const routeText = (v: string, filename?: string) => {
    if (v.trim()) route(detect(v, filename), { text: v, filename });
  };

  const onText = (v: string) => {
    setText(v);
    setResult(v.trim() ? detect(v) : null);
  };

  const onFile = async (f: File) => {
    const buf = new Uint8Array(await f.arrayBuffer());
    const head = new TextDecoder("utf-8", { fatal: false }).decode(buf.subarray(0, 65536));
    const r = detect(head, f.name);
    const isZip = /\.zip$/i.test(f.name);
    const isBinary = isZip || r.tool === "file-triage" || /[\ufffd\u0000]/.test(head.slice(0, 2048));
    if (!isBinary) {
      route(r, { filename: f.name, text: buf.length > TEXT_LIMIT ? head : new TextDecoder().decode(buf) });
      return;
    }
    route({ ...r, tool: isZip ? "code-preflight" : "file-triage" }, { filename: f.name, bytes: buf });
  };

  const onPasteClick = async () => {
    try {
      const v = await navigator.clipboard.readText();
      if (v.trim()) return routeText(v);
    } catch {
      /* permission denied or unsupported: fall back to the text box */
    }
    setTyping(true);
    setTimeout(() => areaRef.current?.focus(), 10);
  };

  // Page-level shortcuts while the dashboard is open: Ctrl/⌘+O, paste anywhere, drop anywhere.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "o") {
        e.preventDefault();
        fileRef.current?.click();
      }
    };
    const onPaste = (e: ClipboardEvent) => {
      if (isEditable(document.activeElement) || document.querySelector('[role="dialog"][aria-label="Search"]')) return;
      const f = e.clipboardData?.files?.[0];
      if (f) return void onFile(f);
      const v = e.clipboardData?.getData("text") ?? "";
      if (v.trim()) {
        e.preventDefault();
        routeText(v);
      }
    };
    let depth = 0;
    const onEnter = (e: DragEvent) => {
      if (!e.dataTransfer?.types.includes("Files")) return;
      depth++;
      setDrag(true);
    };
    const onLeave = () => {
      depth = Math.max(0, depth - 1);
      if (!depth) setDrag(false);
    };
    const onOver = (e: DragEvent) => e.preventDefault();
    const onDrop = (e: DragEvent) => {
      e.preventDefault();
      depth = 0;
      setDrag(false);
      const f = e.dataTransfer?.files?.[0];
      if (f) onFile(f);
      else {
        const v = e.dataTransfer?.getData("text") ?? "";
        if (v.trim()) routeText(v);
      }
    };
    window.addEventListener("keydown", onKey);
    window.addEventListener("paste", onPaste);
    window.addEventListener("dragenter", onEnter);
    window.addEventListener("dragleave", onLeave);
    window.addEventListener("dragover", onOver);
    window.addEventListener("drop", onDrop);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("paste", onPaste);
      window.removeEventListener("dragenter", onEnter);
      window.removeEventListener("dragleave", onLeave);
      window.removeEventListener("dragover", onOver);
      window.removeEventListener("drop", onDrop);
    };
  }, []);

  const tool = result ? toolBySlug(result.tool) : undefined;

  return (
    <>
      <div data-drag={drag} className="dropzone p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="label">Universal input</span>
          <span className="label flex items-center gap-1.5">
            <span className="size-1.5 rounded-full bg-signal" /> Nothing leaves this device
          </span>
        </div>
        <h2 className="mt-3 text-[22px] leading-tight font-bold tracking-[-0.03em]">Drop a file or paste anything</h2>
        <p className="mt-1 text-[14px] text-ink-3">We detect what it is locally and open the right tool.</p>

        <div className="mt-5 flex flex-wrap items-center gap-2.5">
          <button onClick={() => fileRef.current?.click()} className="btn btn-primary btn-lg">
            <Upload className="size-4" strokeWidth={2.2} /> Choose file
          </button>
          <button onClick={onPasteClick} className="btn btn-secondary btn-lg">
            <ClipboardPaste className="size-4" strokeWidth={2.2} /> Paste
            <span className="hidden items-center gap-1 sm:inline-flex">
              <Kbd>Ctrl</Kbd>
              <Kbd>V</Kbd>
            </span>
          </button>
          <button onClick={() => (setTyping(!typing), setTimeout(() => areaRef.current?.focus(), 10))} className="px-1 text-[13px] font-medium text-ink-2 underline decoration-[1.5px] underline-offset-[3px] hover:text-ink">
            {typing ? "Hide text box" : "or type it"}
          </button>
        </div>

        <div className="mt-5 flex flex-wrap items-center gap-1.5 border-t-2 border-dashed border-ink-4/60 pt-4">
          <span className="label me-1">Try</span>
          {HERO_PILLS.map((id) => {
            const ex = EXAMPLES[id];
            return (
              <button
                key={id}
                title={`Open the ${ex.label} example`}
                onClick={() => routeText(ex.content, ex.filename)}
                className="mono rounded-[3px] border-[1.5px] border-ink-4 px-1.5 py-[2px] text-[11px] text-ink-2 transition-colors hover:border-ink hover:bg-ink hover:text-paper"
              >
                {ex.label}
              </button>
            );
          })}
        </div>

        {typing && (
          <div className="anim-rise mt-4 rounded-[var(--r)] border-2 border-ink bg-field">
            <textarea
              ref={areaRef}
              value={text}
              onChange={(e) => onText(e.target.value)}
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && result?.tool) route(result, { text });
              }}
              spellCheck={false}
              rows={5}
              placeholder="Paste a JWT, mcp.json, PR diff, lockfile, .eml, headers, IOCs, logs…"
              className="code-area block w-full resize-y rounded-t-[var(--r)] bg-transparent p-3 outline-none placeholder:font-sans placeholder:text-[14px] placeholder:text-ink-4"
            />
            <div className="flex flex-wrap items-center justify-between gap-2 border-t-2 border-ink px-3 py-2">
              <span className="text-[12.5px]">
                {result && result.type !== "unknown" && tool ? (
                  <>
                    Detected <b>{result.label}</b> → {tool.short}
                  </>
                ) : result ? (
                  "No strong signal, will run the secret scanner."
                ) : (
                  <span className="text-ink-3">Waiting for input…</span>
                )}
              </span>
              <button disabled={!result?.tool} onClick={() => result && route(result, { text })} className="btn btn-primary btn-sm">
                Analyze locally <ArrowRight className="size-3.5" strokeWidth={2.6} />
              </button>
            </div>
          </div>
        )}
        <input
          ref={fileRef}
          type="file"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) onFile(f);
            e.target.value = "";
          }}
        />
      </div>
      {drag && (
        <div className="pointer-events-none fixed inset-3 z-[300] flex items-center justify-center rounded-[var(--r-lg)] border-2 border-dashed border-ink bg-[color-mix(in_srgb,var(--paper)_80%,transparent)] backdrop-blur-[2px]">
          <span className="rounded-[var(--r-lg)] border-2 border-ink bg-accent px-6 py-4 text-[22px] font-bold tracking-[-0.03em] text-[#141413] shadow-[var(--sh-lg)]">Drop to analyze locally</span>
        </div>
      )}
    </>
  );
}
