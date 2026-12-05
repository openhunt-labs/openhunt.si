"use client";

import { useRef, useState } from "react";
import { EXAMPLES } from "@/lib/examples";
import { formatBytes } from "@/lib/download";
import { Button, TextArea, cx } from "./ui";

interface SourceInputProps {
  value: string;
  onChange: (v: string, filename?: string) => void;
  /** Called for dropped/chosen files. Return true if handled (e.g. binary), otherwise the text is loaded. */
  onFile?: (file: File, bytes: Uint8Array) => boolean | void;
  examples?: string[];
  placeholder?: string;
  rows?: number;
  accept?: string;
  filename?: string;
  label?: string;
}

export function SourceInput({ value, onChange, onFile, examples = [], placeholder, rows = 14, accept, filename, label = "Input" }: SourceInputProps) {
  const [drag, setDrag] = useState(false);
  const ref = useRef<HTMLInputElement>(null);

  const handle = async (f: File) => {
    const bytes = new Uint8Array(await f.arrayBuffer());
    if (onFile?.(f, bytes)) return;
    onChange(new TextDecoder().decode(bytes), f.name);
  };

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs">
          <span className="label">{label}</span>
          {filename && <span className="mono text-ink-3">{filename}</span>}
          {value && <span className="mono text-ink-3">{formatBytes(new Blob([value]).size)}</span>}
        </div>
        <div className="flex flex-wrap items-center gap-1">
          {examples.map((id) => (
            <Button key={id} size="sm" variant="ghost" onClick={() => onChange(EXAMPLES[id].content, EXAMPLES[id].filename)}>
              <span className="mono text-[11px]">{EXAMPLES[id].label}</span>
            </Button>
          ))}
          <Button size="sm" variant="ghost" onClick={() => ref.current?.click()}>
            Open file
          </Button>
          {value && (
            <Button size="sm" variant="ghost" onClick={() => onChange("", undefined)}>
              Clear
            </Button>
          )}
          <input
            ref={ref}
            type="file"
            accept={accept}
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) handle(f);
              e.target.value = "";
            }}
          />
        </div>
      </div>
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDrag(true);
        }}
        onDragLeave={() => setDrag(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDrag(false);
          const f = e.dataTransfer.files?.[0];
          if (f) handle(f);
        }}
        className={cx("rounded-[var(--r)]", drag && "shadow-[var(--sh-lg)]")}
      >
        <TextArea value={value} onChange={(e) => onChange(e.target.value, filename)} rows={rows} placeholder={placeholder ?? "Paste here or drop a file, it never leaves your browser."} />
      </div>
    </div>
  );
}
