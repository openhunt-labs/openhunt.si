"use client";

import { useEffect, useState } from "react";
import { CODECS, decode, encode, magicDecode, type Codec, type MagicStep } from "@openhunt/rules-core";
import { Button, Card, CopyButton, Input, Label, Select, TextArea, cx } from "@/components/ui";
import { EXAMPLES } from "@/lib/examples";
import { useHandoff } from "@/lib/use-handoff";

interface Step {
  id: number;
  codec: Codec;
  op: "encode" | "decode";
  key?: string;
}

let nextId = 1;

export default function Encoder() {
  const [input, setInput] = useState("");
  const [steps, setSteps] = useState<Step[]>([]);
  const [outputs, setOutputs] = useState<Array<{ out?: string; err?: string }>>([]);
  const [magic, setMagic] = useState<MagicStep[] | null>(null);

  useHandoff("encoder", (h) => {
    if (h.text) {
      setInput(h.text.trim());
      magicDecode(h.text.trim()).then((m) => {
        setMagic(m);
        if (m.length) setSteps(m.map((s) => ({ id: nextId++, codec: s.codec, op: "decode" })));
      });
    }
  });

  useEffect(() => {
    let alive = true;
    (async () => {
      const res: Array<{ out?: string; err?: string }> = [];
      let cur = input;
      for (const s of steps) {
        try {
          cur = s.op === "encode" ? await encode(s.codec, cur, { xorKey: s.key }) : await decode(s.codec, cur, { xorKey: s.key });
          res.push({ out: cur });
        } catch (e) {
          res.push({ err: (e as Error).message || "Failed" });
          break;
        }
      }
      if (alive) setOutputs(res);
    })();
    return () => {
      alive = false;
    };
  }, [input, steps]);

  const add = (op: "encode" | "decode", codec: Codec) => setSteps([...steps, { id: nextId++, codec, op }]);
  const final = outputs.length && !outputs.at(-1)?.err ? outputs.at(-1)!.out! : steps.length ? "" : input;

  return (
    <div className="grid gap-6 lg:grid-cols-[1fr_1fr]">
      <div className="space-y-4">
        <div>
          <Label
            hint={
              <button className="underline underline-offset-2" onClick={() => setInput(EXAMPLES.encoded.content)}>
                Load layered sample
              </button>
            }
          >
            Input
          </Label>
          <TextArea rows={7} value={input} onChange={(e) => setInput(e.target.value)} placeholder="Paste any payload…" />
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="primary"
            disabled={!input}
            onClick={async () => {
              const m = await magicDecode(input);
              setMagic(m);
              setSteps(m.map((s) => ({ id: nextId++, codec: s.codec, op: "decode" })));
            }}
          >
            Magic auto-decode
          </Button>
          <Button onClick={() => (setSteps([]), setMagic(null))} disabled={!steps.length}>
            Clear recipe
          </Button>
        </div>
        {magic && <p className="text-xs text-ink-3">{magic.length ? `Magic peeled ${magic.length} layer${magic.length > 1 ? "s" : ""}: ${magic.map((m) => m.codec).join(" → ")}` : "Magic found no confident decoding."}</p>}
        <Card title="Add step">
          <div className="grid grid-cols-2 gap-1.5 p-3 sm:grid-cols-3">
            {CODECS.map((c) => (
              <div key={c.id} className="flex overflow-hidden rounded-md border border-line text-xs">
                <span className="flex-1 truncate px-2 py-1.5">{c.label}</span>
                <button title="Encode" className="border-l border-line px-1.5 hover:bg-bg-3" onClick={() => add("encode", c.id)}>
                  ↑
                </button>
                <button title="Decode" className="border-l border-line px-1.5 hover:bg-bg-3" onClick={() => add("decode", c.id)}>
                  ↓
                </button>
              </div>
            ))}
          </div>
          <p className="px-3 pb-3 text-[11px] text-ink-3">↑ encode · ↓ decode</p>
        </Card>
      </div>
      <div className="space-y-3">
        <Label>Recipe</Label>
        {steps.length === 0 && <p className="text-sm text-ink-3">No steps yet, add one or use Magic.</p>}
        {steps.map((s, i) => (
          <div key={s.id} className="rounded-md border border-line">
            <div className="flex items-center gap-2 border-b border-line px-3 py-1.5 text-xs">
              <span className="mono text-ink-3">{i + 1}</span>
              <Select value={s.op} onChange={(e) => setSteps(steps.map((x) => (x.id === s.id ? { ...x, op: e.target.value as Step["op"] } : x)))} className="h-7 text-xs">
                <option value="decode">Decode</option>
                <option value="encode">Encode</option>
              </Select>
              <Select value={s.codec} onChange={(e) => setSteps(steps.map((x) => (x.id === s.id ? { ...x, codec: e.target.value as Codec } : x)))} className="h-7 text-xs">
                {CODECS.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.label}
                  </option>
                ))}
              </Select>
              {s.codec === "xor" && <Input value={s.key ?? ""} onChange={(e) => setSteps(steps.map((x) => (x.id === s.id ? { ...x, key: e.target.value } : x)))} placeholder="key or 0x41" className="h-7 w-28 text-xs" />}
              <button className="ml-auto text-ink-3 hover:text-crit" onClick={() => setSteps(steps.filter((x) => x.id !== s.id))} aria-label="Remove step">
                ✕
              </button>
            </div>
            <pre className={cx("max-h-32 overflow-auto whitespace-pre-wrap break-all px-3 py-2 mono text-[12px]", outputs[i]?.err ? "text-crit" : "text-ink-2")}>{outputs[i]?.err ?? outputs[i]?.out ?? "…"}</pre>
          </div>
        ))}
        <Card title="Output" actions={final && <CopyButton text={final} />}>
          <pre className="min-h-24 whitespace-pre-wrap break-all p-4 code-area">{final}</pre>
        </Card>
      </div>
    </div>
  );
}
