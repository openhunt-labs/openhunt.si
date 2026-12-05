"use client";

import { useEffect, useRef } from "react";
import { Button } from "@/components/ui";
import { SITE } from "@/lib/site";
import { downloadBlob } from "@/lib/download";

const MARK = new Path2D("M5 11V7a2 2 0 0 1 2-2h4M21 5h4a2 2 0 0 1 2 2v4M27 21v4a2 2 0 0 1-2 2h-4M11 27H7a2 2 0 0 1-2-2v-4");

function drawCard(c: HTMLCanvasElement, title: string, subtitle: string, score: string, detail: string) {
  const W = 1200, H = 630;
  c.width = W;
  c.height = H;
  const g = c.getContext("2d")!;
  const INK = "#141413";
  g.fillStyle = "#f3f1ec";
  g.fillRect(0, 0, W, H);
  g.strokeStyle = "rgba(20,20,19,0.05)";
  g.lineWidth = 2;
  for (let x = -H; x < W; x += 16) {
    g.beginPath();
    g.moveTo(x, H);
    g.lineTo(x + H, 0);
    g.stroke();
  }

  const box = (x: number, y: number, w: number, h: number, fill: string, shadow = 8) => {
    g.fillStyle = INK;
    g.fillRect(x + shadow, y + shadow, w, h);
    g.fillStyle = fill;
    g.fillRect(x, y, w, h);
    g.lineWidth = 4;
    g.strokeStyle = INK;
    g.strokeRect(x, y, w, h);
  };

  box(48, 48, W - 104, H - 104, "#fbfaf7", 8);

  box(84, 84, 64, 64, INK, 0);
  g.save();
  g.translate(94, 94);
  g.scale(1.4, 1.4);
  g.strokeStyle = "#fbfaf7";
  g.lineWidth = 3;
  g.lineCap = "round";
  g.lineJoin = "round";
  g.stroke(MARK);
  g.fillStyle = "#ff5a1f";
  g.beginPath();
  g.arc(16, 16, 4.5, 0, Math.PI * 2);
  g.fill();
  g.restore();

  const sans = getComputedStyle(document.body).fontFamily || "sans-serif";
  g.fillStyle = INK;
  g.font = `700 34px ${sans}`;
  g.fillText("OpenHunt", 170, 128);
  g.font = `700 15px ui-monospace, monospace`;
  g.fillStyle = "#6e6b64";
  g.fillText("ZERO RETENTION · BROWSER LABS", 172, 150);

  g.font = `800 20px ui-monospace, monospace`;
  const sub = subtitle.toUpperCase();
  const subW = g.measureText(sub).width + 28;
  box(84, 196, subW, 40, "#ff5a1f", 0);
  g.fillStyle = "#141413";
  g.fillText(sub, 98, 223);

  g.fillStyle = INK;
  g.font = `800 52px ${sans}`;
  wrap(g, title, 84, 310, W - 520, 60);

  g.font = `800 120px ${sans}`;
  const sw = g.measureText(score).width;
  const sx = W - 96 - sw - 40;
  box(sx, 250, sw + 40, 150, "#fbfaf7", 6);
  g.fillStyle = "#141413";
  g.fillText(score, sx + 20, 370);

  g.font = `500 22px ${sans}`;
  g.fillStyle = "#3b3a36";
  g.fillText(detail, 84, H - 128);
  g.font = `700 20px ui-monospace, monospace`;
  g.fillStyle = INK;
  g.fillText(`${SITE.domain}/labs · @${SITE.twitterHandle} · ${new Date().toISOString().slice(0, 10)}`, 84, H - 92);
}

function wrap(g: CanvasRenderingContext2D, text: string, x: number, y: number, max: number, lh: number) {
  const words = text.split(" ");
  let line = "";
  for (const w of words) {
    const t = line ? `${line} ${w}` : w;
    if (g.measureText(t).width > max && line) {
      g.fillText(line, x, y);
      line = w;
      y += lh;
    } else line = t;
  }
  g.fillText(line, x, y);
}

export function ScoreCard({ title, subtitle, score, detail, shareText }: { title: string; subtitle: string; score: string; detail: string; shareText: string }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    if (ref.current) drawCard(ref.current, title, subtitle, score, detail);
  }, [title, subtitle, score, detail]);
  const url = `${SITE.url}/labs/`;
  return (
    <div className="space-y-3">
      <canvas ref={ref} className="w-full rounded-[var(--r-lg)] border-2 border-ink shadow-[var(--sh)]" style={{ aspectRatio: "1200 / 630" }} />
      <div className="flex flex-wrap gap-2">
        <Button variant="primary" onClick={() => ref.current?.toBlob((b) => b && downloadBlob(`openhunt-${subtitle.toLowerCase().replace(/\W+/g, "-")}.png`, b), "image/png")}>
          Download PNG
        </Button>
        <a className="btn btn-secondary" target="_blank" rel="noopener noreferrer" href={`https://x.com/intent/post?text=${encodeURIComponent(`${shareText} via @${SITE.twitterHandle}`)}&url=${encodeURIComponent(url)}`}>
          Share on X
        </a>
        <a className="btn btn-secondary" target="_blank" rel="noopener noreferrer" href={`https://www.linkedin.com/sharing/share-offsite/?url=${encodeURIComponent(url)}`}>
          Share on LinkedIn
        </a>
      </div>
      <p className="text-xs text-ink-3">Generated on a local canvas. Attach the PNG to your post, nothing is uploaded by OpenHunt.</p>
    </div>
  );
}
