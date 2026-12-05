import {
  Binary,
  Bot,
  CodeXml,
  EyeOff,
  FileExclamationPoint,
  FileSearch,
  FingerprintPattern,
  FlaskConical,
  GitPullRequest,
  KeyRound,
  ListChecks,
  Mail,
  MessageSquareExclamationPoint,
  Package,
  Plug,
  Radar,
  ScanSearch,
  ShieldCheck,
  Syringe,
  Workflow,
  Wrench,
  Eraser,
  type LucideIcon,
} from "lucide-react";
import type { CategoryId } from "@/lib/tools";
import { cx } from "@/lib/cx";

const CATEGORY_ICON: Record<CategoryId, LucideIcon> = {
  code: CodeXml,
  ai: Bot,
  daily: Wrench,
  blue: ShieldCheck,
  osint: Radar,
  labs: FlaskConical,
};

const TOOL_ICON: Record<string, LucideIcon> = {
  "code-preflight": ScanSearch,
  "secret-scanner": KeyRound,
  "lockfile-scanner": Package,
  "cicd-auditor": Workflow,
  "sarif-viewer": ListChecks,
  "mcp-auditor": Plug,
  "agent-rules-scanner": FileExclamationPoint,
  "unicode-inspector": EyeOff,
  "log-redactor": Eraser,
  "jwt-studio": FingerprintPattern,
  encoder: Binary,
  "headers-auditor": ShieldCheck,
  "eml-analyzer": Mail,
  "file-triage": FileSearch,
  "ioc-hub": Radar,
  "mcp-poisoning": Plug,
  "prompt-injection": Syringe,
  "pr-review": GitPullRequest,
};

const FALLBACK_ICON = MessageSquareExclamationPoint;

const SIZES = { xs: "size-5 border-[1.5px] rounded-[3px]", sm: "size-7", md: "size-9", lg: "size-11" } as const;
const GLYPH = { xs: "size-3", sm: "size-[15px]", md: "size-[18px]", lg: "size-5" } as const;

export function CatIcon({ cat, slug, size = "md", className }: { cat: CategoryId; slug?: string; size?: keyof typeof SIZES; className?: string }) {
  const Icon = (slug && TOOL_ICON[slug]) || CATEGORY_ICON[cat] || FALLBACK_ICON;
  return (
    <span className={cx("cat-icon", SIZES[size], className)} aria-hidden>
      <Icon className={GLYPH[size]} strokeWidth={2} />
    </span>
  );
}

export function GithubMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" className={className}>
      <path d="M12 .5C5.65.5.5 5.65.5 12a11.5 11.5 0 0 0 7.86 10.92c.58.1.79-.25.79-.56v-2.15c-3.2.7-3.87-1.37-3.87-1.37-.52-1.33-1.28-1.69-1.28-1.69-1.04-.71.08-.7.08-.7 1.15.08 1.76 1.19 1.76 1.19 1.03 1.76 2.69 1.25 3.35.96.1-.75.4-1.25.73-1.54-2.55-.29-5.24-1.28-5.24-5.68 0-1.26.45-2.28 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.17 1.18a11 11 0 0 1 5.77 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.83 1.19 3.09 0 4.41-2.69 5.38-5.26 5.67.41.36.78 1.06.78 2.14v3.17c0 .31.21.67.8.56A11.5 11.5 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z" />
    </svg>
  );
}
