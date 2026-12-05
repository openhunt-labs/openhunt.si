"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { AtSign, Bot, ChevronDown, Coffee, Clock, House, LayoutGrid, PanelLeft, PanelLeftClose, Search, Settings, Shield, Star } from "lucide-react";
import { CATEGORIES, LABS, TOOLS, categoryHref, toolsIn, type Category } from "@/lib/tools";
import { useFavorites, useLabProgress, useRecents } from "@/lib/local-store";
import { SITE } from "@/lib/site";
import { CommandPalette } from "./CommandPalette";
import { CatIcon, GithubMark } from "./icons";
import { LogoMark, Wordmark } from "./Logo";
import { LocalPill } from "./NetworkIndicator";
import { CoffeeButton } from "./Promo";
import { SupportPopup } from "./SupportPopup";
import { ThemeToggle } from "./ThemeToggle";
import { Kbd, cx } from "./ui";

const norm = (p: string) => (p.endsWith("/") ? p : `${p}/`);
const isToolPage = (p: string) => /^\/tools\/[^/]+\/$/.test(norm(p));

function itemsOf(c: Category) {
  return c.id === "labs" ? LABS.map((l) => ({ href: `/labs/${l.slug}/`, label: l.name, slug: l.slug })) : toolsIn(c.id).map((t) => ({ href: `/tools/${t.slug}/`, label: t.short, slug: t.slug }));
}

function categoryOfPath(path: string) {
  const p = norm(path);
  for (const c of CATEGORIES) if (p === categoryHref(c) || itemsOf(c).some((i) => i.href === p)) return c.id;
  return null;
}

function HeaderControls() {
  return (
    <div className="flex items-center gap-2">
      <LocalPill />
      <a
        href={SITE.github}
        target="_blank"
        rel="noopener noreferrer"
        aria-label="OpenHunt on GitHub"
        title="GitHub"
        className="inline-flex size-8 items-center justify-center rounded-[var(--r)] border-2 border-ink bg-surface text-ink shadow-[var(--sh-sm)] transition-transform hover:-translate-x-px hover:-translate-y-px active:translate-x-px active:translate-y-px active:shadow-none"
      >
        <GithubMark className="size-4" />
      </a>
      <ThemeToggle />
      <Link
        href="/settings/"
        aria-label="Settings"
        className="hidden size-8 items-center justify-center rounded-[var(--r)] border-2 border-ink bg-surface shadow-[var(--sh-sm)] transition-transform hover:-translate-x-px hover:-translate-y-px sm:inline-flex"
      >
        <Settings className="size-4" strokeWidth={2.5} />
      </Link>
    </div>
  );
}

export function TopBar({ children, mobileLogo = true }: { children?: ReactNode; mobileLogo?: boolean }) {
  return (
    <div className="sticky top-0 z-30 flex min-h-14 items-center gap-3 border-b-2 border-ink bg-surface px-3 py-2 sm:px-5">
      {mobileLogo && (
        <Link href="/" className="lg:hidden" aria-label="OpenHunt home">
          <LogoMark />
        </Link>
      )}
      <div className="flex min-w-0 flex-1 items-center gap-3">{children}</div>
      <HeaderControls />
    </div>
  );
}

function DefaultTopBar({ path }: { path: string }) {
  const p = norm(path);
  const cat = CATEGORIES.find((c) => categoryHref(c) === p || (c.id === "labs" && p.startsWith("/labs/")));
  const titles: Record<string, string> = {
    "/": "Dashboard",
    "/tools/": "All tools",
    "/recent/": "Recent",
    "/favorites/": "Favorites",
    "/settings/": "Settings",
    "/contact/": "Contact",
    "/privacy/": "Privacy",
    "/sponsor/": "Sponsor",
    "/agent/": "OpenHunt Agent",
  };
  const title = titles[p] ?? cat?.name ?? "OpenHunt";
  return (
    <TopBar>
      <span className="label truncate text-ink">{title}</span>
      {p === "/" && (
        <>
          <span className="hidden h-5 w-0.5 bg-ink xl:block" />
          <div className="hidden items-center gap-4 text-[12px] font-semibold text-ink-2 xl:flex">
            <span className="flex items-center gap-1.5">
              <Kbd>Ctrl</Kbd>
              <Kbd>K</Kbd> search
            </span>
            <span className="flex items-center gap-1.5">
              <Kbd>Ctrl</Kbd>
              <Kbd>O</Kbd> open a file
            </span>
            <span className="flex items-center gap-1.5">
              <Kbd>Ctrl</Kbd>
              <Kbd>V</Kbd> paste
            </span>
          </div>
        </>
      )}
    </TopBar>
  );
}

function NavRow({ href, icon, children, active, count, collapsed }: { href: string; icon: ReactNode; children: ReactNode; active: boolean; count?: number; collapsed: boolean }) {
  return (
    <Link
      href={href}
      title={collapsed ? String(children) : undefined}
      className={cx(
        "flex h-9 items-center gap-2.5 rounded-[var(--r)] border-2 px-2 text-[13.5px] font-medium transition-colors",
        active ? "border-ink bg-ink text-paper" : "border-transparent text-ink hover:bg-hover",
        collapsed && "justify-center px-0",
      )}
    >
      <span className="shrink-0 [&>svg]:size-4 [&>svg]:stroke-[2.2]">{icon}</span>
      {!collapsed && <span className="flex-1 truncate">{children}</span>}
      {!collapsed && count !== undefined && count > 0 && <span className="mono text-[11px] opacity-60">{count}</span>}
    </Link>
  );
}

function Sidebar({ collapsed, onCollapse, onSearch, onNavigate }: { collapsed: boolean; onCollapse?: () => void; onSearch: () => void; onNavigate?: () => void }) {
  const path = norm(usePathname());
  const favs = useFavorites();
  const recents = useRecents();
  const progress = useLabProgress();
  const current = categoryOfPath(path);
  const [open, setOpen] = useState<Record<string, boolean>>({});
  useEffect(() => {
    if (current) setOpen((o) => ({ ...o, [current]: true }));
  }, [current]);

  return (
    <nav
      className="flex h-full flex-col overflow-y-auto overscroll-contain bg-paper-2"
      onClick={(e) => (e.target as HTMLElement).closest("a") && onNavigate?.()}
      aria-label="Main"
    >
      <div className={cx("flex h-14 shrink-0 items-center gap-2 border-b-2 border-ink px-3", collapsed && "justify-center px-0")}>
        <Link href="/" aria-label="OpenHunt home" className={cx(!collapsed && "flex-1")}>
          {collapsed ? <LogoMark /> : <Wordmark />}
        </Link>
        {onCollapse && !collapsed && (
          <button onClick={onCollapse} aria-label="Collapse sidebar" className="inline-flex size-8 items-center justify-center rounded-[var(--r)] border-2 border-transparent text-ink-2 hover:border-ink hover:bg-surface hover:text-ink">
            <PanelLeftClose className="size-4" strokeWidth={2.5} />
          </button>
        )}
      </div>

      <div className={cx("flex flex-1 flex-col gap-4 p-3", collapsed && "items-center px-2")}>
        {collapsed ? (
          <>
            <button onClick={onCollapse} aria-label="Expand sidebar" className="inline-flex size-9 items-center justify-center rounded-[var(--r)] border-2 border-ink bg-surface">
              <PanelLeft className="size-4" strokeWidth={2.5} />
            </button>
            <button onClick={onSearch} aria-label="Search" className="field inline-flex size-9 items-center justify-center">
              <Search className="size-4" strokeWidth={2.5} />
            </button>
          </>
        ) : (
          <button onClick={onSearch} className="field flex h-10 w-full items-center gap-2 px-2.5 text-left text-[13px] font-semibold text-ink-3">
            <Search className="size-4 text-ink" strokeWidth={2.5} />
            <span className="flex-1">Search</span>
            <Kbd>Ctrl</Kbd>
            <Kbd>K</Kbd>
          </button>
        )}

        <div className={cx("space-y-0.5", collapsed && "w-full")}>
          <NavRow href="/" icon={<House />} active={path === "/"} collapsed={collapsed}>
            Home
          </NavRow>
          <NavRow href="/recent/" icon={<Clock />} active={path === "/recent/"} count={recents.length} collapsed={collapsed}>
            Recent
          </NavRow>
          <NavRow href="/favorites/" icon={<Star />} active={path === "/favorites/"} count={favs.length} collapsed={collapsed}>
            Favorites
          </NavRow>
        </div>

        <div className={cx(collapsed && "w-full")}>
          {!collapsed && (
            <div className="label mb-1.5 flex items-center justify-between px-1">
              Tools
              <Link href="/tools/" className="normal-case tracking-normal text-ink-3 hover:text-ink">
                {TOOLS.length + LABS.length}
              </Link>
            </div>
          )}
          <ul className="space-y-0.5">
            {CATEGORIES.map((c) => {
              const items = itemsOf(c);
              const expanded = !collapsed && open[c.id];
              const catActive = path === categoryHref(c);
              return (
                <li key={c.id}>
                  <div className={cx("flex h-9 items-center rounded-[var(--r)] border-2", catActive ? "border-ink bg-surface" : "border-transparent hover:bg-hover")}>
                    <Link href={categoryHref(c)} title={collapsed ? c.name : undefined} className={cx("flex h-full min-w-0 flex-1 items-center gap-2.5 px-2 text-[13.5px] font-medium", collapsed && "justify-center px-0")}>
                      <CatIcon cat={c.id} size="xs" />
                      {!collapsed && (
                        <>
                          <span className="flex-1 truncate">{c.name}</span>
                          <span className="mono text-[11px] text-ink-4">{items.length}</span>
                        </>
                      )}
                    </Link>
                    {!collapsed && (
                      <button
                        onClick={() => setOpen({ ...open, [c.id]: !open[c.id] })}
                        aria-label={`${expanded ? "Collapse" : "Expand"} ${c.name}`}
                        aria-expanded={!!expanded}
                        className="inline-flex h-full w-7 items-center justify-center text-ink-3 hover:text-ink"
                      >
                        <ChevronDown className={cx("size-4 transition-transform", expanded && "rotate-180")} strokeWidth={2.5} />
                      </button>
                    )}
                  </div>
                  {expanded && (
                    <ul className="anim-rise ms-[19px] mt-0.5 mb-1.5 space-y-0.5 border-s-2 border-ink-4 ps-2.5">
                      {items.map((it) => (
                        <li key={it.href}>
                          <Link
                            href={it.href}
                            className={cx(
                              "flex h-8 items-center gap-2 rounded-[var(--r)] px-2 text-[13px]",
                              path === it.href ? "bg-surface font-semibold text-ink shadow-[inset_3px_0_0_var(--accent)]" : "text-ink-3 hover:bg-hover hover:text-ink",
                            )}
                          >
                            <span className="flex-1 truncate">{it.label}</span>
                            {c.id === "labs" && progress[it.slug]?.completed && <span className="mono text-[10px] text-signal">done</span>}
                          </Link>
                        </li>
                      ))}
                      <li>
                        <Link href={categoryHref(c)} className="mono flex h-8 items-center px-2 text-[11.5px] text-ink-4 hover:text-ink">
                          All {items.length} →
                        </Link>
                      </li>
                    </ul>
                  )}
                </li>
              );
            })}
          </ul>
        </div>

        <div className={cx("mt-auto space-y-0.5 pt-2", collapsed && "w-full")}>
          {collapsed ? (
            <a href={SITE.coffee} target="_blank" rel="noopener noreferrer" aria-label="Buy me a coffee" className="mb-2 flex h-9 items-center justify-center rounded-[var(--r)] border-2 border-ink bg-accent text-[#141413]">
              <Coffee className="size-4" strokeWidth={2.2} />
            </a>
          ) : (
            <CoffeeButton className="mb-3 w-full" />
          )}
          <NavRow href="/agent/" icon={<Bot />} active={path === "/agent/"} collapsed={collapsed}>
            OpenHunt Agent
          </NavRow>
          <NavRow href="/contact/" icon={<AtSign />} active={path === "/contact/"} collapsed={collapsed}>
            Contact
          </NavRow>
          <NavRow href="/privacy/" icon={<Shield />} active={path === "/privacy/"} collapsed={collapsed}>
            Privacy
          </NavRow>
          <NavRow href="/settings/" icon={<Settings />} active={path === "/settings/"} collapsed={collapsed}>
            Settings
          </NavRow>
        </div>
      </div>
    </nav>
  );
}

function Footer() {
  return (
    <footer className="mt-20 border-t-2 border-ink px-5 py-8 text-[13px] sm:px-10">
      <div className="mx-auto flex max-w-[1240px] flex-wrap items-start justify-between gap-6">
        <div className="space-y-2">
          <Wordmark />
          <p className="max-w-sm text-ink-3">{SITE.tagline}. Everything runs in your browser, no uploads, no cookies, no accounts, no trackers.</p>
          <p className="text-ink-3">
            Made by{" "}
            <a href={SITE.twitter} target="_blank" rel="noopener noreferrer" className="font-medium text-ink underline decoration-[1.5px] underline-offset-[3px]">
              @{SITE.twitterHandle}
            </a>
          </p>
        </div>
        <div className="grid grid-cols-2 gap-x-10 gap-y-1.5 text-ink-2">
          <Link href="/tools/" className="hover:underline">
            All tools
          </Link>
          <Link href="/privacy/" className="hover:underline">
            Privacy
          </Link>
          <Link href="/labs/" className="hover:underline">
            Labs
          </Link>
          <Link href="/sponsor/" className="hover:underline">
            Sponsor
          </Link>
          <Link href="/agent/" className="hover:underline">
            Agent
          </Link>
          <Link href="/contact/" className="hover:underline">
            Contact
          </Link>
          <a href={SITE.github} target="_blank" rel="noopener noreferrer" className="hover:underline">
            GitHub ↗
          </a>
          <a href={SITE.coffee} target="_blank" rel="noopener noreferrer" className="hover:underline">
            Buy me a coffee ↗
          </a>
        </div>
      </div>
    </footer>
  );
}

function MobileNav({ onBrowse, onSearch }: { onBrowse: () => void; onSearch: () => void }) {
  const path = norm(usePathname());
  const item = (active: boolean) => cx("flex flex-1 flex-col items-center justify-center gap-0.5 text-[11px] font-medium", active ? "text-ink" : "text-ink-3");
  return (
    <nav className="fixed inset-x-0 bottom-0 z-40 flex h-16 items-stretch border-t-2 border-ink bg-surface px-1 pb-[env(safe-area-inset-bottom)] lg:hidden" aria-label="Mobile">
      <Link href="/" className={item(path === "/")}>
        <House className="size-5" strokeWidth={2.5} />
        Home
      </Link>
      <button onClick={onBrowse} className={item(false)}>
        <LayoutGrid className="size-5" strokeWidth={2.5} />
        Browse
      </button>
      <div className="flex flex-1 items-center justify-center">
        <button onClick={onSearch} aria-label="Search" className="inline-flex size-11 -translate-y-2 items-center justify-center rounded-[var(--r-lg)] border-2 border-ink bg-accent text-[#141413] shadow-[var(--sh)]">
          <Search className="size-5" strokeWidth={2.8} />
        </button>
      </div>
      <Link href="/recent/" className={item(path === "/recent/")}>
        <Clock className="size-5" strokeWidth={2.5} />
        Recent
      </Link>
      <Link href="/settings/" className={item(path === "/settings/")}>
        <Settings className="size-5" strokeWidth={2.5} />
        Settings
      </Link>
    </nav>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const path = usePathname();
  const [palette, setPalette] = useState(false);
  const [drawer, setDrawer] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const main = useRef<HTMLElement>(null);

  useEffect(() => {
    try {
      setCollapsed(localStorage.getItem("oh-sidebar") === "collapsed");
    } catch {
      /* storage disabled */
    }
  }, []);
  const toggleCollapsed = () => {
    const next = !collapsed;
    setCollapsed(next);
    try {
      if (next) localStorage.setItem("oh-sidebar", "collapsed");
      else localStorage.removeItem("oh-sidebar");
    } catch {
      /* storage disabled */
    }
  };

  useEffect(() => {
    main.current?.scrollTo({ top: 0 });
    setDrawer(false);
  }, [path]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((p) => !p);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (process.env.NODE_ENV === "production" && "serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    }
  }, []);

  return (
    <div className="flex h-dvh overflow-hidden">
      <aside className={cx("hidden shrink-0 border-e-2 border-ink transition-[width] duration-150 lg:block", collapsed ? "w-[68px]" : "w-[248px]")}>
        <Sidebar collapsed={collapsed} onCollapse={toggleCollapsed} onSearch={() => setPalette(true)} />
      </aside>
      {drawer && (
        <div className="fixed inset-0 z-[60] lg:hidden" onClick={() => setDrawer(false)}>
          <div className="absolute inset-0 bg-black/40" />
          <aside className="anim-rise absolute inset-y-0 start-0 w-[280px] max-w-[85vw] border-e-2 border-ink" onClick={(e) => e.stopPropagation()}>
            <Sidebar
              collapsed={false}
              onSearch={() => {
                setDrawer(false);
                setPalette(true);
              }}
              onNavigate={() => setDrawer(false)}
            />
          </aside>
        </div>
      )}
      <main ref={main} id="main" className="min-w-0 flex-1 overflow-y-auto pb-16 lg:pb-0">
        {!isToolPage(path) && <DefaultTopBar path={path} />}
        {children}
        <Footer />
      </main>
      <MobileNav onBrowse={() => setDrawer(true)} onSearch={() => setPalette(true)} />
      <CommandPalette open={palette} onClose={() => setPalette(false)} />
      <SupportPopup />
    </div>
  );
}
