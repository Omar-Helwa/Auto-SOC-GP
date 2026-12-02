"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState, type ReactNode } from "react";
import { Database, History, LayoutDashboard, Menu, PlusCircle, Radio, Shield, Network } from "lucide-react";
import type { ConnectionStatus } from "@/types/api";
import { useStatus } from "@/components/layout/status-context";
import { DemoBanner, Pill, cx } from "@/components/ui";

const NAV = [
  { href: "/", label: "Dashboard", icon: LayoutDashboard },
  { href: "/new", label: "New Run", icon: PlusCircle },
  { href: "/live", label: "Live Run", icon: Radio },
  { href: "/history", label: "History", icon: History },
] as const;

function titleFor(path: string): string {
  if (path === "/") return "Operations Dashboard";
  if (path.startsWith("/new")) return "New Run";
  if (path.startsWith("/live")) return "Live Run Monitor";
  if (path.startsWith("/history")) return "Run History";
  if (path.startsWith("/runs/")) return "Run Details";
  return "AutoSOC";
}

const isActive = (path: string, href: string) => (href === "/" ? path === "/" : path.startsWith(href));

function ConnPill({ label, icon, conn }: { label: string; icon: ReactNode; conn: ConnectionStatus | null }) {
  const text = !conn ? "Checking" : { connected: "Connected", unavailable: "Unavailable", not_configured: "Not configured", not_probed: "Configured, not probed" }[conn.status];
  const tone = !conn || conn.status === "not_probed" ? "slate" : conn.status === "connected" ? "green" : "amber";
  return (
    <span title={conn?.detail}>
      <Pill tone={tone} icon={icon}>{`${label}: ${text}`}</Pill>
    </span>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const path = usePathname();
  const [open, setOpen] = useState(false);
  const status = useStatus();
  const s = status.data;
  const activeRunning = s?.activeRun && !s.activeRun.possiblyStale;

  return (
    <div className="min-h-screen flex bg-surface-canvas">
      <aside className="w-60 shrink-0 bg-surface border-r border-outline-variant hidden lg:flex flex-col justify-between">
        <div>
          <div className="px-lg py-md border-b border-outline-variant flex items-center justify-between gap-sm">
            <Link href="/" className="flex items-center gap-sm rounded">
              <span className="w-8 h-8 rounded bg-primary text-on-primary flex items-center justify-center">
                <Shield className="w-5 h-5" aria-hidden="true" />
              </span>
              <span className="font-headline text-title-lg">AutoSOC</span>
            </Link>
            {s?.mode === "demo" && <Pill tone="blue">Demo</Pill>}
          </div>
          <nav aria-label="Primary" className="p-md flex flex-col gap-xs">
            {NAV.map(({ href, label, icon: Icon }) => {
              const active = isActive(path, href);
              return (
                <Link
                  key={href}
                  href={href}
                  aria-current={active ? "page" : undefined}
                  className={cx(
                    "flex items-center justify-between gap-sm px-md py-sm rounded font-label text-label-lg transition-colors duration-state-change",
                    active ? "bg-primary-container text-on-primary-container" : "text-on-surface-variant hover:bg-surface-container-low hover:text-on-surface",
                  )}
                >
                  <span className="flex items-center gap-sm"><Icon className="w-5 h-5" aria-hidden="true" />{label}</span>
                  {href === "/live" && activeRunning && (
                    <span className="flex items-center gap-xs text-label-md text-orchestrator-text">
                      <span className="w-2 h-2 rounded-full bg-orchestrator" aria-hidden="true" />
                      <span className="sr-only">Active run</span>
                    </span>
                  )}
                </Link>
              );
            })}
          </nav>
        </div>
        <div className="p-md border-t border-outline-variant">
          <div className="bg-surface-container-low rounded p-sm text-body-sm text-on-surface-variant">
            {s?.mode === "demo" ? "Demo data. Not produced by the AutoSOC workflow." : "Reads persisted AutoSOC rounds from MongoDB and prepared evaluation sets."}
          </div>
        </div>
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-20 bg-surface border-b border-outline-variant px-lg py-sm flex items-center justify-between gap-md">
          <div className="flex items-center gap-md">
            <button
              type="button"
              onClick={() => setOpen((v) => !v)}
              aria-label="Toggle navigation menu"
              aria-expanded={open}
              aria-controls="mobile-nav"
              className="lg:hidden inline-flex items-center justify-center w-9 h-9 rounded border border-outline bg-surface text-on-surface-variant"
            >
              <Menu className="w-5 h-5" aria-hidden="true" />
            </button>
            <h1 className="font-headline text-headline-md">{titleFor(path)}</h1>
          </div>
          <div className="flex items-center gap-sm flex-wrap justify-end">
            <ConnPill label="DB" icon={<Database className="w-3.5 h-3.5" aria-hidden="true" />} conn={s?.mongo ?? null} />
            <ConnPill label="Splunk" icon={<Network className="w-3.5 h-3.5" aria-hidden="true" />} conn={s?.splunk ?? null} />
          </div>
        </header>
        {s?.mode === "demo" && <DemoBanner />}
        {open && (
          <nav id="mobile-nav" aria-label="Mobile" className="lg:hidden bg-surface border-b border-outline-variant px-lg py-sm flex flex-wrap gap-sm">
            {NAV.map(({ href, label }) => (
              <Link
                key={href}
                href={href}
                onClick={() => setOpen(false)}
                aria-current={isActive(path, href) ? "page" : undefined}
                className={cx("px-sm py-xs rounded font-label text-label-md", isActive(path, href) ? "bg-primary-container text-on-primary-container" : "text-on-surface-variant hover:bg-surface-container-low")}
              >
                {label}
              </Link>
            ))}
          </nav>
        )}
        <main id="main" tabIndex={-1} className="flex-1 p-lg max-w-[1440px] w-full mx-auto flex flex-col gap-lg">{children}</main>
      </div>
    </div>
  );
}

