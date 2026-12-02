import type { ReactNode } from "react";
import { AlertTriangle, CircleAlert, Inbox, Loader2, ShieldAlert } from "lucide-react";
import type { Role } from "@/types/api";
import { ROLE_LABEL } from "@/lib/workflow";

export function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

export function Card({ children, className, as: Tag = "section", ...rest }: { children: ReactNode; className?: string; as?: "section" | "div"; "aria-labelledby"?: string }) {
  return (
    <Tag className={cx("bg-surface rounded-md border border-outline-variant p-lg shadow-sm", className)} {...rest}>
      {children}
    </Tag>
  );
}

export type Tone = "green" | "red" | "blue" | "purple" | "amber" | "slate";
const TONE: Record<Tone, string> = {
  green: "bg-orchestrator-container text-on-orchestrator-container",
  red: "bg-red-team-container text-on-red-team-container",
  blue: "bg-blue-team-container text-on-blue-team-container",
  purple: "bg-judge-container text-on-judge-container",
  amber: "bg-warning-container text-on-warning-container",
  slate: "bg-surface-container-low text-on-surface-variant",
};

/** Always pair color with a text label (and optional icon). */
export function Pill({ tone, children, icon }: { tone: Tone; children: ReactNode; icon?: ReactNode }) {
  return (
    <span className={cx("inline-flex items-center gap-xs px-sm py-xs rounded-full font-label text-label-md", TONE[tone])}>
      {icon}
      <span>{children}</span>
    </span>
  );
}

const ROLE_TONE: Record<Role, Tone> = { orchestrator: "green", red: "red", blue: "blue", judge: "purple" };
export function RolePill({ role }: { role: Role }) {
  return <Pill tone={ROLE_TONE[role]}>{ROLE_LABEL[role]}</Pill>;
}

export function RoleLegend() {
  const items: Array<[Role, string]> = [
    ["orchestrator", "bg-orchestrator text-orchestrator-text"],
    ["red", "bg-red-team text-red-team"],
    ["blue", "bg-blue-team text-blue-team"],
    ["judge", "bg-judge text-judge"],
  ];
  return (
    <ul className="flex items-center gap-md flex-wrap text-label-md font-label" aria-label="Role colors">
      {items.map(([role, cls]) => {
        const [dot, text] = cls.split(" ");
        return (
          <li key={role} className={cx("inline-flex items-center gap-xs", text)}>
            <span className={cx("w-2.5 h-2.5 rounded-full", dot)} aria-hidden="true" />
            {role === "judge" ? "Deterministic Judge" : ROLE_LABEL[role]}
          </li>
        );
      })}
    </ul>
  );
}

export function Loading({ label = "Loading…" }: { label?: string }) {
  return (
    <div role="status" className="flex items-center gap-sm text-on-surface-variant text-body-md py-md">
      <Loader2 className="w-4 h-4 motion-safe:animate-spin" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center text-center gap-xs py-lg text-on-surface-variant">
      <Inbox className="w-6 h-6 text-muted" aria-hidden="true" />
      <p className="text-title-md text-on-surface">{title}</p>
      {children && <p className="text-body-sm max-w-prose">{children}</p>}
    </div>
  );
}

export function ErrorState({ message, onRetry, title = "Could not load data" }: { message: string; onRetry?: () => void; title?: string }) {
  return (
    <div role="alert" className="flex items-start gap-sm rounded border border-error/40 bg-error-container p-md text-on-error-container">
      <CircleAlert className="w-5 h-5 shrink-0 mt-0.5" aria-hidden="true" />
      <div className="flex-1">
        <p className="text-title-md">{title}</p>
        <p className="text-body-sm">{message}</p>
      </div>
      {onRetry && (
        <button type="button" onClick={onRetry} className="px-md py-xs rounded border border-error/50 bg-surface text-label-md text-on-error-container hover:bg-surface-container-low">
          Retry
        </button>
      )}
    </div>
  );
}

export function BlockedState({ title, items }: { title: string; items: string[] }) {
  return (
    <div role="alert" className="rounded border border-warning/50 bg-warning-container p-md text-on-warning-container">
      <p className="flex items-center gap-xs text-title-md">
        <ShieldAlert className="w-4 h-4" aria-hidden="true" />
        {title}
      </p>
      <ul className="mt-xs list-disc pl-lg text-body-sm space-y-xs">
        {items.map((i) => (
          <li key={i}>{i}</li>
        ))}
      </ul>
    </div>
  );
}

export function DemoBanner() {
  return (
    <div role="note" className="flex items-center gap-sm bg-warning-container text-on-warning-container px-lg py-xs text-label-md border-b border-warning/40">
      <AlertTriangle className="w-4 h-4" aria-hidden="true" />
      <strong>DEMO DATA.</strong> Fabricated for UI development. Nothing here came from the AutoSOC workflow.
    </div>
  );
}

export function Unavailable({ children = "Unavailable" }: { children?: ReactNode }) {
  return <span className="text-muted italic">{children}</span>;
}
