import { ArrowRight, CheckCircle2, CircleAlert, Clock, Loader2, OctagonX, Flag, Bug, Radio, ClipboardCheck, Shield, SquareTerminal, Gavel, CircleCheckBig } from "lucide-react";
import type { ComponentType } from "react";
import { STAGES, STATUS_LABEL, ROLE_LABEL, type StageStatus } from "@/lib/workflow";
import type { Role } from "@/types/api";
import { cx } from "@/components/ui";

const STAGE_ICON: ComponentType<{ className?: string; "aria-hidden"?: boolean | "true" }>[] = [Flag, Bug, Radio, ClipboardCheck, Shield, SquareTerminal, Gavel, CircleCheckBig];

const ROLE_STYLE: Record<Role, { active: string; badge: string; text: string }> = {
  orchestrator: { active: "border-orchestrator ring-2 ring-orchestrator/30 pulse-green", badge: "bg-orchestrator-text text-on-primary", text: "text-orchestrator-text" },
  red: { active: "border-red-team ring-2 ring-red-team/30 pulse-red", badge: "bg-red-team text-on-red-team", text: "text-red-team" },
  blue: { active: "border-blue-team ring-2 ring-blue-team/30 pulse-blue", badge: "bg-blue-team text-on-blue-team", text: "text-blue-team" },
  judge: { active: "border-judge ring-2 ring-judge/30 pulse-purple", badge: "bg-judge text-on-judge", text: "text-judge" },
};

function styleFor(role: Role, status: StageStatus) {
  const r = ROLE_STYLE[role];
  switch (status) {
    case "active": return { card: cx("bg-surface", r.active), badge: r.badge, text: r.text };
    case "completed": return { card: "border-orchestrator/50 bg-surface", badge: "bg-orchestrator-container text-on-orchestrator-container", text: "text-orchestrator-text" };
    case "failed": return { card: "border-error bg-error-container/40 ring-2 ring-error/25", badge: "bg-error text-on-error", text: "text-on-error-container" };
    case "stopped": return { card: "border-warning bg-warning-container/40 ring-2 ring-warning/25", badge: "bg-warning text-on-primary", text: "text-on-warning-container" };
    default: return { card: "border-outline-variant bg-surface-container-low", badge: "bg-surface-container text-on-surface-variant", text: "text-on-surface-variant" };
  }
}

const STATUS_ICON: Record<StageStatus, ComponentType<{ className?: string; "aria-hidden"?: boolean | "true" }>> = {
  waiting: Clock,
  active: Loader2,
  completed: CheckCircle2,
  failed: OctagonX,
  stopped: CircleAlert,
};

/** Two connected rows of four stages, matching the Stitch flowchart. */
export function WorkflowDiagram({ statuses, attempts }: { statuses: StageStatus[]; attempts?: Record<string, number> }) {
  const rows = [STAGES.slice(0, 4), STAGES.slice(4, 8)];
  return (
    <ol className="flex flex-col gap-md pt-sm" aria-label="Detection improvement workflow">
      {rows.map((row, rowIdx) => (
        <li key={rowIdx} className="list-none">
          <ol className="grid grid-cols-1 sm:grid-cols-2 md:flex md:items-center gap-sm">
            {row.map((stage, idx) => {
              const status = statuses[stage.id];
              const st = styleFor(stage.role, status);
              const Icon = STAGE_ICON[stage.id];
              const StatusIcon = STATUS_ICON[status];
              const next = statuses[stage.id + 1];
              const done = status === "completed" && next !== undefined && next !== "waiting";
              const flowing = status === "completed" && next === "active";
              const tries = attempts?.[stage.state];
              return (
                <li key={stage.id} className="flex-1 min-w-0 flex items-center" aria-current={status === "active" ? "step" : undefined}>
                  <div className={cx("w-full rounded-md border p-sm", st.card)}>
                    <div className="flex items-center justify-between gap-xs mb-xs">
                      <span className={cx("inline-flex items-center gap-xs px-sm py-xs rounded-full font-label text-label-md", st.badge)}>
                        <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                        {ROLE_LABEL[stage.role]}
                      </span>
                      <span className={cx("inline-flex items-center gap-xs font-label text-label-md", st.text)}>
                        <StatusIcon className={cx("w-3.5 h-3.5", status === "active" && "motion-safe:animate-spin")} aria-hidden="true" />
                        {STATUS_LABEL[status]}
                      </span>
                    </div>
                    <div className="text-title-md">{stage.id + 1}. {stage.name}</div>
                    {tries !== undefined && <div className="text-body-sm text-on-surface-variant">Attempts: {tries}</div>}
                  </div>
                  {idx < row.length - 1 && (
                    <div className="hidden md:flex items-center justify-center w-8 shrink-0" aria-hidden="true">
                      <div className={cx("w-full h-1 rounded-full overflow-hidden relative", done ? "bg-orchestrator" : "bg-surface-container")}>
                        {flowing && <div className="absolute inset-y-0 w-1/2 bg-primary rounded-full animate-flow-beam" />}
                      </div>
                      <ArrowRight className={cx("w-4 h-4 -ml-1 shrink-0", done ? "text-orchestrator" : "text-muted")} />
                    </div>
                  )}
                </li>
              );
            })}
          </ol>
        </li>
      ))}
    </ol>
  );
}
