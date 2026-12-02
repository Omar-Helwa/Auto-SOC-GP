import Link from "next/link";
import { CheckCircle2, CircleAlert, Gavel, Hourglass, OctagonX, Ban, Minus } from "lucide-react";
import { formatDateTime, formatDuration } from "@/lib/format";
import { activeStageName } from "@/lib/workflow";
import type { RoundOutcome, RoundState, RunSummary } from "@/types/api";
import { Pill } from "@/components/ui";

export function OutcomePill({ outcome }: { outcome: RoundOutcome | null }) {
  const icon = "w-3.5 h-3.5";
  switch (outcome) {
    case "pass": return <Pill tone="purple" icon={<Gavel className={icon} aria-hidden="true" />}>PASS</Pill>;
    case "reject": return <Pill tone="amber" icon={<Ban className={icon} aria-hidden="true" />}>REJECT</Pill>;
    case "inconclusive": return <Pill tone="slate" icon={<CircleAlert className={icon} aria-hidden="true" />}>INCONCLUSIVE</Pill>;
    default: return <Pill tone="slate" icon={<Minus className={icon} aria-hidden="true" />}>No Judge decision</Pill>;
  }
}

export function StatePill({ state, stale = false }: { state: RoundState; stale?: boolean }) {
  const icon = "w-3.5 h-3.5";
  if (state === "completed") return <Pill tone="green" icon={<CheckCircle2 className={icon} aria-hidden="true" />}>Completed</Pill>;
  if (state === "failed") return <Pill tone="red" icon={<OctagonX className={icon} aria-hidden="true" />}>Failed</Pill>;
  if (state === "inconclusive") return <Pill tone="amber" icon={<CircleAlert className={icon} aria-hidden="true" />}>Inconclusive</Pill>;
  return (
    <Pill tone={stale ? "amber" : "blue"} icon={<Hourglass className={icon} aria-hidden="true" />}>
      {stale ? `Open, no recent update (at ${activeStageName(state)})` : `In progress (${activeStageName(state)})`}
    </Pill>
  );
}

export function RunsTable({ runs, caption }: { runs: RunSummary[]; caption: string }) {
  return (
    <div className="rounded border border-outline-variant overflow-x-auto">
      <table className="w-full text-left border-collapse">
        <caption className="sr-only">{caption}</caption>
        <thead className="bg-surface-container-low border-b border-outline-variant">
          <tr>
            {["Run / Dataset", "Detection", "Judge result", "State"].map((h) => (
              <th key={h} scope="col" className="px-md py-sm font-label text-label-md text-on-surface-variant">{h}</th>
            ))}
            <th scope="col" className="px-md py-sm font-label text-label-md text-on-surface-variant text-right">Duration / Start</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-outline-variant">
          {runs.map((r) => (
            <tr key={r.runId} className="hover:bg-surface-canvas transition-colors duration-state-change">
              <td className="px-md py-sm">
                <Link href={`/runs/${encodeURIComponent(r.runId)}`} className="font-mono text-mono-sm text-primary hover:underline break-all">{r.runId}</Link>
                <div className="text-body-sm text-on-surface-variant">{r.evaluationSetId ?? "Unknown evaluation set"}</div>
              </td>
              <td className="px-md py-sm text-body-md">{r.detectionName ?? "—"}</td>
              <td className="px-md py-sm"><OutcomePill outcome={r.outcome} /></td>
              <td className="px-md py-sm"><StatePill state={r.state} stale={r.possiblyStale} /></td>
              <td className="px-md py-sm text-right font-mono text-mono-sm text-on-surface-variant tabular-nums">
                <div>{formatDuration(r.durationSeconds)}</div>
                <div className="text-muted">{formatDateTime(r.createdAt)}</div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
