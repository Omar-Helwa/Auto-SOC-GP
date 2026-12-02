"use client";
import Link from "next/link";
import { useState } from "react";
import { Check, ShieldCheck, X } from "lucide-react";
import { StatePill } from "@/components/runs/RunsTable";
import { Terminal } from "@/components/runs/Terminal";
import { WorkflowDiagram } from "@/components/workflow/WorkflowDiagram";
import { Card, EmptyState, ErrorState, Loading, Pill, RoleLegend, type Tone } from "@/components/ui";
import { useStatus } from "@/components/layout/status-context";
import { useApi, useNow } from "@/lib/api-client";
import { elapsedSince, formatDateTime, formatDuration } from "@/lib/format";
import { lastGoodState, stageName, stageStatuses } from "@/lib/workflow";
import type { LogEntry, RunDetail, RunLogResponse } from "@/types/api";

/** Steps that perform Splunk searches, each gated by explicit terminal approval in the Python runner. */
const APPROVAL_GATED = ["telemetry_collected", "evidence_verified", "candidate_executed"];

function toneFor(component: string | null): Tone {
  const c = (component ?? "").toLowerCase();
  if (c.includes("red")) return "red";
  if (c.includes("blue")) return "blue";
  if (c.includes("judge")) return "purple";
  return "green";
}

function Timeline({ entries }: { entries: LogEntry[] }) {
  if (entries.length === 0) return <EmptyState title="No audit records yet" />;
  return (
    <ol className="flex flex-col gap-sm max-h-96 overflow-auto" aria-label="Live activity timeline">
      {entries.slice(-30).reverse().map((e) => (
        <li key={e.id} className="flex flex-col gap-xs rounded border border-outline-variant p-sm">
          <div className="flex items-center justify-between gap-sm">
            <Pill tone={toneFor(e.component)}>{e.component ?? "system"}</Pill>
            <time className="font-mono text-mono-sm text-muted" dateTime={e.at}>{formatDateTime(e.at)}</time>
          </div>
          <p className="text-body-sm">{e.stepState ? `${stageName(e.stepState as never)}: ` : ""}{e.eventType}{e.status ? ` (${e.status})` : ""}{e.detail ? ` — ${e.detail}` : ""}</p>
        </li>
      ))}
    </ol>
  );
}

/** Demo-only decision buttons: they change local state and nothing else. */
function DemoApprovalButtons() {
  const [decision, setDecision] = useState<"pending" | "approved" | "rejected">("pending");
  return (
    <div className="flex items-center justify-end gap-sm">
      {decision !== "pending" && <span role="status" className="text-body-sm">Demo decision recorded locally: {decision}. Nothing was sent.</span>}
      <button type="button" onClick={() => setDecision("rejected")} className="inline-flex items-center gap-xs px-md py-sm rounded bg-error text-on-error text-label-lg hover:opacity-90"><X className="w-4 h-4" aria-hidden="true" />Reject Operation</button>
      <button type="button" onClick={() => setDecision("approved")} className="inline-flex items-center gap-xs px-md py-sm rounded bg-primary text-on-primary text-label-lg hover:opacity-90"><Check className="w-4 h-4" aria-hidden="true" />Approve Operation</button>
    </div>
  );
}

function ActiveRun({ runId, demo }: { runId: string; demo: boolean }) {
  const detail = useApi<RunDetail>(`/api/runs/${encodeURIComponent(runId)}`, 3000);
  const log = useApi<RunLogResponse>(`/api/runs/${encodeURIComponent(runId)}/log`, 3000);
  const now = useNow(detail.status === "success" && !detail.data.closedAt);

  if (detail.status === "loading") return <Loading label="Loading run…" />;
  if (detail.status === "error") return <ErrorState message={detail.error} onRetry={detail.reload} />;
  const d = detail.data;
  const statuses = stageStatuses(d.state, lastGoodState(d));
  const gated = d.attempts.filter((a) => a.outcome === "running" && APPROVAL_GATED.includes(a.state));
  const elapsed = d.closedAt ? d.durationSeconds : elapsedSince(d.createdAt, now);

  return (
    <>
      <Card className="flex flex-col gap-xs" aria-labelledby="live-h">
        <div className="flex items-center gap-sm flex-wrap">
          <h2 id="live-h" className="font-mono text-title-lg tabular-nums">{d.runId}</h2>
          <StatePill state={d.state} stale={d.possiblyStale} />
          <Link href={`/runs/${encodeURIComponent(d.runId)}`} className="ml-auto text-label-lg text-primary hover:underline">Open run details</Link>
        </div>
        <p className="text-body-sm text-on-surface-variant">
          Dataset: <span className="font-mono text-on-surface">{d.evaluationSetId ?? "—"}</span> · Rule: <strong className="text-on-surface">{d.detectionName ?? "—"}</strong> · Elapsed:{" "}
          <span className="font-mono text-on-surface tabular-nums">{formatDuration(elapsed)}</span> · Last update: {formatDateTime(d.updatedAt)}
        </p>
        {d.possiblyStale && <p className="text-body-sm text-on-warning-container" role="note">Not closed and not updated for over 10 minutes. The runner may have stopped.</p>}
      </Card>

      <Card className="flex flex-col gap-md" aria-label="Workflow progress">
        <RoleLegend />
        <WorkflowDiagram statuses={statuses} attempts={d.attemptsPerStep} />
        {d.maxAttemptsPerStep !== null && <p className="text-body-sm text-on-surface-variant">Up to {d.maxAttemptsPerStep} attempts per step, {d.stepTimeoutSeconds ?? "—"} s per step.</p>}
      </Card>

      <Card className="border-2 border-warning flex flex-col gap-md" aria-labelledby="appr-h">
        <div className="flex items-center justify-between gap-sm flex-wrap">
          <div className="flex items-center gap-sm">
            <ShieldCheck className="w-6 h-6 text-warning" aria-hidden="true" />
            <div>
              <h2 id="appr-h" className="font-headline text-headline-md">Human Approval</h2>
              <p className="text-body-sm text-on-surface-variant">Splunk searches require explicit operator sign-off. Nothing is auto-approved.</p>
            </div>
          </div>
          <Pill tone="amber">{demo ? "Awaiting decision (demo)" : gated.length ? "May be awaiting approval in the runner terminal" : "No approval-gated step running"}</Pill>
        </div>
        {demo ? (
          <>
            <dl className="grid md:grid-cols-2 gap-md bg-surface-container-low p-md rounded border border-outline-variant">
              <div><dt className="text-label-md text-on-surface-variant">Exact operation</dt><dd className="font-mono text-mono-md mt-xs">[DEMO] read-only Splunk search (candidate)</dd></div>
              <div><dt className="text-label-md text-on-surface-variant">Dataset scope</dt><dd className="font-mono text-mono-md mt-xs">[DEMO] index=demo_index, demo-set-ready</dd></div>
              <div className="md:col-span-2"><dt className="text-label-md text-on-surface-variant">Search details (SPL)</dt><dd><pre className="font-mono text-mono-sm bg-surface border border-outline-variant rounded p-sm mt-xs whitespace-pre-wrap">search index=demo_index autosoc_eval_set::demo-set-ready ...</pre></dd></div>
            </dl>
            <DemoApprovalButtons />
          </>
        ) : (
          <>
            <p className="text-body-md">
              The Python runner shows the operation, dataset scope, time range and exact SPL, then waits for you to type <code className="font-mono">APPROVE apv-…</code> in its own terminal. That approval is bound to the exact search. The runner does not persist pending approvals, so this page cannot display or submit them, and it has no approve button.
            </p>
            {gated.length > 0 && <p className="text-body-sm">Running now: {gated.map((a) => `${stageName(a.state)} (attempt ${a.number})`).join(", ")}.</p>}
          </>
        )}
      </Card>

      <Card className="flex flex-col gap-sm" aria-labelledby="att-h">
        <h2 id="att-h" className="font-headline text-headline-md">Step attempts</h2>
        {d.attempts.length === 0 ? <EmptyState title="No attempts recorded yet" /> : (
          <div className="overflow-x-auto rounded border border-outline-variant">
            <table className="w-full text-left text-body-sm">
              <thead className="bg-surface-container-low"><tr>{["Step", "Attempt", "Started", "Outcome", "Error"].map((h) => <th key={h} scope="col" className="px-md py-sm font-label text-label-md text-on-surface-variant">{h}</th>)}</tr></thead>
              <tbody className="divide-y divide-outline-variant">
                {d.attempts.map((a, i) => (
                  <tr key={i}><td className="px-md py-sm">{stageName(a.state)}</td><td className="px-md py-sm tabular-nums">{a.number}</td><td className="px-md py-sm">{formatDateTime(a.startedAt)}</td><td className="px-md py-sm">{a.outcome}</td><td className="px-md py-sm">{a.error ? `${a.errorCategory ? `${a.errorCategory}: ` : ""}${a.error}` : "—"}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <div className="grid lg:grid-cols-2 gap-lg items-start">
        <Card className="flex flex-col gap-sm" aria-labelledby="tl-h">
          <h2 id="tl-h" className="font-headline text-headline-md">Live Activity Timeline</h2>
          {log.status === "loading" && <Loading />}
          {log.status === "error" && <ErrorState message={log.error} onRetry={log.reload} />}
          {log.status === "success" && <Timeline entries={log.data.entries} />}
        </Card>
        <Card className="flex flex-col gap-sm" aria-labelledby="out-h">
          <h2 id="out-h" className="font-headline text-headline-md">Execution Console Output</h2>
          <p className="text-body-sm text-on-surface-variant">Audit records stored by the Orchestrator. The runner’s own terminal text is not persisted.</p>
          {log.status === "success" && <Terminal entries={log.data.entries} truncated={log.data.truncated} filename={`${d.runId}-audit.log`} />}
        </Card>
      </div>
    </>
  );
}

export function LiveRunView() {
  const status = useStatus();
  if (status.status === "loading") return <Loading label="Looking for an open run…" />;
  if (status.status === "error") return <ErrorState message={status.error} onRetry={status.reload} />;
  const active = status.data.activeRun;
  if (!active) {
    return (
      <Card>
        <EmptyState title="No run is open">
          {status.data.mongo.status === "connected"
            ? "No round in a non-terminal state was found. Start a run from the Python runner, then return here."
            : "MongoDB is not connected, so open runs cannot be detected."}
        </EmptyState>
        <div className="text-center"><Link href="/new" className="text-primary hover:underline">Check a dataset on New Run</Link></div>
      </Card>
    );
  }
  return <ActiveRun runId={active.runId} demo={status.data.mode === "demo"} />;
}

