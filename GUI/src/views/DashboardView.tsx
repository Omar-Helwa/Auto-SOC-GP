"use client";
import Link from "next/link";
import { Activity, PlayCircle, PlusCircle, Radio } from "lucide-react";
import { StatePill, RunsTable } from "@/components/runs/RunsTable";
import { WorkflowDiagram } from "@/components/workflow/WorkflowDiagram";
import { Card, EmptyState, ErrorState, Loading, Pill, RoleLegend } from "@/components/ui";
import { useStatus } from "@/components/layout/status-context";
import { useApi, useNow } from "@/lib/api-client";
import { elapsedSince, formatDuration } from "@/lib/format";
import { STAGES, stageName, stageStatuses } from "@/lib/workflow";
import type { DatasetsResponse, RunsResponse } from "@/types/api";

const btnPrimary = "inline-flex items-center justify-center gap-sm px-md py-sm rounded bg-primary text-on-primary font-label text-label-lg hover:opacity-90";
const btnSecondary = "inline-flex items-center justify-center gap-sm px-md py-sm rounded bg-surface text-on-surface border border-outline font-label text-label-lg hover:bg-surface-container-low";

export function DashboardView() {
  const status = useStatus();
  const runs = useApi<RunsResponse>("/api/runs");
  const datasets = useApi<DatasetsResponse>("/api/datasets");
  const now = useNow(status.status === "success" && !!status.data.activeRun);
  const active = status.status === "success" ? status.data.activeRun : null;
  const statuses = stageStatuses(active ? active.state : null);
  const activeStage = active ? STAGES[Math.min(STAGES.findIndex((s) => s.state === active.state) + 1, 7)] : null;
  const elapsed = active ? elapsedSince(active.createdAt, now) : null;

  return (
    <>
      <Card className="flex flex-col md:flex-row md:items-center justify-between gap-md" aria-labelledby="run-status-h">
        <div className="flex flex-col gap-xs">
          <h2 id="run-status-h" className="sr-only">Current run status</h2>
          {status.status === "loading" && <Loading label="Checking run status…" />}
          {status.status === "error" && <ErrorState message={status.error} onRetry={status.reload} title="Could not read run status" />}
          {status.status === "success" && !active && (
            <>
              <div className="flex items-center gap-sm"><Pill tone="slate" icon={<Activity className="w-3.5 h-3.5" aria-hidden="true" />}>Idle</Pill></div>
              <p className="text-body-md text-on-surface-variant">
                {status.data.mongo.status === "connected" ? "No open run found in the rounds collection." : "Run state is unknown because MongoDB is not connected."}
              </p>
            </>
          )}
          {active && (
            <>
              <div className="flex items-center gap-sm flex-wrap">
                <Pill tone={active.possiblyStale ? "amber" : "green"} icon={<PlayCircle className="w-3.5 h-3.5" aria-hidden="true" />}>
                  {active.possiblyStale ? "Open, no recent update" : "Running"}
                </Pill>
                <span className="font-mono text-mono-md tabular-nums">{active.runId}</span>
                <span className="text-body-sm text-on-surface-variant">{active.evaluationSetId} · {active.detectionName}</span>
              </div>
              <p className="text-body-md text-on-surface-variant">
                Active stage: <strong className="text-on-surface">{activeStage?.name}</strong> (inferred from last recorded state: {stageName(active.state)}) · Elapsed:{" "}
                <span className="font-mono tabular-nums text-on-surface">{formatDuration(elapsed)}</span>
              </p>
            </>
          )}
        </div>
        <div className="flex items-center gap-sm flex-wrap">
          <Link href="/live" className={btnSecondary}><Radio className="w-4 h-4" aria-hidden="true" />Open Live View</Link>
          <Link href="/new" className={btnPrimary}><PlusCircle className="w-4 h-4" aria-hidden="true" />Start New Run</Link>
        </div>
      </Card>

      <Card className="flex flex-col gap-md" aria-labelledby="wf-h">
        <div>
          <h2 id="wf-h" className="font-headline text-headline-md">Detection Improvement Workflow</h2>
          <p className="text-body-sm text-on-surface-variant">
            Role-coded progression across Orchestrator, Red Team, Blue Team and the Deterministic Judge. {active ? "Showing the open run." : "No open run, so every stage is waiting."}
          </p>
        </div>
        <RoleLegend />
        <WorkflowDiagram statuses={statuses} />
      </Card>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-lg items-start">
        <Card className="xl:col-span-2 flex flex-col gap-md" aria-labelledby="recent-h">
          <div className="flex items-center justify-between gap-md">
            <div>
              <h2 id="recent-h" className="font-headline text-headline-md">Recent Runs</h2>
              <p className="text-body-sm text-on-surface-variant">Latest five rounds, newest first.</p>
            </div>
            <Link href="/history" className="font-label text-label-lg text-primary hover:underline">View history</Link>
          </div>
          {runs.status === "loading" && <Loading label="Loading recent runs…" />}
          {runs.status === "error" && <ErrorState message={runs.error} onRetry={runs.reload} />}
          {runs.status === "success" && runs.data.runs.length === 0 && <EmptyState title="No runs recorded yet">Completed and failed rounds appear here once the Python workflow stores them.</EmptyState>}
          {runs.status === "success" && runs.data.runs.length > 0 && <RunsTable runs={runs.data.runs} caption="Latest five runs" />}
        </Card>

        <div className="flex flex-col gap-lg">
          <Card className="flex flex-col gap-sm" aria-labelledby="ds-h">
            <h2 id="ds-h" className="font-headline text-headline-md">Dataset Readiness</h2>
            {datasets.status === "loading" && <Loading />}
            {datasets.status === "error" && <ErrorState message={datasets.error} onRetry={datasets.reload} />}
            {datasets.status === "success" && datasets.data.datasets.length === 0 && <EmptyState title="No prepared evaluation sets found" />}
            {datasets.status === "success" && datasets.data.datasets.length > 0 && (() => {
              const list = datasets.data.datasets;
              const ready = list.filter((d) => d.manifestJudgeReady === true && d.labelCoverageComplete === true);
              return (
                <>
                  <p className="text-body-md"><strong>{ready.length}</strong> of <strong>{list.length}</strong> prepared sets are marked judge-ready with complete labels.</p>
                  <p className="text-body-sm text-on-surface-variant">
                    This is what the dataset files claim. Readiness is only proven by the Python preflight on the New Run screen.
                  </p>
                  {ready.length === 0 && <Pill tone="amber">No set is ready for a Judge evaluation</Pill>}
                </>
              );
            })()}
          </Card>

          <Card className="flex flex-col gap-sm" aria-labelledby="conn-h">
            <h2 id="conn-h" className="font-headline text-headline-md">Connections</h2>
            {status.status === "success" ? (
              <dl className="text-body-sm space-y-xs">
                <div><dt className="font-medium inline">MongoDB: </dt><dd className="inline text-on-surface-variant">{status.data.mongo.detail}</dd></div>
                <div><dt className="font-medium inline">Splunk: </dt><dd className="inline text-on-surface-variant">{status.data.splunk.detail}</dd></div>
              </dl>
            ) : <Loading />}
          </Card>
        </div>
      </div>
    </>
  );
}

