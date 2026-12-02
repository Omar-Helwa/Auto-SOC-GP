"use client";
import Link from "next/link";
import { ArrowLeft, Scale } from "lucide-react";
import { OutcomePill, StatePill } from "@/components/runs/RunsTable";
import { Terminal } from "@/components/runs/Terminal";
import { WorkflowDiagram } from "@/components/workflow/WorkflowDiagram";
import { Card, EmptyState, ErrorState, Loading, Pill, RoleLegend, Unavailable } from "@/components/ui";
import { useApi } from "@/lib/api-client";
import { formatDateTime, formatDuration, formatMetric } from "@/lib/format";
import { STAGES, lastGoodState, stageName, stageStatuses } from "@/lib/workflow";
import type { MetricSet, RunDetail, RunLogResponse } from "@/types/api";

function Metric({ label, value, pct }: { label: string; value: number | null; pct?: boolean }) {
  return (
    <div className="rounded border border-outline-variant bg-surface-container-low p-sm">
      <dt className="text-label-md text-on-surface-variant">{label}</dt>
      <dd className="font-mono text-title-lg tabular-nums">
        {value === null ? <Unavailable /> : pct ? `${(value * 100).toFixed(1)}%` : value.toLocaleString("en-US")}
      </dd>
    </div>
  );
}

const ROWS: Array<[string, keyof MetricSet, boolean]> = [
  ["True positives (attack events matched)", "truePositives", false],
  ["False positives (benign matched)", "falsePositives", false],
  ["True negatives", "trueNegatives", false],
  ["False negatives", "falseNegatives", false],
  ["Precision", "precision", true],
  ["Recall", "recall", true],
  ["Accuracy", "accuracy", true],
  ["F1 score", "f1", true],
];

function cell(v: number | null, pct: boolean) {
  return v === null ? <Unavailable /> : pct ? `${(v * 100).toFixed(1)}%` : v.toLocaleString("en-US");
}
function delta(a: number | null, b: number | null, pct: boolean) {
  if (a === null || b === null) return <Unavailable />;
  const d = b - a;
  const text = pct ? `${d >= 0 ? "+" : ""}${(d * 100).toFixed(1)} pts` : `${d >= 0 ? "+" : ""}${d.toLocaleString("en-US")}`;
  return d === 0 ? "0 (measured)" : text;
}

function Accordion({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <details className="rounded border border-outline-variant bg-surface">
      <summary className="cursor-pointer px-md py-sm text-title-md">{title}</summary>
      <div className="px-md pb-md text-body-sm">{children}</div>
    </details>
  );
}

export function RunDetailsView({ runId }: { runId: string }) {
  const detail = useApi<RunDetail>(`/api/runs/${encodeURIComponent(runId)}`);
  const log = useApi<RunLogResponse>(`/api/runs/${encodeURIComponent(runId)}/log`);

  if (detail.status === "loading") return <Loading label="Loading run…" />;
  if (detail.status === "error") return <ErrorState message={detail.error} onRetry={detail.reload} title="Could not load this run" />;
  const d = detail.data;
  const statuses = stageStatuses(d.state, lastGoodState(d));
  const j = d.judge;
  // Seconds spent in each state, from consecutive transition timestamps.
  const stageTime = new Map<string, number>();
  d.transitions.forEach((t, i) => {
    const next = d.transitions[i + 1];
    if (next && t.at && next.at) stageTime.set(t.toState, (Date.parse(next.at) - Date.parse(t.at)) / 1000);
  });

  return (
    <>
      <div className="flex items-center gap-sm">
        <Link href="/history" className="inline-flex items-center gap-xs text-label-lg text-on-surface-variant hover:text-primary"><ArrowLeft className="w-4 h-4" aria-hidden="true" />History</Link>
        <span aria-hidden="true">/</span>
        <h2 className="font-mono text-title-lg tabular-nums break-all">{d.runId}</h2>
      </div>

      <Card aria-label="Run summary">
        <dl className="grid grid-cols-2 lg:grid-cols-5 gap-md text-body-sm">
          <div><dt className="text-on-surface-variant">Dataset / shard</dt><dd className="font-mono text-mono-md break-all">{d.evaluationSetId ?? <Unavailable />}</dd></div>
          <div><dt className="text-on-surface-variant">Selected detection</dt><dd className="text-title-md">{d.detectionName ?? <Unavailable />}</dd></div>
          <div><dt className="text-on-surface-variant">Final status</dt><dd className="mt-xs flex gap-xs flex-wrap"><StatePill state={d.state} stale={d.possiblyStale} /><OutcomePill outcome={d.outcome} /></dd></div>
          <div><dt className="text-on-surface-variant">Start → end</dt><dd className="font-mono text-mono-sm">{formatDateTime(d.createdAt)}<br />{d.closedAt ? formatDateTime(d.closedAt) : "not closed"}</dd></div>
          <div><dt className="text-on-surface-variant">Total duration</dt><dd className="font-mono text-title-lg tabular-nums">{formatDuration(d.durationSeconds)}</dd></div>
        </dl>
        {d.evaluationSetChecksum && <p className="mt-sm text-body-sm text-on-surface-variant">Checksum <span className="font-mono break-all">{d.evaluationSetChecksum}</span></p>}
      </Card>

      {d.error && (
        <div role="alert" className="rounded border border-error/40 bg-error-container p-md text-on-error-container">
          <p className="text-title-md">Round error{d.error.category ? ` (${d.error.category})` : ""}</p>
          <p className="text-body-sm">{d.error.message ?? "No message recorded."}</p>
        </div>
      )}

      <Card className="flex flex-col gap-md" aria-labelledby="tl-h">
        <h2 id="tl-h" className="font-headline text-headline-md">Workflow Timeline &amp; Stage Attempts</h2>
        <RoleLegend />
        <WorkflowDiagram statuses={statuses} attempts={d.attemptsPerStep} />
        {d.transitions.length === 0 ? <EmptyState title="No transitions recorded" /> : (
          <div className="overflow-x-auto rounded border border-outline-variant">
            <table className="w-full text-left text-body-sm">
              <caption className="sr-only">State transitions</caption>
              <thead className="bg-surface-container-low"><tr>{["#", "From", "To", "At", "Time in state", "Detail"].map((h) => <th key={h} scope="col" className="px-md py-sm font-label text-label-md text-on-surface-variant">{h}</th>)}</tr></thead>
              <tbody className="divide-y divide-outline-variant">
                {d.transitions.map((t) => (
                  <tr key={t.sequence}>
                    <td className="px-md py-sm tabular-nums">{t.sequence}</td>
                    <td className="px-md py-sm">{t.fromState ? stageName(t.fromState) : "—"}</td>
                    <td className="px-md py-sm">{stageName(t.toState)}</td>
                    <td className="px-md py-sm font-mono text-mono-sm">{formatDateTime(t.at)}</td>
                    <td className="px-md py-sm font-mono text-mono-sm tabular-nums">{formatDuration(stageTime.get(t.toState) ?? null)}</td>
                    <td className="px-md py-sm">{t.detail || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card className="flex flex-col gap-md" aria-labelledby="judge-h">
        <div className="flex items-center justify-between gap-sm flex-wrap">
          <h2 id="judge-h" className="font-headline text-headline-md flex items-center gap-sm"><Scale className="w-5 h-5 text-judge" aria-hidden="true" />Judge Scorecard</h2>
          {j && <Pill tone={j.status === "PASS" ? "purple" : j.status === "REJECT" ? "amber" : "slate"}>{j.status}</Pill>}
        </div>
        {!j ? (
          <EmptyState title="No Judge decision recorded">
            {d.state === "completed" ? "The round completed but no judge_result document was found for it." : "The round stopped or is still running before the Judge step. Metrics are unavailable, not zero."}
          </EmptyState>
        ) : (
          <>
            <dl className="grid grid-cols-2 md:grid-cols-4 gap-sm">
              <Metric label="True positives" value={j.candidate?.truePositives ?? null} />
              <Metric label="False positives" value={j.candidate?.falsePositives ?? null} />
              <Metric label="True negatives" value={j.candidate?.trueNegatives ?? null} />
              <Metric label="False negatives" value={j.candidate?.falseNegatives ?? null} />
              <Metric label="Precision" value={j.candidate?.precision ?? null} pct />
              <Metric label="Recall" value={j.candidate?.recall ?? null} pct />
              <Metric label="Accuracy" value={j.candidate?.accuracy ?? null} pct />
              <Metric label="F1 score" value={j.candidate?.f1 ?? null} />
            </dl>
            <p className="text-body-sm text-on-surface-variant">Candidate rule metrics. AUC-ROC: <Unavailable>Unavailable (binary rule output)</Unavailable></p>

            <div className="overflow-x-auto rounded border border-outline-variant">
              <table className="w-full text-left text-body-sm">
                <caption className="sr-only">Baseline versus candidate</caption>
                <thead className="bg-surface-container-low"><tr>{["Metric", "Baseline", "Candidate", "Delta"].map((h) => <th key={h} scope="col" className="px-md py-sm font-label text-label-md text-on-surface-variant">{h}</th>)}</tr></thead>
                <tbody className="divide-y divide-outline-variant">
                  {ROWS.map(([label, key, pct]) => (
                    <tr key={key}>
                      <th scope="row" className="px-md py-sm font-normal">{label}</th>
                      <td className="px-md py-sm font-mono tabular-nums">{cell(j.baseline?.[key] ?? null, pct)}</td>
                      <td className="px-md py-sm font-mono tabular-nums">{cell(j.candidate?.[key] ?? null, pct)}</td>
                      <td className="px-md py-sm font-mono tabular-nums">{delta(j.baseline?.[key] ?? null, j.candidate?.[key] ?? null, pct)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="rounded border border-judge/40 bg-judge-container p-md text-on-judge-container">
              <p className="text-title-md">Judge decision: {j.status}</p>
              {j.reasons.length > 0 ? <ul className="list-disc pl-lg text-body-sm mt-xs">{j.reasons.map((r) => <li key={r}>{r}</li>)}</ul> : <p className="text-body-sm">No reasons recorded.</p>}
              {j.failedGates.length > 0 && <p className="text-body-sm mt-xs">Failed gates: {j.failedGates.join(", ")}</p>}
            </div>
            {j.gates.length > 0 && (
              <ul className="grid md:grid-cols-2 gap-sm text-body-sm" aria-label="Mandatory gates">
                {j.gates.map((g) => <li key={g.gateId} className="rounded border border-outline-variant p-sm"><strong>{g.gateId}</strong>: {g.status}{g.reason ? ` — ${g.reason}` : ""}</li>)}
              </ul>
            )}
          </>
        )}
      </Card>

      <Card className="flex flex-col gap-sm" aria-labelledby="art-h">
        <h2 id="art-h" className="font-headline text-headline-md">Stage Artifacts &amp; Proposals</h2>
        <Accordion title="Stored artifact references">
          {Object.keys(d.artifacts).length === 0 ? <Unavailable>No artifact references on this round.</Unavailable> : (
            <dl className="grid gap-xs">{Object.entries(d.artifacts).map(([k, v]) => <div key={k}><dt className="font-medium inline">{k}: </dt><dd className="inline font-mono text-mono-sm break-all">{v}</dd></div>)}</dl>
          )}
          <p className="mt-xs text-on-surface-variant">References only. Red and Blue proposal bodies live in their own collections and are not loaded here.</p>
        </Accordion>
        <Accordion title="Baseline rule (frozen in the round)">
          {d.ruleText ? <pre className="font-mono text-mono-sm whitespace-pre-wrap break-words bg-surface-container-low rounded p-sm max-h-64 overflow-auto">{d.ruleText}</pre> : <Unavailable>Rule text unavailable.</Unavailable>}
        </Accordion>
        <Accordion title="Attempts">
          {d.attempts.length === 0 ? <Unavailable>No attempts recorded.</Unavailable> : (
            <ul className="space-y-xs">{d.attempts.map((a, i) => <li key={i}>{stageName(a.state)} #{a.number}: {a.outcome}{a.error ? ` (${a.errorCategory ?? "error"}: ${a.error})` : ""}</li>)}</ul>
          )}
        </Accordion>
        <Accordion title="Audit log">
          {log.status === "loading" && <Loading />}
          {log.status === "error" && <ErrorState message={log.error} onRetry={log.reload} />}
          {log.status === "success" && <Terminal entries={log.data.entries} truncated={log.data.truncated} filename={`${d.runId}-audit.log`} />}
        </Accordion>
        <Accordion title="Raw run record (as served by the API)">
          <pre className="font-mono text-mono-sm whitespace-pre-wrap break-words max-h-80 overflow-auto bg-surface-container-low rounded p-sm">{JSON.stringify(d, null, 2)}</pre>
        </Accordion>
      </Card>
    </>
  );
}
