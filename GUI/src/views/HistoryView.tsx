"use client";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { ChevronDown, Search } from "lucide-react";
import { OutcomePill, StatePill } from "@/components/runs/RunsTable";
import { Card, EmptyState, ErrorState, Loading } from "@/components/ui";
import { fetchJson } from "@/lib/api-client";
import { formatDateTime, formatDuration } from "@/lib/format";
import type { RunSummary, RunsResponse } from "@/types/api";

const STATE_FILTERS = [["all", "All statuses"], ["completed", "Completed"], ["failed", "Failed"], ["inconclusive", "Inconclusive"], ["open", "Open"]] as const;
const OUTCOME_FILTERS = [["all", "All Judge outcomes"], ["pass", "PASS"], ["reject", "REJECT"], ["inconclusive", "INCONCLUSIVE"], ["none", "No decision"]] as const;
const field = "rounded border border-outline bg-surface px-sm py-xs text-body-md";

export function HistoryView() {
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [total, setTotal] = useState<number | null>(null);
  const [cursor, setCursor] = useState<string | null>(null);
  const [mode, setMode] = useState<"live" | "demo">("live");
  const [phase, setPhase] = useState<"loading" | "error" | "ready">("loading");
  const [error, setError] = useState("");
  const [loadingMore, setLoadingMore] = useState(false);
  const [q, setQ] = useState("");
  const [stateF, setStateF] = useState("all");
  const [outF, setOutF] = useState("all");

  const load = useCallback(async (before: string | null) => {
    const url = before ? `/api/runs?before=${encodeURIComponent(before)}` : "/api/runs";
    try {
      const page = await fetchJson<RunsResponse>(url);
      setRuns((prev) => (before ? [...prev, ...page.runs] : page.runs));
      setTotal(page.total);
      setCursor(page.nextCursor);
      setMode(page.mode);
      setPhase("ready");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Request failed.");
      if (!before) setPhase("error");
    }
  }, []);

  // Initial load: exactly one request for the latest five.
  useEffect(() => { void load(null); }, [load]);

  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return runs.filter((r) => {
      if (needle && ![r.runId, r.evaluationSetId, r.detectionName].some((v) => v?.toLowerCase().includes(needle))) return false;
      const open = r.state !== "completed" && r.state !== "failed" && r.state !== "inconclusive";
      if (stateF === "open" ? !open : stateF !== "all" && r.state !== stateF) return false;
      if (outF === "none" ? r.outcome !== null && r.outcome !== "failed" : outF !== "all" && r.outcome !== outF) return false;
      return true;
    });
  }, [runs, q, stateF, outF]);

  return (
    <>
      <Card className="flex flex-wrap items-center justify-between gap-md" aria-label="Filters">
        <div className="relative flex-1 min-w-64 max-w-xl">
          <Search className="w-4 h-4 absolute left-sm top-1/2 -translate-y-1/2 text-muted" aria-hidden="true" />
          <label htmlFor="hist-search" className="sr-only">Search loaded runs</label>
          <input id="hist-search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search by run ID, dataset, or detection…" className={`${field} w-full pl-8 py-sm`} />
        </div>
        <div className="flex gap-sm">
          <label className="sr-only" htmlFor="hist-state">Status</label>
          <select id="hist-state" className={field} value={stateF} onChange={(e) => setStateF(e.target.value)}>
            {STATE_FILTERS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <label className="sr-only" htmlFor="hist-outcome">Judge outcome</label>
          <select id="hist-outcome" className={field} value={outF} onChange={(e) => setOutF(e.target.value)}>
            {OUTCOME_FILTERS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        </div>
      </Card>

      <Card className="flex flex-col gap-md" aria-labelledby="hist-h">
        <h2 id="hist-h" className="sr-only">Runs, newest first</h2>
        {phase === "loading" && <Loading label="Loading the latest five runs…" />}
        {phase === "error" && <ErrorState message={error} onRetry={() => { setPhase("loading"); void load(null); }} />}
        {phase === "ready" && runs.length === 0 && <EmptyState title="No runs recorded yet">Rounds appear here after the Python workflow stores them in MongoDB.</EmptyState>}
        {phase === "ready" && runs.length > 0 && (
          <>
            <div className="rounded border border-outline-variant overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <caption className="sr-only">Runs, newest first</caption>
                <thead className="bg-surface-container-low border-b border-outline-variant">
                  <tr>{["Run ID", "Status", "Judge outcome", "Dataset", "Detection", "Duration", "Date"].map((h) => <th key={h} scope="col" className="px-md py-sm font-label text-label-md text-on-surface-variant">{h}</th>)}</tr>
                </thead>
                <tbody className="divide-y divide-outline-variant">
                  {shown.map((r) => (
                    <tr key={r.runId} className="hover:bg-surface-canvas">
                      <td className="px-md py-sm"><Link href={`/runs/${encodeURIComponent(r.runId)}`} className="font-mono text-mono-sm text-primary hover:underline break-all">{r.runId}</Link></td>
                      <td className="px-md py-sm"><StatePill state={r.state} stale={r.possiblyStale} /></td>
                      <td className="px-md py-sm"><OutcomePill outcome={r.outcome} /></td>
                      <td className="px-md py-sm font-mono text-mono-sm break-all">{r.evaluationSetId ?? "—"}</td>
                      <td className="px-md py-sm text-body-md">{r.detectionName ?? "—"}</td>
                      <td className="px-md py-sm font-mono text-mono-sm tabular-nums">{formatDuration(r.durationSeconds)}</td>
                      <td className="px-md py-sm font-mono text-mono-sm text-on-surface-variant">{formatDateTime(r.createdAt)}</td>
                    </tr>
                  ))}
                  {shown.length === 0 && <tr><td colSpan={7} className="px-md py-lg text-center text-body-sm text-on-surface-variant">No loaded run matches these filters. Filters apply only to loaded runs.</td></tr>}
                </tbody>
              </table>
            </div>
            <div className="flex items-center justify-between gap-md flex-wrap">
              <p className="text-body-sm text-on-surface-variant" aria-live="polite">
                Showing {runs.length}{total !== null ? ` of ~${total}` : ""} runs{mode === "demo" ? " (demo data)" : ""}. Newest first.
              </p>
              {cursor && (
                <button type="button" disabled={loadingMore} onClick={async () => { setLoadingMore(true); await load(cursor); setLoadingMore(false); }}
                  className="inline-flex items-center gap-xs px-md py-sm rounded border border-outline bg-surface text-label-lg hover:bg-surface-container-low disabled:opacity-60">
                  <ChevronDown className="w-4 h-4" aria-hidden="true" />{loadingMore ? "Loading…" : "Load 5 more"}
                </button>
              )}
            </div>
            {error && phase === "ready" && <ErrorState message={error} title="Could not load more runs" />}
          </>
        )}
      </Card>
    </>
  );
}
