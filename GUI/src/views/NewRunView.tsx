"use client";
import { useEffect, useMemo, useState } from "react";
import { CheckCircle2, Play, Search, TriangleAlert, XCircle } from "lucide-react";
import { BlockedState, Card, EmptyState, ErrorState, Loading, Pill, Unavailable } from "@/components/ui";
import { useStatus } from "@/components/layout/status-context";
import { fetchJson, useApi } from "@/lib/api-client";
import { formatCount } from "@/lib/format";
import type { DatasetSummary, DatasetsResponse, PreflightResponse } from "@/types/api";
import { authHeaders, LaunchPanel, TokenField } from "./LaunchPanel";

const field = "w-full rounded border border-outline bg-surface px-md py-sm text-body-md";

function ReviewPill({ d }: { d: DatasetSummary }) {
  if (d.labelCoverageComplete === true) return <Pill tone="green" icon={<CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />}>Reviewed</Pill>;
  if (d.labelCoverageComplete === null) return <Pill tone="slate">Labels unavailable</Pill>;
  return <Pill tone="amber" icon={<TriangleAlert className="w-3.5 h-3.5" aria-hidden="true" />}>Unreviewed</Pill>;
}

function Check({ ok, label, detail }: { ok: boolean | null; label: string; detail: string }) {
  return (
    <li className="flex items-start justify-between gap-md rounded border border-outline-variant p-sm">
      <span className="flex items-start gap-sm">
        {ok === true ? <CheckCircle2 className="w-4 h-4 text-orchestrator mt-0.5" aria-hidden="true" /> : <XCircle className={ok === false ? "w-4 h-4 text-error mt-0.5" : "w-4 h-4 text-muted mt-0.5"} aria-hidden="true" />}
        <span className="text-body-md">{label}<span className="sr-only">: {ok === true ? "passed" : ok === false ? "not met" : "not checked"}</span></span>
      </span>
      <span className="font-mono text-mono-sm text-on-surface-variant text-right">{detail}</span>
    </li>
  );
}

const STEPS = ["Choose Dataset", "Select Detection Rule", "Review Preflight", "Confirm & Launch"];

export function NewRunView() {
  const status = useStatus();
  const sets = useApi<DatasetsResponse>("/api/datasets");
  const [query, setQuery] = useState("");
  const [setId, setSetId] = useState<string | null>(null);
  const [detId, setDetId] = useState<string | null>(null);
  const [pre, setPre] = useState<{ phase: "idle" | "running" | "done" | "error"; data?: PreflightResponse; error?: string }>({ phase: "idle" });
  const [provider, setProvider] = useState("mock");
  const [hostedOk, setHostedOk] = useState(false);
  const [launchId, setLaunchId] = useState<string | null>(null);
  const [startError, setStartError] = useState<string | null>(null);
  const hosted = provider === "groq" || provider === "xai";

  const all = sets.status === "success" ? sets.data.datasets : [];
  const filtered = useMemo(() => all.filter((d) => `${d.evaluationSetId} ${d.datasetId ?? ""}`.toLowerCase().includes(query.trim().toLowerCase())), [all, query]);
  const ds = all.find((d) => d.evaluationSetId === setId) ?? null;

  useEffect(() => {
    if (!setId || !detId) { setPre({ phase: "idle" }); return; }
    let alive = true;
    setPre({ phase: "running" });
    fetchJson<PreflightResponse>("/api/preflight", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ evaluationSetId: setId, detectionId: detId }) })
      .then((data) => alive && setPre({ phase: "done", data }))
      .catch((e) => alive && setPre({ phase: "error", error: e instanceof Error ? e.message : "Preflight failed." }));
    return () => { alive = false; };
  }, [setId, detId]);

  const det = ds?.detections.find((x) => x.detectionId === detId) ?? null;
  const launch = status.status === "success" ? status.data.launch : null;
  const preflightPassed = pre.phase === "done" && pre.data?.passed === true;
  const canStart = preflightPassed && launch?.available === true && !launchId && (!hosted || hostedOk);
  const step = !setId ? 1 : !detId ? 2 : !preflightPassed ? 3 : 4;
  const startReason = !setId || !detId ? "Choose a dataset and a detection." : pre.phase === "running" ? "Preflight is running." : !preflightPassed ? "Preflight has blockers." : launch && !launch.available ? launch.reason : "";

  return (
    <>
      <Card className="!p-md" aria-label="Progress">
        <ol className="grid grid-cols-2 md:grid-cols-4 gap-md">
          {STEPS.map((s, i) => (
            <li key={s} aria-current={step === i + 1 ? "step" : undefined} className="flex items-center gap-sm text-label-lg">
              <span className={`w-6 h-6 rounded-full flex items-center justify-center text-label-md ${step >= i + 1 ? "bg-primary text-on-primary" : "bg-surface-container text-on-surface-variant"}`}>{i + 1}</span>
              {s}
            </li>
          ))}
        </ol>
      </Card>

      <Card className="flex flex-col gap-md" aria-labelledby="ds-h">
        <div className="flex flex-wrap items-start justify-between gap-md">
          <div>
            <h2 id="ds-h" className="font-headline text-headline-md">1. Choose a Prepared Dataset or Shard</h2>
            <p className="text-body-sm text-on-surface-variant">Read from the prepared evaluation sets on disk. Counts and review status are copied from their files, not inferred.</p>
          </div>
          <div className="relative w-full sm:w-72">
            <Search className="w-4 h-4 absolute left-sm top-1/2 -translate-y-1/2 text-muted" aria-hidden="true" />
            <label htmlFor="ds-search" className="sr-only">Search datasets or shards</label>
            <input id="ds-search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search datasets or shards…" className={`${field} pl-8`} />
          </div>
        </div>
        {sets.status === "loading" && <Loading label="Reading prepared evaluation sets…" />}
        {sets.status === "error" && <ErrorState message={sets.error} onRetry={sets.reload} />}
        {sets.status === "success" && all.length === 0 && <EmptyState title="No prepared evaluation sets found">Build one with the scripts in 05_platform_integrations/labelled_data/public_datasets/scripts.</EmptyState>}
        {sets.status === "success" && all.length > 0 && (
          <fieldset>
            <legend className="sr-only">Evaluation set</legend>
            <div className="rounded border border-outline-variant overflow-x-auto max-h-80 overflow-y-auto">
              <table className="w-full text-left border-collapse">
                <thead className="bg-surface-container-low sticky top-0">
                  <tr>{["", "Dataset / Shard ID", "Events", "Attack / Benign / Unlabeled", "Review status", "Rules"].map((h, i) => <th key={i} scope="col" className="px-md py-sm font-label text-label-md text-on-surface-variant">{h || <span className="sr-only">Select</span>}</th>)}</tr>
                </thead>
                <tbody className="divide-y divide-outline-variant">
                  {filtered.map((d) => (
                    <tr key={d.evaluationSetId} className={d.evaluationSetId === setId ? "bg-primary-container/40" : "hover:bg-surface-canvas"}>
                      <td className="px-md py-sm"><input type="radio" name="evalset" id={`es-${d.evaluationSetId}`} checked={d.evaluationSetId === setId} onChange={() => { setSetId(d.evaluationSetId); setDetId(null); }} aria-label={`Select ${d.evaluationSetId}`} /></td>
                      <td className="px-md py-sm"><label htmlFor={`es-${d.evaluationSetId}`} className="cursor-pointer"><div className="font-mono text-mono-sm break-all">{d.evaluationSetId}</div><div className="text-body-sm text-on-surface-variant">{d.datasetId ?? "—"}</div></label></td>
                      <td className="px-md py-sm font-mono text-mono-sm tabular-nums">{formatCount(d.events)}</td>
                      <td className="px-md py-sm font-mono text-mono-sm tabular-nums"><span className="text-red-team">{formatCount(d.attack)}</span> / <span className="text-blue-team">{formatCount(d.benign)}</span> / {formatCount(d.unlabeled)}</td>
                      <td className="px-md py-sm"><ReviewPill d={d} />{d.benign === 0 && <div className="mt-xs"><Pill tone="amber">No benign labels</Pill></div>}</td>
                      <td className="px-md py-sm tabular-nums">{d.detections.length}</td>
                    </tr>
                  ))}
                  {filtered.length === 0 && <tr><td colSpan={6} className="px-md py-lg text-center text-body-sm text-on-surface-variant">No set matches “{query}”.</td></tr>}
                </tbody>
              </table>
            </div>
          </fieldset>
        )}
      </Card>

      <div className="grid lg:grid-cols-2 gap-lg items-start">
        <Card className="flex flex-col gap-sm" aria-labelledby="det-h">
          <h2 id="det-h" className="font-headline text-headline-md">2. Choose Detection Rule</h2>
          {!ds && <p className="text-body-sm text-on-surface-variant">Select a dataset first.</p>}
          {ds && ds.detections.length === 0 && <EmptyState title="This set has no detections" />}
          {ds && ds.detections.length > 0 && (
            <fieldset className="flex flex-col gap-sm max-h-96 overflow-auto">
              <legend className="sr-only">Detection</legend>
              {ds.detections.map((x) => (
                <label key={x.detectionId} className={`flex gap-sm rounded border p-sm cursor-pointer ${x.detectionId === detId ? "border-primary bg-primary-container/30" : "border-outline-variant hover:bg-surface-canvas"}`}>
                  <input type="radio" name="detection" checked={x.detectionId === detId} onChange={() => setDetId(x.detectionId)} />
                  <span className="flex-1">
                    <span className="block text-title-md">{x.name}</span>
                    <span className="block font-mono text-mono-sm text-on-surface-variant break-all">{x.detectionId}</span>
                    <span className="flex gap-xs flex-wrap mt-xs">
                      {x.techniques.map((t) => <Pill key={t} tone="slate">{t}</Pill>)}
                      {x.runnable === false && <Pill tone="amber">Not runnable</Pill>}
                    </span>
                  </span>
                </label>
              ))}
            </fieldset>
          )}
        </Card>

        <Card className="flex flex-col gap-sm" aria-labelledby="pre-h">
          <h2 id="pre-h" className="font-headline text-headline-md">3. Dataset Readiness &amp; Run Preflight</h2>
          <p className="text-body-sm text-on-surface-variant">File checks plus the Python runner’s own <code className="font-mono">--preflight-only</code>. Only the Python result can prove readiness.</p>
          {!ds || !det ? <p className="text-body-sm text-on-surface-variant">Select a dataset and detection to run preflight.</p> : (
            <>
              <ul className="flex flex-col gap-sm" aria-label="Preflight checklist">
                <Check ok={ds.unlabeled === null ? null : ds.unlabeled === 0} label="No unlabeled events remaining" detail={`${formatCount(ds.unlabeled)} unlabeled`} />
                <Check ok={ds.labelCoverageComplete} label="Human label review recorded" detail={ds.labelCoverageComplete ? "coverage.complete = true" : ds.labelCoverageComplete === null ? "label file unavailable" : "coverage.complete = false"} />
                <Check ok={ds.attack === null || ds.benign === null ? null : ds.attack > 0 && ds.benign > 0} label="Attack and benign examples present" detail={`${formatCount(ds.attack)} attack, ${formatCount(ds.benign)} benign`} />
                <Check ok={det.runnable} label="Detection is runnable" detail={det.runnable === null ? "unknown" : det.runnable ? "runnable" : "not runnable"} />
                <Check ok={pre.phase === "done" ? pre.data?.pythonPreflightRan === true && !pre.data.blockers.some((b) => b.source !== "dataset") : null} label="Python preflight passed" detail={pre.phase === "running" ? "running…" : pre.phase === "done" ? (pre.data?.pythonPreflightRan ? "ran" : "did not run") : "—"} />
              </ul>
              {pre.phase === "running" && <Loading label="Running Python preflight…" />}
              {pre.phase === "error" && <ErrorState message={pre.error ?? "Preflight failed."} title="Preflight request failed" />}
              {pre.phase === "done" && pre.data && pre.data.blockers.length > 0 && (
                <BlockedState title={`Start is blocked (${pre.data.blockers.length} blocker${pre.data.blockers.length === 1 ? "" : "s"})`} items={pre.data.blockers.map((b) => `${b.source === "dataset" ? "Dataset" : b.source === "python" ? "Python" : "Bridge"}: ${b.message}`)} />
              )}
              {pre.phase === "done" && pre.data?.passed && <p role="status" className="text-body-sm text-orchestrator-text">Dataset checks and the Python preflight passed.</p>}
              {pre.phase === "done" && pre.data?.pythonOutput && (
                <details className="text-body-sm"><summary className="cursor-pointer">Python preflight output</summary><pre className="mt-xs bg-slate-900 text-slate-100 rounded p-sm font-mono text-mono-sm whitespace-pre-wrap max-h-48 overflow-auto">{pre.data.pythonOutput}</pre></details>
              )}
            </>
          )}
        </Card>
      </div>

      <Card className="flex flex-col gap-md" aria-labelledby="conf-h">
        <div>
          <h2 id="conf-h" className="font-headline text-headline-md">4. Confirm Settings &amp; Start Run</h2>
          <p className="text-body-sm text-on-surface-variant">These map to runner options <code className="font-mono">--provider</code>, <code className="font-mono">--earliest-time</code> and <code className="font-mono">--latest-time</code>.</p>
        </div>
        <div className="grid md:grid-cols-2 gap-md">
          <div>
            <label htmlFor="provider" className="block text-label-md text-on-surface-variant mb-xs">Model / Provider</label>
            <select id="provider" className={field} value={provider} onChange={(e) => setProvider(e.target.value)}>
              <option value="mock">Mock Red, deterministic Blue (default)</option>
              <option value="none">None</option>
              <option value="groq">Groq (hosted; sends projected telemetry fields)</option>
              <option value="xai">xAI (hosted; sends projected telemetry fields)</option>
            </select>
          </div>
          <div>
            <label htmlFor="range" className="block text-label-md text-on-surface-variant mb-xs">Telemetry time range</label>
            <select id="range" className={field} defaultValue="all"><option value="all">All time, 0 → now (runner default)</option></select>
          </div>
        </div>
        <details className="rounded border border-outline-variant bg-surface-container-low p-sm text-body-sm">
          <summary className="cursor-pointer text-label-lg">Advanced options</summary>
          <p className="mt-xs text-on-surface-variant">Retry budget and step timeout come from the frozen round-request template (defaults: 2 attempts, 300 s). They are not editable here. Each Splunk search is shown below with its exact SPL and runs only after you approve it.</p>
        </details>
        <div className="grid md:grid-cols-2 gap-md">
          <TokenField />
          {hosted && (
            <label className="flex items-start gap-sm text-body-sm">
              <input type="checkbox" className="mt-1" checked={hostedOk} onChange={(e) => setHostedOk(e.target.checked)} />
              <span>I confirm the projected fields of this set&apos;s lab and public events may be sent to {provider}.</span>
            </label>
          )}
        </div>
        {startError && <p className="text-body-sm text-error" role="alert">{startError}</p>}
        <div className="flex items-center justify-between gap-md flex-wrap">
          <p className="text-body-sm text-on-surface-variant max-w-2xl" aria-live="polite">{canStart ? `Preflight passed. Ready to launch ${setId}.` : startReason}</p>
          <button type="button" disabled={!canStart} aria-describedby="start-reason" className="inline-flex items-center gap-sm px-lg py-sm rounded bg-primary text-on-primary text-label-lg hover:opacity-90 disabled:bg-surface-container disabled:text-muted disabled:cursor-not-allowed"
            onClick={async () => {
              setStartError(null);
              try {
                const r = await fetchJson<{ launchId: string }>("/api/runs", { method: "POST", headers: authHeaders(),
                  body: JSON.stringify({ evaluationSetId: setId, detectionId: detId, provider, confirmHostedTelemetry: hostedOk }) });
                setLaunchId(r.launchId);
              } catch (e) { setStartError(e instanceof Error ? e.message : "The run did not start."); }
            }}>
            <Play className="w-4 h-4" aria-hidden="true" />Start Run
          </button>
        </div>
        <span id="start-reason" className="sr-only">{startReason}</span>
        {!canStart && !ds && <Unavailable>Start stays disabled until a dataset, detection and passing preflight exist.</Unavailable>}
      </Card>
      {launchId && <LaunchPanel launchId={launchId} onClose={() => setLaunchId(null)} />}
    </>
  );
}
