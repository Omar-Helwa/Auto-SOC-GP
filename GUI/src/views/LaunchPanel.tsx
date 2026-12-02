"use client";
import { useEffect, useState } from "react";
import { CheckCircle2, Square, XCircle } from "lucide-react";
import { Card, Pill } from "@/components/ui";
import { fetchJson } from "@/lib/api-client";

interface PendingApproval {
  approvalId: string;
  operationId: string;
  proposalId: string | null;
  index: string;
  earliestTime: string;
  latestTime: string;
  spl: string;
  dataset: Record<string, string> | null;
  requestedAt: number;
  timeoutSeconds: number;
}

interface LaunchView {
  launchId: string;
  taskId: string;
  running: boolean;
  exitCode: number | null;
  output: string;
  pendingApprovals: PendingApproval[];
}

const TOKEN_KEY = "autosoc-launch-token";

export function getToken(): string {
  return typeof window === "undefined" ? "" : window.sessionStorage.getItem(TOKEN_KEY) ?? "";
}

export function TokenField() {
  const [token, setToken] = useState("");
  useEffect(() => setToken(getToken()), []);
  return (
    <div>
      <label htmlFor="launch-token" className="block text-label-md text-on-surface-variant mb-xs">Launch token</label>
      <input id="launch-token" type="password" autoComplete="off" className="w-full rounded border border-outline bg-surface px-md py-sm text-body-md font-mono"
        placeholder="Printed in the GUI server console" value={token}
        onChange={(e) => { setToken(e.target.value); window.sessionStorage.setItem(TOKEN_KEY, e.target.value.trim()); }} />
    </div>
  );
}

export function authHeaders(): HeadersInit {
  return { "Content-Type": "application/json", "X-AutoSOC-Token": getToken() };
}

export function LaunchPanel({ launchId, onClose }: { launchId: string; onClose: () => void }) {
  const [view, setView] = useState<LaunchView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    const tick = async () => {
      try {
        const v = await fetchJson<LaunchView>(`/api/launches/${launchId}`, { headers: authHeaders() });
        if (!alive) return;
        setView(v);
        setError(null);
        if (v.running) timer = setTimeout(tick, 1500);
      } catch (e) {
        if (alive) { setError(e instanceof Error ? e.message : "Could not read the run."); timer = setTimeout(tick, 3000); }
      }
    };
    let timer = setTimeout(tick, 0);
    return () => { alive = false; clearTimeout(timer); };
  }, [launchId]);

  const decide = async (approvalId: string, decision: "approve" | "reject") => {
    setBusy(approvalId);
    try {
      await fetchJson(`/api/launches/${launchId}/approval`, { method: "POST", headers: authHeaders(), body: JSON.stringify({ approvalId, decision }) });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Decision was not recorded.");
    } finally {
      setBusy(null);
    }
  };

  return (
    <Card className="flex flex-col gap-md" aria-labelledby="launch-h">
      <div className="flex items-center justify-between gap-md flex-wrap">
        <h2 id="launch-h" className="font-headline text-headline-md">Run {view?.taskId ?? launchId}</h2>
        {view && (view.running
          ? <Pill tone="amber">Running</Pill>
          : view.exitCode === 0 ? <Pill tone="green">Finished</Pill> : <Pill tone="slate">Exited ({view.exitCode})</Pill>)}
      </div>
      {error && <p className="text-body-sm text-error" role="alert">{error}</p>}

      {view?.pendingApprovals.map((a) => (
        <div key={a.approvalId} className="rounded border-2 border-primary p-md flex flex-col gap-sm" role="group" aria-label={`Approval for ${a.operationId}`}>
          <p className="text-label-lg">Splunk search approval required: {a.operationId}</p>
          <dl className="grid grid-cols-[max-content_1fr] gap-x-md gap-y-xs text-body-sm">
            <dt className="text-on-surface-variant">Index scope</dt><dd className="font-mono">{a.index}</dd>
            <dt className="text-on-surface-variant">Time range</dt><dd className="font-mono">{a.earliestTime} → {a.latestTime}</dd>
            {a.proposalId && <><dt className="text-on-surface-variant">Proposal</dt><dd className="font-mono">{a.proposalId}</dd></>}
            {a.dataset && <><dt className="text-on-surface-variant">Dataset</dt><dd className="font-mono break-all">{Object.entries(a.dataset).map(([k, v]) => `${k}=${v}`).join(", ")}</dd></>}
            <dt className="text-on-surface-variant">Approval reference</dt><dd className="font-mono break-all">{a.approvalId}</dd>
          </dl>
          <p className="text-label-md text-on-surface-variant">Exact SPL that will run</p>
          <pre className="whitespace-pre-wrap break-all rounded bg-surface-container-low p-sm font-mono text-mono-sm">{a.spl}</pre>
          <p className="text-body-sm text-on-surface-variant">Refused automatically after {a.timeoutSeconds} s without a decision.</p>
          <div className="flex gap-sm">
            <button type="button" disabled={busy === a.approvalId} onClick={() => decide(a.approvalId, "approve")}
              className="inline-flex items-center gap-sm px-lg py-sm rounded bg-primary text-on-primary text-label-lg disabled:opacity-50">
              <CheckCircle2 className="w-4 h-4" aria-hidden="true" />Approve this search
            </button>
            <button type="button" disabled={busy === a.approvalId} onClick={() => decide(a.approvalId, "reject")}
              className="inline-flex items-center gap-sm px-lg py-sm rounded border border-outline text-label-lg disabled:opacity-50">
              <XCircle className="w-4 h-4" aria-hidden="true" />Reject
            </button>
          </div>
        </div>
      ))}

      <div>
        <p className="text-label-md text-on-surface-variant mb-xs">Runner output</p>
        <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-all rounded bg-surface-container-low p-sm font-mono text-mono-sm" aria-live="polite">{view?.output || "Starting…"}</pre>
      </div>
      <div className="flex gap-sm">
        {view?.running && (
          <button type="button" onClick={() => fetchJson(`/api/launches/${launchId}/cancel`, { method: "POST", headers: authHeaders() }).catch(() => undefined)}
            className="inline-flex items-center gap-sm px-lg py-sm rounded border border-outline text-label-lg">
            <Square className="w-4 h-4" aria-hidden="true" />Stop run
          </button>
        )}
        {view && !view.running && <button type="button" onClick={onClose} className="px-lg py-sm rounded border border-outline text-label-lg">Close</button>}
      </div>
    </Card>
  );
}
