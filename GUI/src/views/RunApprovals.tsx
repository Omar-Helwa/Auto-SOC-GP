"use client";
import { useEffect, useState } from "react";
import { fetchJson } from "@/lib/api-client";
import { authHeaders, getToken, LaunchPanel, TokenField } from "./LaunchPanel";

/** Shows the bridge's pending approvals for a round started from this GUI. */
export function RunApprovals({ taskId, open }: { taskId: string; open: boolean }) {
  const [launchId, setLaunchId] = useState<string | null | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  const [tokenTick, setTokenTick] = useState(0);

  useEffect(() => {
    if (!getToken()) { setLaunchId(undefined); return; }
    let alive = true;
    fetchJson<{ launchId: string | null }>(`/api/launches?taskId=${encodeURIComponent(taskId)}`, { headers: authHeaders() })
      .then((r) => { if (alive) { setLaunchId(r.launchId); setError(null); } })
      .catch((e) => { if (alive) setError(e instanceof Error ? e.message : "Could not reach the launch bridge."); });
    return () => { alive = false; };
  }, [taskId, tokenTick]);

  if (launchId) return <LaunchPanel launchId={launchId} onClose={() => setLaunchId(null)} />;
  return (
    <div className="flex flex-col gap-sm">
      {launchId === null ? (
        <p className="text-body-md">
          This round was not started from this GUI session{open ? ", so its approvals are asked in the runner's own terminal (type APPROVE apv-… there)." : "."}
        </p>
      ) : (
        <>
          <p className="text-body-md">Enter the launch token to see and answer this round&apos;s pending Splunk approvals.</p>
          <div className="max-w-md" onBlur={() => setTokenTick((n) => n + 1)}><TokenField /></div>
        </>
      )}
      {error && <p className="text-body-sm text-error" role="alert">{error}</p>}
    </div>
  );
}
