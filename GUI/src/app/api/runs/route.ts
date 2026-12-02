import { NextRequest } from "next/server";
import { demoRuns } from "@/demo/data";
import { errorResponse, fromError, ok } from "@/server/api";
import { isDemoMode } from "@/server/env";
import { HISTORY_LIMIT, latestRuns, parseCursor } from "@/server/runs";
import { authorize, BridgeError, startLaunch, type Provider } from "@/server/launcher";
import type { RunsResponse } from "@/types/api";

export const dynamic = "force-dynamic";

/** Latest five by default. An older page is returned only when the client sends ?before=<cursor>. */
export async function GET(req: NextRequest) {
  const before = req.nextUrl.searchParams.get("before");
  if (before !== null && !parseCursor(before)) return errorResponse("bad_request", "Invalid cursor.", 400);
  if (isDemoMode()) {
    const all = demoRuns();
    const start = before ? all.findIndex((r) => `${r.createdAt}|${r.runId}` === before) + 1 : 0;
    const runs = all.slice(start, start + HISTORY_LIMIT);
    return ok<RunsResponse>({ mode: "demo", runs, limit: HISTORY_LIMIT, total: null, nextCursor: null });
  }
  try {
    const page = await latestRuns(HISTORY_LIMIT, before);
    return ok<RunsResponse>({ mode: "live", limit: HISTORY_LIMIT, ...page });
  } catch (e) {
    return fromError(e);
  }
}

/** Starts a run through the launch bridge (token-protected, localhost only). */
export async function POST(req: NextRequest) {
  if (isDemoMode()) return errorResponse("demo_mode", "Runs cannot be started in demo mode.", 400);
  try {
    authorize(req);
    const body = (await req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!body) return errorResponse("bad_request", "JSON body required.", 400);
    const launch = await startLaunch({
      evaluationSetId: String(body.evaluationSetId ?? ""),
      detectionId: String(body.detectionId ?? ""),
      provider: String(body.provider ?? "") as Provider,
      confirmHostedTelemetry: body.confirmHostedTelemetry === true,
    });
    return ok({ launchId: launch.id, taskId: launch.taskId });
  } catch (e) {
    if (e instanceof BridgeError) return errorResponse(e.code, e.message, e.status);
    return fromError(e);
  }
}
