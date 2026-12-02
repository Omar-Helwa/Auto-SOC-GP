import { NextRequest } from "next/server";
import { demoRuns } from "@/demo/data";
import { errorResponse, fromError, ok } from "@/server/api";
import { isDemoMode } from "@/server/env";
import { HISTORY_LIMIT, latestRuns, parseCursor } from "@/server/runs";
import { LAUNCH_UNAVAILABLE } from "@/server/status";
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

/** Typed boundary for starting a run. No launch bridge exists yet, so this never claims a start. */
export async function POST() {
  return errorResponse("launch_bridge_unavailable", LAUNCH_UNAVAILABLE.reason, 501);
}
