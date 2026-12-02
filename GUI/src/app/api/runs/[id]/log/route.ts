import { NextRequest } from "next/server";
import { demoLog } from "@/demo/data";
import { errorResponse, fromError, ok } from "@/server/api";
import { SAFE_ID, isDemoMode } from "@/server/env";
import { runLog } from "@/server/runs";
import type { RunLogResponse } from "@/types/api";

export const dynamic = "force-dynamic";

export async function GET(_req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  if (!SAFE_ID.test(id)) return errorResponse("bad_request", "Invalid run id.", 400);
  if (isDemoMode()) return ok<RunLogResponse>({ mode: "demo", entries: demoLog(id), truncated: false });
  try {
    const { entries, truncated } = await runLog(id);
    return ok<RunLogResponse>({ mode: "live", entries, truncated });
  } catch (e) {
    return fromError(e);
  }
}
