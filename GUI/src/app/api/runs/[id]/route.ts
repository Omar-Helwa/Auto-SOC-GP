import { NextRequest } from "next/server";
import { demoDetail } from "@/demo/data";
import { errorResponse, fromError, ok } from "@/server/api";
import { SAFE_ID, isDemoMode } from "@/server/env";
import { runDetail } from "@/server/runs";

export const dynamic = "force-dynamic";

export async function GET(_req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  if (!SAFE_ID.test(id)) return errorResponse("bad_request", "Invalid run id.", 400);
  try {
    const detail = isDemoMode() ? demoDetail(id) : await runDetail(id);
    return detail ? ok(detail) : errorResponse("not_found", "Run not found.", 404);
  } catch (e) {
    return fromError(e);
  }
}
