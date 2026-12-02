import { NextRequest } from "next/server";
import { demoPreflight } from "@/demo/data";
import { errorResponse, fromError, ok } from "@/server/api";
import { isDemoMode } from "@/server/env";
import { runPreflight } from "@/server/preflight";
import type { PreflightRequest } from "@/types/api";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  let body: Partial<PreflightRequest>;
  try {
    body = await req.json();
  } catch {
    return errorResponse("bad_request", "Body must be JSON.", 400);
  }
  if (typeof body.evaluationSetId !== "string" || typeof body.detectionId !== "string") {
    return errorResponse("bad_request", "evaluationSetId and detectionId are required.", 400);
  }
  if (isDemoMode()) return ok(demoPreflight(body.evaluationSetId, body.detectionId));
  try {
    return ok(await runPreflight(body.evaluationSetId, body.detectionId));
  } catch (e) {
    return fromError(e);
  }
}
