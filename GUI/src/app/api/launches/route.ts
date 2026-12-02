import { NextRequest } from "next/server";
import { errorResponse, fromError, ok } from "@/server/api";
import { authorize, BridgeError, launchIdForTask } from "@/server/launcher";

export const dynamic = "force-dynamic";

/** GET ?taskId=<round id> -> the GUI launch for that round, or launchId null. */
export async function GET(req: NextRequest) {
  try {
    authorize(req);
    const taskId = req.nextUrl.searchParams.get("taskId") ?? "";
    return ok({ launchId: launchIdForTask(taskId) });
  } catch (e) {
    if (e instanceof BridgeError) return errorResponse(e.code, e.message, e.status);
    return fromError(e);
  }
}
