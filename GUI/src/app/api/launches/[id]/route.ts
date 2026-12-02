import { NextRequest } from "next/server";
import { errorResponse, fromError, ok } from "@/server/api";
import { authorize, BridgeError, launchView } from "@/server/launcher";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  try {
    authorize(req);
    return ok(launchView((await ctx.params).id));
  } catch (e) {
    if (e instanceof BridgeError) return errorResponse(e.code, e.message, e.status);
    return fromError(e);
  }
}
