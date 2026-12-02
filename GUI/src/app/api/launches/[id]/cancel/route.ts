import { NextRequest } from "next/server";
import { errorResponse, fromError, ok } from "@/server/api";
import { authorize, BridgeError, cancel } from "@/server/launcher";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  try {
    authorize(req);
    cancel((await ctx.params).id);
    return ok({ cancelled: true });
  } catch (e) {
    if (e instanceof BridgeError) return errorResponse(e.code, e.message, e.status);
    return fromError(e);
  }
}
