import { NextRequest } from "next/server";
import { errorResponse, fromError, ok } from "@/server/api";
import { authorize, BridgeError, decide } from "@/server/launcher";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  try {
    authorize(req);
    const body = (await req.json().catch(() => null)) as Record<string, unknown> | null;
    const decision = body?.decision;
    if (decision !== "approve" && decision !== "reject") {
      return errorResponse("bad_request", "decision must be approve or reject.", 400);
    }
    decide((await ctx.params).id, String(body?.approvalId ?? ""), decision);
    return ok({ recorded: decision });
  } catch (e) {
    if (e instanceof BridgeError) return errorResponse(e.code, e.message, e.status);
    return fromError(e);
  }
}
