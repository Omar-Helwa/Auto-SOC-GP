import { fromError, ok } from "@/server/api";
import { demoStatus } from "@/demo/data";
import { isDemoMode } from "@/server/env";
import { liveStatus } from "@/server/status";

export const dynamic = "force-dynamic";

export async function GET() {
  if (isDemoMode()) return ok(demoStatus());
  try {
    return ok(await liveStatus());
  } catch (e) {
    return fromError(e);
  }
}
