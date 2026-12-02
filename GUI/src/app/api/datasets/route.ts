import { demoDatasets } from "@/demo/data";
import { ok } from "@/server/api";
import { listDatasets } from "@/server/datasets";
import { isDemoMode } from "@/server/env";
import type { DatasetsResponse } from "@/types/api";

export const dynamic = "force-dynamic";

export async function GET() {
  if (isDemoMode()) return ok<DatasetsResponse>({ mode: "demo", datasets: demoDatasets() });
  return ok<DatasetsResponse>({ mode: "live", datasets: await listDatasets() });
}
