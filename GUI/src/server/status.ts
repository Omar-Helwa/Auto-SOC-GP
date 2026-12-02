import type { ConnectionStatus, LaunchCapability, StatusResponse } from "@/types/api";
import { listDatasets } from "./datasets";
import { envVar } from "./env";
import { getDb, MongoUnavailableError } from "./mongo";
import { activeRun } from "./runs";

export const LAUNCH_UNAVAILABLE: LaunchCapability = {
  available: false,
  reason:
    "No run-launch bridge exists. The Python runner asks for each Splunk search approval on an interactive terminal (TTY), " +
    "so it cannot be started and approved from a browser without changing Python code. Start runs from a terminal.",
};

export async function mongoStatus(): Promise<ConnectionStatus> {
  try {
    const db = await getDb();
    await db.command({ ping: 1 });
    return { status: "connected", detail: "MongoDB ping succeeded." };
  } catch (e) {
    if (e instanceof MongoUnavailableError && e.message.startsWith("No MongoDB URI")) {
      return { status: "not_configured", detail: e.message };
    }
    return { status: "unavailable", detail: "MongoDB is not reachable." };
  }
}

export function splunkStatus(): ConnectionStatus {
  return envVar("AUTOSOC_SPLUNK_URL")
    ? { status: "not_probed", detail: "Splunk is configured. The GUI does not contact Splunk; only a Python run verifies it." }
    : { status: "not_configured", detail: "AUTOSOC_SPLUNK_URL is not set." };
}

export async function liveStatus(): Promise<StatusResponse> {
  const mongo = await mongoStatus();
  let active = null;
  if (mongo.status === "connected") {
    try {
      active = await activeRun();
    } catch {
      active = null;
    }
  }
  const datasets = await listDatasets();
  return {
    mode: "live",
    mongo,
    splunk: splunkStatus(),
    activeRun: active,
    launch: LAUNCH_UNAVAILABLE,
    datasets: { total: datasets.length, judgeReadyByManifest: datasets.filter((d) => d.manifestJudgeReady === true).length },
  };
}
