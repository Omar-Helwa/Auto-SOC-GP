import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { NextRequest } from "next/server";
import { editConstraintsFile, RUNNER_RELATIVE, runPreflight } from "./preflight";
import { envVar, repoRoot, SAFE_ID } from "./env";

/**
 * Launch bridge. Starts the Python runner with --approval-mode channel and
 * relays each Splunk approval through files in a private directory. The runner
 * still performs every scope and binding check before it asks; the browser
 * only supplies the operator's decision for the exact request it was shown.
 *
 * Access: launch/approve/cancel need the per-process token printed in the GUI
 * server console, a localhost Host header and (for browsers) a same-origin
 * Origin header.
 */

export const PROVIDERS = ["mock", "none", "groq", "xai"] as const;
export type Provider = (typeof PROVIDERS)[number];
const HOSTED: Provider[] = ["groq", "xai"];
const OUTPUT_CAP = 200_000;
const APPROVAL_ID = /^apv-[0-9a-f]{64}$/;

export interface PendingApproval {
  approvalId: string;
  operationId: string;
  proposalId: string | null;
  index: string;
  earliestTime: string;
  latestTime: string;
  spl: string;
  dataset: Record<string, string> | null;
  confirmation: string;
  requestedAt: number;
  timeoutSeconds: number;
}

interface Launch {
  id: string;
  taskId: string;
  evaluationSetId: string;
  detectionId: string;
  provider: Provider;
  startedAt: number;
  finishedAt: number | null;
  exitCode: number | null;
  output: string;
  channelDir: string;
  child: ChildProcess | null;
}

interface BridgeState {
  token: string;
  launches: Map<string, Launch>;
}

// Survives Next.js dev hot reloads within one server process.
const g = globalThis as unknown as { __autosocBridge?: BridgeState };
function state(): BridgeState {
  if (!g.__autosocBridge) {
    const token = envVar("AUTOSOC_GUI_TOKEN") || randomBytes(18).toString("base64url");
    g.__autosocBridge = { token, launches: new Map() };
    // eslint-disable-next-line no-console
    console.log(`\n[autosoc] GUI launch token (enter it in the New Run page): ${token}\n`);
  }
  return g.__autosocBridge;
}

/** Print the token at server start (called from status, which every page loads). */
export function ensureBridge(): void {
  state();
}

export class BridgeError extends Error {
  constructor(public code: string, message: string, public status: number) {
    super(message);
  }
}

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export function authorize(req: NextRequest): void {
  const host = (req.headers.get("host") ?? "").replace(/:\d+$/, "").toLowerCase();
  if (!LOCAL_HOSTS.has(host)) throw new BridgeError("forbidden", "The launch bridge only answers on localhost.", 403);
  const origin = req.headers.get("origin");
  if (origin) {
    let originHost = "";
    try { originHost = new URL(origin).host.toLowerCase(); } catch { /* invalid */ }
    if (originHost !== (req.headers.get("host") ?? "").toLowerCase()) {
      throw new BridgeError("forbidden", "Cross-origin requests are refused.", 403);
    }
  }
  const sent = Buffer.from(req.headers.get("x-autosoc-token") ?? "");
  const want = Buffer.from(state().token);
  if (sent.length !== want.length || !timingSafeEqual(sent, want)) {
    throw new BridgeError("unauthorized", "Missing or wrong launch token (see the GUI server console).", 401);
  }
}

function append(l: Launch, chunk: string): void {
  l.output = (l.output + chunk).slice(-OUTPUT_CAP);
}

export interface LaunchOptions {
  evaluationSetId: string;
  detectionId: string;
  provider: Provider;
  confirmHostedTelemetry: boolean;
}

export async function startLaunch(o: LaunchOptions): Promise<Launch> {
  if (!SAFE_ID.test(o.evaluationSetId) || !SAFE_ID.test(o.detectionId)) {
    throw new BridgeError("bad_request", "Identifiers contain unsupported characters.", 400);
  }
  if (!PROVIDERS.includes(o.provider)) throw new BridgeError("bad_request", "Unknown provider.", 400);
  if (HOSTED.includes(o.provider) && !o.confirmHostedTelemetry) {
    throw new BridgeError("bad_request", "Confirm that projected telemetry may be sent to the hosted provider.", 400);
  }
  const running = [...state().launches.values()].find((l) => l.exitCode === null && l.finishedAt === null);
  if (running) throw new BridgeError("conflict", `Run ${running.taskId} is still active.`, 409);

  // Never trust the client's earlier preflight: run it again now.
  const pre = await runPreflight(o.evaluationSetId, o.detectionId);
  if (!pre.passed) {
    throw new BridgeError("preflight_failed", pre.blockers.map((b) => b.message).join(" | ") || "Preflight failed.", 409);
  }

  const id = randomUUID();
  const taskId = `assembled-${id.replace(/-/g, "")}`;
  const channelDir = fs.mkdtempSync(path.join(os.tmpdir(), "autosoc-approvals-"));
  const constraints = editConstraintsFile(o.evaluationSetId, o.detectionId);
  const args = [
    path.join(repoRoot(), ...RUNNER_RELATIVE),
    "--task-id", taskId,
    "--evaluation-set", o.evaluationSetId,
    "--detection-id", o.detectionId,
    "--provider", o.provider,
    ...(constraints ? ["--edit-constraints", constraints] : []),
    ...(HOSTED.includes(o.provider) ? ["--allow-lab-telemetry-to-hosted-model"] : []),
    "--approval-mode", "channel",
    "--approval-channel", channelDir,
  ];
  const launch: Launch = {
    id, taskId, evaluationSetId: o.evaluationSetId, detectionId: o.detectionId, provider: o.provider,
    startedAt: Date.now(), finishedAt: null, exitCode: null, output: "", channelDir, child: null,
  };
  const child = spawn(envVar("AUTOSOC_PYTHON") ?? "python", args, {
    cwd: repoRoot(),
    shell: false,
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, PYTHONUNBUFFERED: "1", PYTHONIOENCODING: "utf-8" },
  });
  launch.child = child;
  child.stdout?.on("data", (b: Buffer) => append(launch, b.toString("utf8")));
  child.stderr?.on("data", (b: Buffer) => append(launch, b.toString("utf8")));
  child.on("error", (e) => append(launch, `\n[bridge] could not start Python: ${e.message}\n`));
  child.on("close", (code) => {
    launch.exitCode = typeof code === "number" ? code : -1;
    launch.finishedAt = Date.now();
    launch.child = null;
    fs.rmSync(channelDir, { recursive: true, force: true });
  });
  state().launches.set(id, launch);
  return launch;
}

/** The bridge launch that started round ``taskId``, if this GUI process started it. */
export function launchIdForTask(taskId: string): string | null {
  for (const l of state().launches.values()) if (l.taskId === taskId) return l.id;
  return null;
}

function get(id: string): Launch {
  const l = state().launches.get(id);
  if (!l) throw new BridgeError("not_found", "Unknown launch.", 404);
  return l;
}

function pending(l: Launch): PendingApproval[] {
  if (l.finishedAt !== null) return [];
  let names: string[] = [];
  try { names = fs.readdirSync(l.channelDir).filter((n) => n.endsWith(".request.json")); } catch { return []; }
  return names.flatMap((n) => {
    try {
      const d = JSON.parse(fs.readFileSync(path.join(l.channelDir, n), "utf8"));
      if (typeof d.approval_id !== "string" || !APPROVAL_ID.test(d.approval_id)) return [];
      return [{
        approvalId: d.approval_id, operationId: String(d.operation_id), proposalId: d.proposal_id ?? null,
        index: String(d.index), earliestTime: String(d.earliest_time), latestTime: String(d.latest_time),
        spl: String(d.spl), dataset: d.dataset ?? null, confirmation: String(d.confirmation),
        requestedAt: Number(d.requested_at) * 1000, timeoutSeconds: Number(d.timeout_seconds),
      }];
    } catch { return []; }
  });
}

export function launchView(id: string) {
  const l = get(id);
  return {
    launchId: l.id, taskId: l.taskId, evaluationSetId: l.evaluationSetId, detectionId: l.detectionId,
    provider: l.provider, startedAt: l.startedAt, finishedAt: l.finishedAt, exitCode: l.exitCode,
    running: l.finishedAt === null, output: l.output, pendingApprovals: pending(l),
  };
}

/** Write the operator's decision for one pending request. A reject is any non-matching reply. */
export function decide(id: string, approvalId: string, decision: "approve" | "reject"): void {
  const l = get(id);
  if (!APPROVAL_ID.test(approvalId)) throw new BridgeError("bad_request", "Invalid approval id.", 400);
  const req = path.join(l.channelDir, `${approvalId}.request.json`);
  if (l.finishedAt !== null || !fs.existsSync(req)) {
    throw new BridgeError("not_pending", "That search is no longer waiting for approval.", 409);
  }
  const reply = decision === "approve" ? `APPROVE ${approvalId}` : "REJECT";
  const tmp = path.join(l.channelDir, `${approvalId}.response.tmp`);
  fs.writeFileSync(tmp, reply, "utf8");
  fs.renameSync(tmp, path.join(l.channelDir, `${approvalId}.response`));
}

export function cancel(id: string): void {
  const l = get(id);
  l.child?.kill();
}
