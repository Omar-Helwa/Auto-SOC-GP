import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import type { PreflightBlocker, PreflightResponse } from "@/types/api";
import { datasetBlockers, listDatasets } from "./datasets";
import { SAFE_ID, envVar, repoRoot } from "./env";

/**
 * Isolated Python bridge. The Python runner stays the source of truth for
 * preflight; this adapter only invokes it with an argument array (no shell)
 * and `--preflight-only`, which the runner documents as making no network
 * calls and opening no round.
 */
export const RUNNER_RELATIVE = ["99_integration", "assembled_runs", "run_with_real_red_and_blue.py"];
const OUTPUT_CAP = 4000;

/**
 * Edit constraints for a round, by convention:
 *   99_integration/assembled_runs/edit_constraints/<detection_id>.json, else
 *   99_integration/assembled_runs/edit_constraints/<evaluation_set_id>.json.
 * Without a file the runner uses its built-in defaults (LSASS only) and
 * refuses other detections, which the preflight output then shows.
 */
export function editConstraintsFile(evaluationSetId: string, detectionId: string): string | null {
  const dir = path.join(repoRoot(), "99_integration", "assembled_runs", "edit_constraints");
  for (const name of [detectionId, evaluationSetId]) {
    const file = path.join(dir, `${name}.json`);
    if (existsSync(file)) return file;
  }
  return null;
}

export function preflightArgs(evaluationSetId: string, detectionId: string): string[] {
  const constraints = editConstraintsFile(evaluationSetId, detectionId);
  return [
    path.join(repoRoot(), ...RUNNER_RELATIVE),
    "--evaluation-set", evaluationSetId,
    "--detection-id", detectionId,
    ...(constraints ? ["--edit-constraints", constraints] : []),
    "--preflight-only",
  ];
}

interface PythonResult {
  ran: boolean;
  exitCode: number | null;
  output: string;
}

function runPython(args: string[]): Promise<PythonResult> {
  const python = envVar("AUTOSOC_PYTHON") ?? "python";
  return new Promise((resolve) => {
    execFile(
      python,
      args,
      { cwd: repoRoot(), timeout: 60_000, windowsHide: true, maxBuffer: 1024 * 1024, shell: false },
      (error, stdout, stderr) => {
        const output = `${stdout}${stderr ? `\n${stderr}` : ""}`.trim().slice(-OUTPUT_CAP);
        if (!error) return resolve({ ran: true, exitCode: 0, output });
        const code = (error as NodeJS.ErrnoException & { code?: number | string }).code;
        if (typeof code === "number") return resolve({ ran: true, exitCode: code, output });
        // Spawn failure, timeout or signal: the preflight did not produce a verdict.
        resolve({ ran: false, exitCode: null, output: output || String(error.message).slice(0, 300) });
      },
    );
  });
}

function pythonBlockers(r: PythonResult): PreflightBlocker[] {
  if (!r.ran) {
    return [{ source: "bridge", message: "The Python preflight could not be executed, so readiness is unproven." }];
  }
  if (r.exitCode === 0) return [];
  const lines = r.output.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const message = lines.at(-1) ?? "Python preflight failed without output.";
  return [{ source: "python", message: `Python preflight failed (exit ${r.exitCode}): ${message}` }];
}

export async function runPreflight(evaluationSetId: string, detectionId: string): Promise<PreflightResponse> {
  const base = { mode: "live" as const, evaluationSetId, detectionId };
  if (!SAFE_ID.test(evaluationSetId) || !SAFE_ID.test(detectionId)) {
    return {
      ...base, passed: false, pythonPreflightRan: false, pythonOutput: null,
      blockers: [{ source: "bridge", message: "Identifiers contain unsupported characters." }],
    };
  }
  const datasets = await listDatasets();
  const ds = datasets.find((d) => d.evaluationSetId === evaluationSetId);
  if (!ds) {
    return {
      ...base, passed: false, pythonPreflightRan: false, pythonOutput: null,
      blockers: [{ source: "dataset", message: "Evaluation set was not found among prepared sets." }],
    };
  }
  const blockers: PreflightBlocker[] = datasetBlockers(ds, detectionId).map((message) => ({ source: "dataset", message }));
  const py = await runPython(preflightArgs(evaluationSetId, detectionId));
  blockers.push(...pythonBlockers(py));
  return {
    ...base,
    passed: blockers.length === 0 && py.ran && py.exitCode === 0,
    pythonPreflightRan: py.ran,
    blockers,
    pythonOutput: py.output || null,
  };
}
