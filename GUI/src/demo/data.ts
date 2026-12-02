/**
 * DEMO DATA ONLY. Fabricated for UI development; none of it was produced by the
 * AutoSOC workflow. It is returned only when NEXT_PUBLIC_AUTOSOC_DEMO=1
 * (`npm run dev:demo`), and every response carries mode: "demo".
 */
import type {
  DatasetSummary,
  LogEntry,
  PreflightResponse,
  RunDetail,
  RunSummary,
  StatusResponse,
} from "@/types/api";

const T0 = Date.parse("2026-01-15T10:00:00Z");
const iso = (offsetSec: number) => new Date(T0 + offsetSec * 1000).toISOString();

function summary(n: number, p: Partial<RunSummary>): RunSummary {
  return {
    runId: `demo-run-${n}`,
    state: "completed",
    outcome: "pass",
    evaluationSetId: "demo-set-ready",
    datasetId: "demo-dataset",
    detectionId: "demo-det-1",
    detectionName: "Demo: Credential access rule",
    createdAt: iso(-n * 3600),
    updatedAt: iso(-n * 3600 + 200),
    closedAt: iso(-n * 3600 + 200),
    durationSeconds: 200,
    possiblyStale: false,
    ...p,
  };
}

export function demoRuns(): RunSummary[] {
  return [
    summary(1, { state: "completed", outcome: "pass" }),
    summary(2, { state: "completed", outcome: "reject", durationSeconds: 310 }),
    summary(3, { state: "failed", outcome: "failed", durationSeconds: 79 }),
    summary(4, { state: "inconclusive", outcome: "inconclusive", durationSeconds: 150 }),
    summary(5, { state: "completed", outcome: "pass", durationSeconds: 254 }),
  ];
}

export function demoStatus(): StatusResponse {
  return {
    mode: "demo",
    mongo: { status: "not_probed", detail: "Demo mode: no database is contacted." },
    splunk: { status: "not_probed", detail: "Demo mode: Splunk is not contacted." },
    activeRun: summary(0, {
      runId: "demo-run-active",
      state: "evidence_verified",
      outcome: null,
      createdAt: new Date(Date.now() - 78_000).toISOString(),
      updatedAt: new Date().toISOString(),
      closedAt: null,
      durationSeconds: null,
    }),
    launch: { available: false, reason: "Demo mode never starts a run." },
    datasets: { total: 2, judgeReadyByManifest: 1 },
  };
}

export function demoDatasets(): DatasetSummary[] {
  const det = { detectionId: "demo-det-1", name: "Demo: Credential access rule", techniques: ["T0000"], runnable: true, notRunnableReasons: [] };
  return [
    {
      evaluationSetId: "demo-set-ready", parentEvaluationSetId: null, datasetId: "demo-dataset", datasetVersion: "demo",
      checksum: "0".repeat(64), events: 1000, attack: 40, benign: 960, unlabeled: 0, labelCoverageComplete: true,
      labelsStatus: "reviewed (demo)", manifestJudgeReady: true, manifestReasons: [], splunkIndex: "demo_index", detections: [det],
    },
    {
      evaluationSetId: "demo-set-blocked", parentEvaluationSetId: null, datasetId: "demo-dataset", datasetVersion: "demo",
      checksum: "1".repeat(64), events: 20000, attack: 6, benign: 0, unlabeled: 19994, labelCoverageComplete: false,
      labelsStatus: "unreviewed", manifestJudgeReady: false,
      manifestReasons: ["labels have not been reviewed by a human", "19994 events have no supported label"],
      splunkIndex: "demo_index", detections: [det],
    },
  ];
}

export function demoPreflight(evaluationSetId: string, detectionId: string): PreflightResponse {
  const ready = evaluationSetId === "demo-set-ready";
  return {
    mode: "demo", evaluationSetId, detectionId, passed: ready, pythonPreflightRan: false,
    blockers: ready
      ? []
      : [
          { source: "dataset", message: "Labels are not marked complete (coverage.complete is false); human review has not been recorded." },
          { source: "dataset", message: "No benign-labelled events are available; false positives cannot be measured." },
        ],
    pythonOutput: null,
  };
}

const STATES = ["created", "red_proposed", "telemetry_collected", "evidence_verified", "blue_proposed", "candidate_executed", "judged", "completed"] as const;

export function demoDetail(id: string): RunDetail | null {
  const base = demoRuns().find((r) => r.runId === id) ?? (id === "demo-run-active" ? demoStatus().activeRun : null);
  if (!base) return null;
  const upto = base.state === "completed" ? 7 : Math.max(0, STATES.indexOf(base.state as (typeof STATES)[number]));
  return {
    ...base,
    mode: "demo",
    datasetVersion: "demo",
    evaluationSetChecksum: "0".repeat(64),
    ruleVersion: "1",
    ruleText: "[DEMO] search index=demo_index ...",
    transitions: STATES.slice(0, upto + 1).map((s, i) => ({
      sequence: i + 1, fromState: i ? STATES[i - 1] : null, toState: s, at: iso(-3600 + i * 25), step: i + 1, detail: "demo transition",
    })),
    attempts: [],
    attemptsPerStep: {},
    artifacts: {},
    error: base.state === "failed" ? { category: "dependency", message: "Demo failure message." } : null,
    judge:
      base.outcome === "pass" || base.outcome === "reject"
        ? {
            status: base.outcome === "pass" ? "PASS" : "REJECT",
            reasons: ["Demo reason: fabricated for UI development."],
            failedGates: base.outcome === "reject" ? ["new_benign_matches"] : [],
            gates: [{ gateId: "attack_retention", status: "passed", reason: "Demo gate." }],
            baseline: { truePositives: 40, falsePositives: 12, trueNegatives: 948, falseNegatives: 0, precision: 0.769, recall: 1, accuracy: 0.988, f1: 0.87 },
            candidate: { truePositives: 40, falsePositives: 2, trueNegatives: 958, falseNegatives: 0, precision: 0.952, recall: 1, accuracy: 0.998, f1: 0.976 },
            comparison: { falsePositivesReduced: 10, attackDetectionsLost: 0, attackRetention: 1 },
          }
        : null,
    maxAttemptsPerStep: 2,
    stepTimeoutSeconds: 300,
  };
}

export function demoLog(id: string): LogEntry[] {
  const detail = demoDetail(id);
  if (!detail) return [];
  return detail.transitions.map((t) => ({
    id: `demo-${t.sequence}`, at: t.at, component: "orchestrator", eventType: "state_transition",
    stepState: t.toState, status: "ok", attempt: 1, detail: `[DEMO] entered ${t.toState}`,
  }));
}

