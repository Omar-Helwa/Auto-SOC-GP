/**
 * API contracts between the Next.js route handlers and the browser.
 * Shapes mirror persisted AutoSOC documents (01_orchestrator round records,
 * 00_shared_contracts judge_result, prepared evaluation-set manifests).
 * A metric/count that is not available is `null`, never 0.
 */

export type DataMode = "live" | "demo";

export type RoundState =
  | "created"
  | "red_proposed"
  | "telemetry_collected"
  | "evidence_verified"
  | "blue_proposed"
  | "candidate_executed"
  | "judged"
  | "completed"
  | "failed"
  | "inconclusive";

export type Role = "orchestrator" | "red" | "blue" | "judge";
export type JudgeStatus = "PASS" | "REJECT" | "INCONCLUSIVE";
export type RoundOutcome = "pass" | "reject" | "inconclusive" | "failed";

export interface ApiError {
  code: string;
  message: string;
}
export interface ApiErrorResponse {
  error: ApiError;
}

export interface ConnectionStatus {
  /** `not_probed` = configuration exists but the GUI did not contact the service. */
  status: "connected" | "unavailable" | "not_configured" | "not_probed";
  detail: string;
}

export interface RunSummary {
  runId: string;
  state: RoundState;
  outcome: RoundOutcome | null;
  evaluationSetId: string | null;
  datasetId: string | null;
  detectionId: string | null;
  detectionName: string | null;
  createdAt: string | null;
  updatedAt: string | null;
  closedAt: string | null;
  /** null when the round has no closed_at (still open) or timestamps are unusable. */
  durationSeconds: number | null;
  /** True when a non-terminal round has not been updated recently (runner may have died). */
  possiblyStale: boolean;
}

export interface RunsResponse {
  mode: DataMode;
  runs: RunSummary[];
  /** Fixed server-side page size; the API never returns more than this. */
  limit: number;
  /** Estimated collection size (metadata only); null in demo mode. */
  total: number | null;
  /** Pass as ?before= for the next older page; null when none. */
  nextCursor: string | null;
}

export interface LaunchCapability {
  available: boolean;
  reason: string;
}

export interface StatusResponse {
  mode: DataMode;
  mongo: ConnectionStatus;
  splunk: ConnectionStatus;
  activeRun: RunSummary | null;
  launch: LaunchCapability;
  datasets: { total: number; judgeReadyByManifest: number } | null;
}

export interface TransitionView {
  sequence: number;
  fromState: RoundState | null;
  toState: RoundState;
  at: string;
  step: number | null;
  detail: string;
}

export interface AttemptView {
  state: RoundState;
  number: number;
  startedAt: string;
  finishedAt: string | null;
  outcome: "running" | "succeeded" | "failed";
  error: string | null;
  errorCategory: string | null;
}

export interface MetricSet {
  truePositives: number | null;
  falsePositives: number | null;
  trueNegatives: number | null;
  falseNegatives: number | null;
  precision: number | null;
  recall: number | null;
  accuracy: number | null;
  f1: number | null;
}

export interface GateView {
  gateId: string;
  status: string;
  reason: string | null;
}

export interface JudgeView {
  status: JudgeStatus;
  reasons: string[];
  failedGates: string[];
  gates: GateView[];
  baseline: MetricSet | null;
  candidate: MetricSet | null;
  comparison: {
    falsePositivesReduced: number | null;
    attackDetectionsLost: number | null;
    attackRetention: number | null;
  } | null;
}

export interface RunDetail extends RunSummary {
  mode: DataMode;
  datasetVersion: string | null;
  evaluationSetChecksum: string | null;
  ruleVersion: string | null;
  /** Frozen baseline rule text from the round config; null when absent. */
  ruleText: string | null;
  transitions: TransitionView[];
  attempts: AttemptView[];
  attemptsPerStep: Record<string, number>;
  /** Contract name -> opaque artifact reference stored on the round record. */
  artifacts: Record<string, string>;
  error: { category: string | null; message: string | null } | null;
  judge: JudgeView | null;
  maxAttemptsPerStep: number | null;
  stepTimeoutSeconds: number | null;
}

export interface LogEntry {
  id: string;
  at: string;
  component: string | null;
  eventType: string;
  stepState: string | null;
  status: string | null;
  attempt: number | null;
  detail: string | null;
}

export interface RunLogResponse {
  mode: DataMode;
  entries: LogEntry[];
  /** True when the server stopped at its entry cap. */
  truncated: boolean;
}

export interface DetectionSummary {
  detectionId: string;
  name: string;
  techniques: string[];
  runnable: boolean | null;
  notRunnableReasons: string[];
}

export interface DatasetSummary {
  evaluationSetId: string;
  parentEvaluationSetId: string | null;
  datasetId: string | null;
  datasetVersion: string | null;
  checksum: string | null;
  events: number | null;
  attack: number | null;
  benign: number | null;
  unlabeled: number | null;
  /** From the label set coverage.complete; null when the label file is missing. */
  labelCoverageComplete: boolean | null;
  labelsStatus: string | null;
  manifestJudgeReady: boolean | null;
  /** Reasons recorded by the dataset builder. */
  manifestReasons: string[];
  splunkIndex: string | null;
  detections: DetectionSummary[];
}

export interface DatasetsResponse {
  mode: DataMode;
  datasets: DatasetSummary[];
}

export interface PreflightRequest {
  evaluationSetId: string;
  detectionId: string;
}

export interface PreflightBlocker {
  /** `dataset` = derived from persisted dataset files; `python` = reported by the Python runner. */
  source: "dataset" | "python" | "bridge";
  message: string;
}

export interface PreflightResponse {
  mode: DataMode;
  evaluationSetId: string;
  detectionId: string;
  /** True only when every dataset check passes AND the Python preflight exited 0. */
  passed: boolean;
  /** Whether the Python preflight actually ran to an exit code. */
  pythonPreflightRan: boolean;
  blockers: PreflightBlocker[];
  /** Raw, truncated stdout/stderr from the Python preflight for transparency. */
  pythonOutput: string | null;
}

export interface StartRunResponse {
  started: false;
  error: ApiError;
}




