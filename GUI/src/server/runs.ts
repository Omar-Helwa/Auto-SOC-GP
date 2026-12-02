import type {
  AttemptView,
  JudgeStatus,
  JudgeView,
  LogEntry,
  MetricSet,
  RoundOutcome,
  RoundState,
  RunDetail,
  RunSummary,
  TransitionView,
} from "@/types/api";
import { getDb } from "./mongo";

export const HISTORY_LIMIT = 5;
export const LOG_CAP = 500;
const TERMINAL: RoundState[] = ["completed", "failed", "inconclusive"];
const STALE_AFTER_MS = 10 * 60 * 1000;

type Doc = Record<string, unknown>;

const obj = (v: unknown): Doc => (v && typeof v === "object" && !Array.isArray(v) ? (v as Doc) : {});
const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

const OUTCOMES: RoundOutcome[] = ["pass", "reject", "inconclusive", "failed"];

/** Projection for list views: only the fields the table needs. */
export const SUMMARY_PROJECTION = {
  state: 1,
  outcome: 1,
  created_at: 1,
  updated_at: 1,
  closed_at: 1,
  "config.detection.detection_id": 1,
  "config.detection.name": 1,
  "config.dataset.dataset_id": 1,
  "config.dataset.evaluation_set_id": 1,
  "config.detection_id": 1,
} as const;

export function toSummary(doc: Doc, now = Date.now()): RunSummary {
  const config = obj(doc.config);
  const detection = obj(config.detection);
  const dataset = obj(config.dataset);
  const state = (str(doc.state) ?? "created") as RoundState;
  const outcome = str(doc.outcome);
  const created = str(doc.created_at);
  const closed = str(doc.closed_at);
  const updated = str(doc.updated_at);
  let duration: number | null = null;
  if (created && closed) {
    const d = (Date.parse(closed) - Date.parse(created)) / 1000;
    duration = Number.isFinite(d) && d >= 0 ? d : null;
  }
  const terminal = TERMINAL.includes(state);
  const updatedMs = updated ? Date.parse(updated) : NaN;
  return {
    runId: String(doc._id ?? config.task_id ?? "unknown"),
    state,
    outcome: outcome && (OUTCOMES as string[]).includes(outcome) ? (outcome as RoundOutcome) : null,
    evaluationSetId: str(dataset.evaluation_set_id),
    datasetId: str(dataset.dataset_id),
    detectionId: str(detection.detection_id),
    detectionName: str(detection.name) ?? str(detection.detection_id),
    createdAt: created,
    updatedAt: updated,
    closedAt: closed,
    durationSeconds: duration,
    possiblyStale: !terminal && Number.isFinite(updatedMs) && now - updatedMs > STALE_AFTER_MS,
  };
}

export interface RunsPage {
  runs: RunSummary[];
  total: number | null;
  nextCursor: string | null;
}

/** Cursor format: `<created_at>|<run id>`. Both parts are bound as query values, never concatenated into queries. */
export function parseCursor(cursor: string | null): { createdAt: string; id: string } | null {
  if (!cursor) return null;
  const i = cursor.indexOf("|");
  if (i <= 0 || i === cursor.length - 1 || cursor.length > 300) return null;
  return { createdAt: cursor.slice(0, i), id: cursor.slice(i + 1) };
}

/**
 * Newest-first, limited in MongoDB (sort + limit; only `limit` documents leave the database).
 * With a cursor, returns the next older page; the GUI only does that when the user asks for more.
 */
export async function latestRuns(limit = HISTORY_LIMIT, cursor: string | null = null): Promise<RunsPage> {
  const db = await getDb();
  const safeLimit = Math.min(Math.max(1, Math.trunc(limit)), HISTORY_LIMIT);
  const c = parseCursor(cursor);
  const filter = c
    ? { $or: [{ created_at: { $lt: c.createdAt } }, { created_at: c.createdAt, _id: { $lt: c.id } }] }
    : {};
  const rounds = db.collection("rounds");
  const docs = await rounds
    .find(filter as never, { projection: SUMMARY_PROJECTION })
    .sort({ created_at: -1, _id: -1 })
    .limit(safeLimit + 1) // one extra row only tells us whether an older page exists
    .toArray();
  const page = docs.slice(0, safeLimit).map((d) => toSummary(d as Doc));
  const last = page.at(-1);
  const hasMore = docs.length > safeLimit && !!last?.createdAt;
  const total = await rounds.estimatedDocumentCount().catch(() => null);
  return { runs: page, total, nextCursor: hasMore && last ? `${last.createdAt}|${last.runId}` : null };
}
export async function activeRun(): Promise<RunSummary | null> {
  const db = await getDb();
  const docs = await db
    .collection("rounds")
    .find({ state: { $nin: TERMINAL } }, { projection: SUMMARY_PROJECTION })
    .sort({ created_at: -1, _id: -1 })
    .limit(1)
    .toArray();
  return docs[0] ? toSummary(docs[0] as Doc) : null;
}

function metricSet(v: unknown): MetricSet | null {
  const m = obj(v);
  if (Object.keys(m).length === 0) return null;
  return {
    truePositives: num(m.true_positives),
    falsePositives: num(m.false_positives),
    trueNegatives: num(m.true_negatives),
    falseNegatives: num(m.false_negatives),
    precision: num(m.precision),
    recall: num(m.recall),
    accuracy: num(m.accuracy),
    f1: num(m.f1_score),
  };
}

export function toJudgeView(doc: Doc | null): JudgeView | null {
  if (!doc) return null;
  const decision = obj(doc.decision);
  const status = str(decision.status);
  if (status !== "PASS" && status !== "REJECT" && status !== "INCONCLUSIVE") return null;
  const cmp = obj(doc.comparison);
  return {
    status: status as JudgeStatus,
    reasons: arr(decision.reasons).filter((r): r is string => typeof r === "string"),
    failedGates: arr(decision.failed_gates).filter((r): r is string => typeof r === "string"),
    gates: arr(doc.mandatory_gates).map((g) => {
      const gate = obj(g);
      return { gateId: str(gate.gate_id) ?? "unknown", status: str(gate.status) ?? "unknown", reason: str(gate.reason) };
    }),
    baseline: metricSet(doc.baseline_metrics),
    candidate: metricSet(doc.candidate_metrics),
    comparison: Object.keys(cmp).length
      ? {
          falsePositivesReduced: num(cmp.false_positives_reduced),
          attackDetectionsLost: num(cmp.attack_detections_lost),
          attackRetention: num(cmp.attack_retention),
        }
      : null,
  };
}

export function toDetail(doc: Doc, judgeDoc: Doc | null): RunDetail {
  const summary = toSummary(doc);
  const config = obj(doc.config);
  const dataset = obj(config.dataset);
  const detection = obj(config.detection);
  const limits = obj(config.limits);
  const err = obj(doc.error);
  const transitions: TransitionView[] = arr(doc.transitions).map((t) => {
    const x = obj(t);
    return {
      sequence: num(x.sequence) ?? 0,
      fromState: (str(x.from_state) as RoundState | null) ?? null,
      toState: (str(x.to_state) ?? "created") as RoundState,
      at: str(x.at) ?? "",
      step: num(x.step),
      detail: str(x.detail) ?? "",
    };
  });
  const attempts: AttemptView[] = arr(doc.attempt_log).map((a) => {
    const x = obj(a);
    const outcome = str(x.outcome);
    return {
      state: (str(x.state) ?? "created") as RoundState,
      number: num(x.number) ?? 0,
      startedAt: str(x.started_at) ?? "",
      finishedAt: str(x.finished_at),
      outcome: outcome === "succeeded" || outcome === "failed" ? outcome : "running",
      error: str(x.error),
      errorCategory: str(x.error_category),
    };
  });
  const artifacts: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj(doc.artifacts))) if (typeof v === "string") artifacts[k] = v;
  const attemptsPerStep: Record<string, number> = {};
  for (const [k, v] of Object.entries(obj(doc.attempts))) if (typeof v === "number") attemptsPerStep[k] = v;
  return {
    ...summary,
    mode: "live",
    datasetVersion: str(dataset.dataset_version),
    evaluationSetChecksum: str(dataset.evaluation_set_checksum),
    ruleVersion: str(detection.rule_version),
    ruleText: str(detection.rule_text),
    transitions,
    attempts,
    attemptsPerStep,
    artifacts,
    error: Object.keys(err).length ? { category: str(err.category), message: str(err.message) } : null,
    judge: toJudgeView(judgeDoc),
    maxAttemptsPerStep: num(limits.max_attempts_per_step) ?? num(config.max_attempts_per_step),
    stepTimeoutSeconds: num(limits.step_timeout_seconds) ?? num(config.step_timeout_seconds),
  };
}

export async function runDetail(runId: string): Promise<RunDetail | null> {
  const db = await getDb();
  const doc = await db.collection("rounds").findOne({ _id: runId as never });
  if (!doc) return null;
  const judge = await db
    .collection("judge_results")
    .find({ task_id: runId }, { projection: { _id: 0 } })
    .sort({ _id: -1 })
    .limit(1)
    .toArray();
  return toDetail(doc as Doc, (judge[0] as Doc | undefined) ?? null);
}

export async function runLog(runId: string): Promise<{ entries: LogEntry[]; truncated: boolean }> {
  const db = await getDb();
  const docs = await db
    .collection("audit_records")
    .find(
      { task_id: runId },
      {
        projection: {
          audit_id: 1, occurred_at: 1, component: 1, event_type: 1, step_state: 1, status: 1, attempt: 1, detail: 1,
        },
      },
    )
    .sort({ occurred_at: 1 })
    .limit(LOG_CAP + 1)
    .toArray();
  const truncated = docs.length > LOG_CAP;
  const entries = docs.slice(0, LOG_CAP).map((d) => {
    const x = d as Doc;
    return {
      id: str(x.audit_id) ?? String(x._id),
      at: str(x.occurred_at) ?? "",
      component: str(x.component),
      eventType: str(x.event_type) ?? "event",
      stepState: str(x.step_state),
      status: str(x.status),
      attempt: num(x.attempt),
      detail: str(x.detail),
    };
  });
  return { entries, truncated };
}


