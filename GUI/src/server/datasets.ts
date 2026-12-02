import fs from "node:fs/promises";
import path from "node:path";
import type { DatasetSummary, DetectionSummary } from "@/types/api";
import { preparedRoot } from "./env";

type Doc = Record<string, unknown>;
const obj = (v: unknown): Doc => (v && typeof v === "object" && !Array.isArray(v) ? (v as Doc) : {});
const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

async function readJson(file: string): Promise<unknown | null> {
  try {
    return JSON.parse(await fs.readFile(file, "utf8"));
  } catch {
    return null;
  }
}

interface LabelFacts {
  complete: boolean | null;
  totalEvents: number | null;
  unlabeled: number | null;
  allReviewed: boolean | null;
}

/**
 * Facts read from labels/reviewed_label_set.json. ``unlabeled`` is the number
 * of covered events that have no attack/benign label entry, counted from the
 * file (the builders write one label per event, so this is usually 0).
 */
async function labelFacts(setDir: string): Promise<LabelFacts> {
  const raw = await readJson(path.join(setDir, "labels", "reviewed_label_set.json"));
  if (!raw) return { complete: null, totalEvents: null, unlabeled: null, allReviewed: null };
  const labels = obj(raw);
  const coverage = obj(labels.coverage);
  const total = num(coverage.total_events);
  const entries = Array.isArray(labels.labels) ? labels.labels.map(obj) : null;
  const labelled = entries
    ? entries.filter((l) => l.label === "attack" || l.label === "benign").length
    : null;
  return {
    complete: typeof coverage.complete === "boolean" ? coverage.complete : null,
    totalEvents: total,
    unlabeled: total !== null && labelled !== null ? Math.max(0, total - labelled) : null,
    allReviewed: entries ? entries.length > 0 && entries.every((l) => obj(l.review).status === "reviewed") : null,
  };
}

async function detections(setDir: string): Promise<DetectionSummary[]> {
  const index = await readJson(path.join(setDir, "detections", "index.json"));
  if (!Array.isArray(index)) return [];
  return index.flatMap((raw) => {
    const d = obj(raw);
    const id = str(d.detection_id);
    if (!id) return [];
    const reasons = Array.isArray(d.not_runnable_reasons)
      ? d.not_runnable_reasons.filter((r): r is string => typeof r === "string")
      : [];
    return [
      {
        detectionId: id,
        name: str(d.name) ?? id,
        techniques: Array.isArray(d.attack_techniques)
          ? d.attack_techniques.filter((t): t is string => typeof t === "string")
          : [],
        runnable: typeof d.status === "string" ? d.status === "runnable" : null,
        notRunnableReasons: reasons,
      },
    ];
  });
}

/** Read-only summary of one prepared set directory. Never writes, never infers labels. */
export async function readDataset(setDir: string): Promise<DatasetSummary | null> {
  const manifest = obj(await readJson(path.join(setDir, "manifest.json")));
  if (Object.keys(manifest).length === 0) return null;
  const dataset = obj(manifest.dataset);
  const counts = obj(manifest.counts);
  const evaluationSetId = str(manifest.evaluation_set_id) ?? str(dataset.evaluation_set_id);
  if (!evaluationSetId) return null;
  const facts = await labelFacts(setDir);
  const attack = num(counts.attack);
  const benign = num(counts.benign);
  // Builders do not write judge_ready; when the manifest is silent, derive it
  // from the label file: complete coverage, every label reviewed, nothing
  // unlabeled, and both classes present. An explicit manifest value wins.
  const derivedJudgeReady =
    facts.complete === true && facts.allReviewed === true && facts.unlabeled === 0 &&
    (attack ?? 0) > 0 && (benign ?? 0) > 0;
  const reasons = Array.isArray(manifest.judge_readiness_reasons)
    ? manifest.judge_readiness_reasons.filter((r): r is string => typeof r === "string")
    : [];
  return {
    evaluationSetId,
    parentEvaluationSetId: str(manifest.parent_evaluation_set_id),
    datasetId: str(manifest.dataset_id) ?? str(dataset.dataset_id),
    datasetVersion: str(manifest.dataset_version) ?? str(dataset.dataset_version),
    checksum: str(manifest.evaluation_set_checksum),
    events: num(counts.events) ?? facts.totalEvents,
    attack,
    benign,
    unlabeled: num(counts.unlabeled) ?? facts.unlabeled,
    labelCoverageComplete: facts.complete,
    labelsStatus: str(manifest.labels_status),
    manifestJudgeReady: typeof manifest.judge_ready === "boolean" ? manifest.judge_ready : derivedJudgeReady,
    manifestReasons: reasons,
    splunkIndex: str(manifest.splunk_index),
    detections: await detections(setDir),
  };
}

/**
 * Lists runnable-looking prepared sets. When a set is partitioned into shards,
 * only the shards are listed (the parent is too large to run in one search).
 */
export async function listDatasets(root = preparedRoot()): Promise<DatasetSummary[]> {
  let entries: string[] = [];
  try {
    entries = (await fs.readdir(root, { withFileTypes: true })).filter((e) => e.isDirectory()).map((e) => e.name);
  } catch {
    return [];
  }
  const out: DatasetSummary[] = [];
  for (const name of entries.sort()) {
    const dir = path.join(root, name);
    const partsDir = path.join(dir, "parts");
    let parts: string[] = [];
    try {
      parts = (await fs.readdir(partsDir, { withFileTypes: true })).filter((e) => e.isDirectory()).map((e) => e.name);
    } catch {
      /* not partitioned */
    }
    if (parts.length > 0) {
      for (const p of parts.sort()) {
        const d = await readDataset(path.join(partsDir, p));
        if (d) out.push(d);
      }
    } else {
      const d = await readDataset(dir);
      if (d) out.push(d);
    }
  }
  return out;
}

/** Blockers derivable from persisted files alone. These can only add blockers, never clear them. */
export function datasetBlockers(ds: DatasetSummary, detectionId: string): string[] {
  const out: string[] = [];
  if (ds.labelCoverageComplete === null) out.push("Label set file is missing or unreadable.");
  else if (!ds.labelCoverageComplete) out.push("Labels are not marked complete (coverage.complete is false); human review has not been recorded.");
  if (ds.manifestJudgeReady !== true) out.push("The set is not judge-ready (manifest flag, or derived from the label file: complete, reviewed, no unlabeled events, both classes).");
  for (const r of ds.manifestReasons) out.push(`Dataset builder: ${r}`);
  if (ds.attack === null || ds.attack === 0) out.push("No attack-labelled events are available.");
  if (ds.benign === null || ds.benign === 0) out.push("No benign-labelled events are available; false positives cannot be measured.");
  if (ds.unlabeled === null) out.push("Unlabeled event count is unavailable.");
  else if (ds.unlabeled > 0) out.push(`${ds.unlabeled.toLocaleString("en-US")} events are unlabeled.`);
  const det = ds.detections.find((d) => d.detectionId === detectionId);
  if (!det) out.push("Selected detection is not part of this evaluation set.");
  else if (det.runnable === false) {
    out.push(`Detection is not runnable${det.notRunnableReasons.length ? `: ${det.notRunnableReasons.join("; ")}` : "."}`);
  }
  return Array.from(new Set(out));
}
