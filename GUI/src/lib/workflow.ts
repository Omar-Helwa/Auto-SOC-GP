import type { Role, RoundState } from "@/types/api";

export interface Stage {
  id: number;
  name: string;
  role: Role;
  state: RoundState;
}

/** The fixed eight-step Architecture 1 order (01_orchestrator/round_management/states.py). */
export const STAGES: Stage[] = [
  { id: 0, name: "Created", role: "orchestrator", state: "created" },
  { id: 1, name: "Red Team Proposal", role: "red", state: "red_proposed" },
  { id: 2, name: "Telemetry Collection", role: "orchestrator", state: "telemetry_collected" },
  { id: 3, name: "Evidence Verification", role: "orchestrator", state: "evidence_verified" },
  { id: 4, name: "Blue Team Proposal", role: "blue", state: "blue_proposed" },
  { id: 5, name: "Candidate Execution", role: "orchestrator", state: "candidate_executed" },
  { id: 6, name: "Deterministic Judge", role: "judge", state: "judged" },
  { id: 7, name: "Completed", role: "orchestrator", state: "completed" },
];

export const ROLE_LABEL: Record<Role, string> = {
  orchestrator: "Orchestrator",
  red: "Red Team",
  blue: "Blue Team",
  judge: "Judge",
};

export type StageStatus = "waiting" | "active" | "completed" | "failed" | "stopped";

export const TERMINAL_STATES: RoundState[] = ["completed", "failed", "inconclusive"];
export const isTerminal = (s: RoundState) => TERMINAL_STATES.includes(s);

/**
 * Derives per-stage status from the round record only.
 * - A state means that step finished. While the round is open, the next step is shown as
 *   "active" because the Orchestrator moves on immediately (inferred, not separately reported).
 * - failed/inconclusive rounds mark the step after `lastGoodState` as failed/stopped.
 */
export function stageStatuses(state: RoundState | null, lastGoodState: RoundState | null = null): StageStatus[] {
  if (state === null) return STAGES.map(() => "waiting");
  if (state === "completed") return STAGES.map(() => "completed");
  const lastIdx = (s: RoundState | null) => STAGES.findIndex((st) => st.state === s);
  if (state === "failed" || state === "inconclusive") {
    const done = lastIdx(lastGoodState);
    return STAGES.map((_, i) => (i <= done ? "completed" : i === done + 1 ? (state === "failed" ? "failed" : "stopped") : "waiting"));
  }
  const done = lastIdx(state);
  return STAGES.map((_, i) => (i <= done ? "completed" : i === done + 1 ? "active" : "waiting"));
}

export const STATUS_LABEL: Record<StageStatus, string> = {
  waiting: "Waiting",
  active: "Active",
  completed: "Completed",
  failed: "Failed",
  stopped: "Inconclusive",
};

/** The step running now for an open round: the one after the last finished state. */
export function activeStageName(state: RoundState): string {
  const i = STAGES.findIndex((s) => s.state === state);
  if (i < 0 || i + 1 >= STAGES.length) return stageName(state);
  return STAGES[i + 1].name;
}

export function stageName(state: RoundState): string {
  return STAGES.find((s) => s.state === state)?.name ?? (state === "failed" ? "Failed" : state === "inconclusive" ? "Inconclusive" : state);
}

import type { RunDetail } from "@/types/api";

/** Last non-terminal state the round reached, from its transition history. */
export function lastGoodState(detail: Pick<RunDetail, "transitions" | "state">): RoundState | null {
  const good = detail.transitions.filter((t) => !isTerminal(t.toState));
  return good.length ? good[good.length - 1].toState : null;
}
