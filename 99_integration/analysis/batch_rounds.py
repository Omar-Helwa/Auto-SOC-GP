"""Run N independent assembled rounds per detection (CLI and importable API).

Each round is one child process of
``99_integration/assembled_runs/run_with_real_red_and_blue.py`` with a task id
fixed in the plan, so a batch can be analysed afterwards with
``analyze_rounds.py --batch <batch_id>``.

Approval modes
--------------
interactive (default)  Every Splunk search asks you to type ``APPROVE apv-...``
                       in this terminal, exactly as a manual run. CLI only.
grant                  You approve the whole plan once (CLI: type a confirmation;
                       GUI: its own dialog, then ``approve_batch``). Searches
                       inside the plan are then approved without prompts; the
                       read-only scope and binding checks still run. See
                       99_integration/adapters/batch_approval.py.

Files (99_integration/reports/analysis/batches/<batch_id>/):
  plan.json            the planned rounds (task id, detection, repeat)
  grant.json           approval grant (grant mode), grant.usage.jsonl = every approval
  batch.jsonl          progress events (same dicts the GUI callback receives)
  logs/<task_id>.log   child output (grant mode)

GUI use
-------
    from batch_rounds import plan_batch, approve_batch, run_batch
    batch = plan_batch(n=5, evaluation_set="evalset-ps4104-v2", approval_mode="grant",
                       allow_lab_telemetry_to_hosted_model=True)
    # show batch["rounds"] to the operator; on confirm:
    approve_batch(batch, approved_by="alice", hours=8)
    run_batch(batch, on_event=print, stop=threading.Event())   # call in a worker thread

CLI
---
    python 99_integration/analysis/batch_rounds.py --n 5 --dry-run
    python 99_integration/analysis/batch_rounds.py --n 5 --allow-lab-telemetry-to-hosted-model
    python 99_integration/analysis/batch_rounds.py --n 5 --approval-mode grant \
        --allow-lab-telemetry-to-hosted-model --json-events
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNNER = REPO_ROOT / "99_integration/assembled_runs/run_with_real_red_and_blue.py"
PREPARED_ROOT = REPO_ROOT / "05_platform_integrations/labelled_data/public_datasets/prepared"
BATCH_ROOT = REPO_ROOT / "99_integration/reports/analysis/batches"
DEFAULT_CONSTRAINTS = REPO_ROOT / "99_integration/assembled_runs/edit_constraints_ps4104.json"
# Detections whose scoring the Platform refuses (eval/where in the rule).
DEFAULT_SKIP = ("PowerShell 4104 Hunting",)
_DECISION = re.compile(r"Judge decision \(measured on Splunk results\): (\w+)")
_ROUND_STATE = re.compile(r"^Round \S+: (\w+)", re.M)

Event = dict[str, Any]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_batch_approval():
    name = "batch_approval"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "99_integration/adapters/batch_approval.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def list_detections(evaluation_set: str, skip=DEFAULT_SKIP) -> list[dict]:
    """Detections of an evaluation set (for a GUI picker)."""
    index = json.loads((PREPARED_ROOT / evaluation_set / "detections/index.json").read_text(encoding="utf-8"))
    return [{"detection_id": d["detection_id"], "name": d.get("name", ""), "skipped": d.get("name") in skip}
            for d in index]


def plan_batch(
    *,
    n: int,
    evaluation_set: str = "evalset-ps4104-v2",
    detections: list[str] | None = None,
    skip: tuple[str, ...] | list[str] = DEFAULT_SKIP,
    provider: str = "groq",
    edit_constraints: str | Path = DEFAULT_CONSTRAINTS,
    allow_lab_telemetry_to_hosted_model: bool = False,
    approval_mode: str = "interactive",
    order: str = "interleaved",
    pause_s: float = 5.0,
    stop_after_failures: int = 5,
    earliest_time: str = "0",
    latest_time: str = "now",
    note: str = "",
    save: bool = True,
) -> dict:
    """Create (and by default save) a batch plan. Nothing runs and no approval is given."""
    if n < 1:
        raise ValueError("n must be >= 1")
    if approval_mode not in ("interactive", "grant"):
        raise ValueError("approval_mode must be 'interactive' or 'grant'")
    if order not in ("interleaved", "grouped"):
        raise ValueError("order must be 'interleaved' or 'grouped'")
    dets = [d for d in list_detections(evaluation_set, tuple(skip)) if not d["skipped"]]
    if detections:
        wanted = set(detections)
        dets = [d for d in dets if d["detection_id"] in wanted or d["name"] in wanted]
    if not dets:
        raise ValueError("no detections selected")
    pairs = ([(d, i) for i in range(n) for d in dets] if order == "interleaved"
             else [(d, i) for d in dets for i in range(n)])
    labels = json.loads((PREPARED_ROOT / evaluation_set / "labels/reviewed_label_set.json").read_text(encoding="utf-8"))
    batch_id = f"batch-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:6]}"
    batch = {
        "batch_id": batch_id,
        "created_at": _now(),
        "note": note,
        "evaluation_set": evaluation_set,
        "dataset": dict(labels["dataset"]),
        "provider": provider,
        "model_id": os.environ.get("GROQ_MODEL_ID") if provider == "groq" else None,
        "edit_constraints": str(Path(edit_constraints).resolve()),
        "allow_lab_telemetry_to_hosted_model": allow_lab_telemetry_to_hosted_model,
        "approval_mode": approval_mode,
        "order": order,
        "pause_s": pause_s,
        "stop_after_failures": stop_after_failures,
        "earliest_time": earliest_time,
        "latest_time": latest_time,
        "n": n,
        "detections": dets,
        "rounds": [{"task_id": f"assembled-{uuid.uuid4().hex}", "detection_id": d["detection_id"],
                    "detection_name": d["name"], "repeat": i} for d, i in pairs],
        "grant_path": None,
    }
    if save:
        _save(batch)
    return batch


def batch_dir(batch: dict | str) -> Path:
    return BATCH_ROOT / (batch if isinstance(batch, str) else batch["batch_id"])


def _save(batch: dict) -> None:
    d = batch_dir(batch)
    d.mkdir(parents=True, exist_ok=True)
    (d / "plan.json").write_text(json.dumps(batch, indent=2), encoding="utf-8")


def load_batch(batch_id: str) -> dict:
    return json.loads((batch_dir(batch_id) / "plan.json").read_text(encoding="utf-8"))


def approve_batch(batch: dict, *, approved_by: str | None = None, hours: float = 8.0) -> Path:
    """Issue the approval grant for a planned batch.

    The caller must have shown the plan to the operator and received their
    confirmation (CLI prompt or GUI dialog) before calling this.
    """
    if batch["approval_mode"] != "grant":
        raise ValueError("approve_batch is only for approval_mode='grant'")
    sys.path.append(str(REPO_ROOT / "05_platform_integrations"))
    from splunk_execution import load_splunk_runtime_config  # noqa: PLC0415

    ba = _load_batch_approval()
    grant = ba.create_grant(
        index=load_splunk_runtime_config().index,
        dataset=batch["dataset"],
        tasks=batch["rounds"],
        earliest_time=batch["earliest_time"],
        latest_time=batch["latest_time"],
        hours=hours,
        approved_by=approved_by,
        note=f"{batch['batch_id']} {batch.get('note', '')}".strip(),
    )
    path = ba.write_grant(batch_dir(batch) / "grant.json", grant)
    batch["grant_path"] = str(path)
    _save(batch)
    return path


def plan_text(batch: dict) -> str:
    """Human-readable plan for a confirmation prompt or dialog."""
    ds = batch["dataset"]
    lines = [
        f"Batch {batch['batch_id']}",
        f"  {len(batch['rounds'])} rounds = {len(batch['detections'])} detections x {batch['n']}",
        f"  provider {batch['provider']} model {batch['model_id']}",
        f"  evaluation set {ds['evaluation_set_id']} (checksum {ds['evaluation_set_checksum'][:16]}...)",
        f"  dataset {ds['dataset_id']} {ds['dataset_version']}",
        f"  time range {batch['earliest_time']} .. {batch['latest_time']}",
        f"  lab telemetry to hosted model: {batch['allow_lab_telemetry_to_hosted_model']}",
        f"  approval mode: {batch['approval_mode']}",
        "  Each round runs up to 3 read-only searches (telemetry, baseline, candidate)",
        "  in the configured Splunk index; candidate SPL comes from Blue's edits.",
        "  Detections: " + ", ".join(d["name"] for d in batch["detections"]),
    ]
    return "\n".join(lines)


def _command(batch: dict, rnd: dict) -> list[str]:
    cmd = [sys.executable, str(RUNNER), "--provider", batch["provider"],
           "--evaluation-set", batch["evaluation_set"], "--detection-id", rnd["detection_id"],
           "--edit-constraints", batch["edit_constraints"], "--task-id", rnd["task_id"],
           "--earliest-time", batch["earliest_time"], "--latest-time", batch["latest_time"]]
    if batch["allow_lab_telemetry_to_hosted_model"]:
        cmd.append("--allow-lab-telemetry-to-hosted-model")
    if batch["approval_mode"] == "grant":
        cmd += ["--approval-mode", "grant", "--approval-grant", batch["grant_path"]]
    return cmd


def run_batch(
    batch: dict,
    *,
    on_event: Callable[[Event], None] | None = None,
    stop: threading.Event | None = None,
    dry_run: bool = False,
    skip_done: bool = True,
) -> list[Event]:
    """Run the planned rounds in order. Safe to call from a worker thread.

    ``on_event`` receives each progress dict; ``stop.set()`` ends the batch
    after the current round. With ``skip_done``, rounds already finished in
    batch.jsonl are not repeated (resume after a stop or crash).
    """
    if batch["approval_mode"] == "grant" and not batch.get("grant_path") and not dry_run:
        raise ValueError("grant mode needs approve_batch() first")
    if batch["approval_mode"] == "interactive" and not dry_run and not sys.stdin.isatty():
        raise RuntimeError("interactive approval needs a terminal; use approval_mode='grant' from a GUI")
    d = batch_dir(batch)
    log_path = d / "batch.jsonl"
    done = set()
    if skip_done and log_path.exists():
        for line in log_path.read_text(encoding="utf-8").splitlines():
            rec = json.loads(line)
            if rec.get("event") == "round_finished":
                done.add(rec["task_id"])
    events: list[Event] = []

    def emit(ev: Event) -> None:
        ev = {"at": _now(), "batch_id": batch["batch_id"], **ev}
        events.append(ev)
        if not dry_run:
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(ev) + "\n")
        if on_event:
            on_event(ev)

    todo = [r for r in batch["rounds"] if r["task_id"] not in done]
    emit({"event": "batch_started", "total": len(batch["rounds"]), "remaining": len(todo),
          "approval_mode": batch["approval_mode"], "dry_run": dry_run})
    consecutive_fail = 0
    for k, rnd in enumerate(todo, 1):
        if stop is not None and stop.is_set():
            emit({"event": "batch_stopped", "reason": "stop requested", "completed": k - 1})
            return events
        cmd = _command(batch, rnd)
        emit({"event": "round_started", "index": k, "of": len(todo), **rnd,
              **({"command": cmd} if dry_run else {})})
        if dry_run:
            continue
        start = time.time()
        if batch["approval_mode"] == "grant":
            logs = d / "logs"
            logs.mkdir(exist_ok=True)
            log_file = logs / f"{rnd['task_id']}.log"
            with log_file.open("w", encoding="utf-8") as fh:
                # stdin closed: an unexpected prompt fails instead of hanging the GUI.
                code = subprocess.call(cmd, cwd=REPO_ROOT, stdin=subprocess.DEVNULL, stdout=fh,
                                       stderr=subprocess.STDOUT, env={**os.environ, "PYTHONUNBUFFERED": "1"})
            text = log_file.read_text(encoding="utf-8", errors="replace")
        else:
            code = subprocess.call(cmd, cwd=REPO_ROOT)  # operator types approvals here
            log_file, text = None, ""
        decision = _DECISION.search(text)
        state = _ROUND_STATE.search(text)
        emit({"event": "round_finished", "index": k, "of": len(todo), **rnd, "exit_code": code,
              "state": state.group(1) if state else None,
              "decision": decision.group(1) if decision else None,
              "approval_mode": batch["approval_mode"], "wall_s": round(time.time() - start, 2),
              "log": str(log_file) if log_file else None})
        consecutive_fail = consecutive_fail + 1 if code else 0
        if consecutive_fail >= batch["stop_after_failures"]:
            emit({"event": "batch_stopped", "reason": f"{consecutive_fail} consecutive failures",
                  "completed": k})
            return events
        if k < len(todo):
            if stop is not None:
                stop.wait(batch["pause_s"])
            else:
                time.sleep(batch["pause_s"])
    emit({"event": "batch_finished", "completed": len(todo)})
    return events


# --------------------------------------------------------------------------- CLI
def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--n", type=int, help="rounds per detection (new batch)")
    p.add_argument("--resume", default=None, help="batch id to resume (skips finished rounds)")
    p.add_argument("--evaluation-set", default="evalset-ps4104-v2")
    p.add_argument("--detections", nargs="*", default=None, help="detection ids or names (default: all)")
    p.add_argument("--skip", nargs="*", default=list(DEFAULT_SKIP), help="detection names to skip")
    p.add_argument("--provider", default="groq")
    p.add_argument("--edit-constraints", type=Path, default=DEFAULT_CONSTRAINTS)
    p.add_argument("--allow-lab-telemetry-to-hosted-model", action="store_true")
    p.add_argument("--approval-mode", choices=["interactive", "grant"], default="interactive")
    p.add_argument("--grant-hours", type=float, default=8.0)
    p.add_argument("--order", choices=["grouped", "interleaved"], default="interleaved")
    p.add_argument("--pause", type=float, default=5.0, help="seconds between rounds")
    p.add_argument("--stop-after-failures", type=int, default=5)
    p.add_argument("--note", default="")
    p.add_argument("--dry-run", action="store_true", help="print the plan and commands; run nothing")
    p.add_argument("--json-events", action="store_true", help="print progress as JSON lines (for a GUI)")
    a = p.parse_args(argv)

    try:
        from dotenv import load_dotenv
        load_dotenv(REPO_ROOT / ".env")
    except ImportError:
        pass

    if a.resume:
        batch = load_batch(a.resume)
    elif a.n:
        batch = plan_batch(n=a.n, evaluation_set=a.evaluation_set, detections=a.detections, skip=a.skip,
                           provider=a.provider, edit_constraints=a.edit_constraints,
                           allow_lab_telemetry_to_hosted_model=a.allow_lab_telemetry_to_hosted_model,
                           approval_mode=a.approval_mode, order=a.order, pause_s=a.pause,
                           stop_after_failures=a.stop_after_failures, note=a.note,
                           save=not a.dry_run)
    else:
        p.error("give --n for a new batch or --resume BATCH_ID")
    out = sys.stderr if a.json_events else sys.stdout
    print(plan_text(batch), file=out)

    if batch["approval_mode"] == "grant" and not a.dry_run and not batch.get("grant_path"):
        code = f"APPROVE BATCH {batch['batch_id']}"
        if not sys.stdin.isatty():
            print("Grant approval needs an interactive terminal (or a GUI calling approve_batch).", file=out)
            return 2
        print("\nThis approves every search in the plan above without further prompts.", file=out)
        if input(f"Type {code!r} to approve: ").strip() != code:
            print("Not approved; nothing was run.", file=out)
            return 2
        print(f"Grant written to {approve_batch(batch, hours=a.grant_hours)}", file=out)

    def on_event(ev):
        if a.json_events:
            print(json.dumps(ev), flush=True)
        elif ev["event"] == "round_started":
            print(f"\n[{ev['index']}/{ev['of']}] {ev['detection_name']} repeat {ev['repeat'] + 1} "
                  f"task {ev['task_id']}")
            if "command" in ev:
                print("  " + " ".join(ev["command"]))
        elif ev["event"] == "round_finished":
            print(f"  -> exit {ev['exit_code']} state {ev['state']} decision {ev['decision']} "
                  f"({ev['wall_s']} s)")
        elif ev["event"] in ("batch_stopped", "batch_finished"):
            print(f"\n{ev['event']}: {ev.get('reason', '')} completed {ev.get('completed')}")

    try:
        events = run_batch(batch, on_event=on_event, dry_run=a.dry_run)
    except (RuntimeError, ValueError) as exc:
        print(str(exc), file=out)
        return 2
    print(f"\nAnalyse with: python 99_integration/analysis/analyze_rounds.py --batch {batch['batch_id']}",
          file=out)
    return 1 if any(e["event"] == "batch_stopped" for e in events) else 0


if __name__ == "__main__":
    raise SystemExit(main())
