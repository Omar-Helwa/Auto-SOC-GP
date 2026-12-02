"""Read-only analysis of assembled rounds: MongoDB -> tables (JSON / CSV / Markdown).

Read-only: only find() queries are issued; nothing is written to MongoDB and
nothing in 00_shared_contracts is imported or changed.

GUI / library use
-----------------
    import sys; sys.path.insert(0, r"<repo>/99_integration/analysis")
    from analyze_rounds import analyze, AnalysisFilters, write_outputs

    result = analyze(AnalysisFilters(evaluation_set="evalset-ps4104-v2"))
    result["tables"]["by_model"]          # list[dict], ready for a table widget
    result["metric_definitions"]          # labels, units, direction, tooltips
    result["columns"]["rounds"]           # stable column order for each table

``analyze`` returns plain JSON-serialisable data (no pandas needed) and never
prints. Pass ``db=`` to reuse an open pymongo Database. ``write_outputs`` writes
the same result as analysis.json, one CSV per table and summary.md.

CLI
---
    python 99_integration/analysis/analyze_rounds.py
    python 99_integration/analysis/analyze_rounds.py --evaluation-set evalset-ps4104-v2 \
        --model openai/gpt-oss-120b --since 2026-12-01 --format json,csv,md
    python 99_integration/analysis/analyze_rounds.py --stdout-json   # for a GUI subprocess

Comparison rule: deterministic-fallback and mock rounds stay in the rounds
table (proposer column) but are excluded from the aggregate tables unless
include_deterministic=True.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import analysis_metrics as M  # noqa: E402

REPO_ROOT = _HERE.parents[1]
PREPARED_ROOT = REPO_ROOT / "05_platform_integrations/labelled_data/public_datasets/prepared"
REPORTS_ROOT = REPO_ROOT / "99_integration/reports/analysis"

GROUP_KEYS = ["model_id", "evaluation_set", "detection_id", "detection_name", "red_prompt", "blue_prompt"]
MODEL_KEYS = ["model_id", "red_prompt", "blue_prompt"]


@dataclass
class AnalysisFilters:
    evaluation_set: str | None = None
    models: list[str] = field(default_factory=list)        # empty = all
    detections: list[str] = field(default_factory=list)    # ids or names; empty = all
    since: str | None = None                               # ISO date/time, inclusive
    until: str | None = None                               # ISO date/time, exclusive
    task_ids: list[str] = field(default_factory=list)      # e.g. one batch
    include_deterministic: bool = False
    allowed_families: int = 3
    allowed_actions: int = 4


# --------------------------------------------------------------------------- loading
def load_env() -> None:
    try:
        from dotenv import load_dotenv
        load_dotenv(REPO_ROOT / ".env")
    except ImportError:
        pass


def connect(uri: str | None = None, db_name: str | None = None):
    """Open the database read-only in practice (the analysis only calls find())."""
    load_env()
    from pymongo import MongoClient

    client = MongoClient(uri or os.environ.get("AUTOSOC_MONGO_URI") or os.environ["MONGODB_URI"],
                         serverSelectionTimeoutMS=10000)
    return client, client[db_name or os.environ.get("AUTOSOC_DB", "autosoc_assembled")]


def detection_names() -> dict[str, str]:
    names = {}
    for index in PREPARED_ROOT.glob("*/detections/index.json"):
        try:
            for d in json.loads(index.read_text(encoding="utf-8")):
                names[d["detection_id"]] = d.get("name", "")
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return names


def batch_approval_modes() -> dict[str, str]:
    """task_id -> approval mode, from batch_rounds.py logs (rounds not in a batch: unknown)."""
    modes = {}
    for log in REPORTS_ROOT.glob("batches/*/batch.jsonl"):
        for line in log.read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if rec.get("event") == "round_finished" and rec.get("task_id"):
                modes[rec["task_id"]] = rec.get("approval_mode")
    return modes


def _latest_by_task(collection, query, projection=None) -> dict[str, dict]:
    out = {}
    for doc in collection.find(query, projection).sort("_id", 1):
        if doc.get("task_id"):
            out[doc["task_id"]] = doc
    return out


def load_rows(db, filters: AnalysisFilters) -> list[dict]:
    rq: dict[str, Any] = {}
    if filters.task_ids:
        rq["round_id"] = {"$in": list(filters.task_ids)}
    if filters.evaluation_set:
        rq["config.dataset.evaluation_set_id"] = filters.evaluation_set
    rounds = list(db.rounds.find(rq))
    tids = [r.get("round_id") or r.get("_id") for r in rounds]
    tq = {"task_id": {"$in": tids}}

    audits: dict[str, list] = {}
    for a in db.audit_records.find(tq, {"_id": 0, "task_id": 1, "event_type": 1, "detail": 1,
                                        "versions": 1, "occurred_at": 1}).sort("_id", 1):
        audits.setdefault(a["task_id"], []).append(a)
    requests = _latest_by_task(db.round_requests, tq)
    reds = _latest_by_task(db.red_proposals, tq, {"task_id": 1, "prompt_version": 1, "scenario.family": 1,
                                                  "scenario.workflow_steps.action": 1})
    blues = _latest_by_task(db.blue_proposals, tq, {"task_id": 1, "prompt_version": 1, "edits": 1,
                                                    "justification": 1})
    cands = _latest_by_task(db.candidate_rules, tq, {"task_id": 1, "validation.status": 1})
    judges = _latest_by_task(db.judge_results, tq, {"comparison.retained_matches": 0,
                                                    "comparison.removed_matches": 0,
                                                    "comparison.removed_benign_matches": 0})
    errors = _latest_by_task(db.error_responses, tq)
    names, modes = detection_names(), batch_approval_modes()

    rows = []
    for rnd in rounds:
        tid = rnd.get("round_id") or rnd.get("_id")
        rows.append(M.build_round_row(
            rnd, request=requests.get(tid), audits=audits.get(tid, []), red=reds.get(tid),
            blue=blues.get(tid), candidate=cands.get(tid), judge=judges.get(tid),
            error=errors.get(tid), names=names, approval_mode=modes.get(tid, "interactive"),
        ))
    return rows


def _keep(row: dict, f: AnalysisFilters) -> bool:
    if f.models and row["model_id"] not in f.models:
        return False
    if f.detections and row["detection_id"] not in f.detections and row["detection_name"] not in f.detections:
        return False
    created = M.ts(row["created_at"])
    if f.since and created and created < M.ts(f.since):
        return False
    if f.until and created and created >= M.ts(f.until):
        return False
    return True


# --------------------------------------------------------------------------- API
def analyze(filters: AnalysisFilters | None = None, *, db=None, uri: str | None = None,
            db_name: str | None = None) -> dict:
    """Return every table as JSON-serialisable data. Never writes to MongoDB."""
    filters = filters or AnalysisFilters()
    client = None
    if db is None:
        client, db = connect(uri, db_name)
    try:
        rows = [r for r in load_rows(db, filters) if _keep(r, filters)]
        source = db.name
    finally:
        if client is not None:
            client.close()
    rows.sort(key=lambda r: str(r["created_at"]))

    comparable = [r for r in rows
                  if filters.include_deterministic or r.get("proposer") not in M.EXCLUDED_PROPOSERS]
    by_model = M.aggregate(comparable, MODEL_KEYS)
    aggregates = M.aggregate(comparable, GROUP_KEYS)
    for table, keys in ((by_model, MODEL_KEYS), (aggregates, GROUP_KEYS)):
        fb = M.fallback_rates(rows, keys)
        for rec in table:
            rec.update(fb.get(tuple(rec.get(k) for k in keys), {"fallback_rate": None}))
    tables = {
        "rounds": rows,
        "by_model": by_model,
        "aggregates": aggregates,
        "by_detection": M.aggregate(comparable, ["model_id", "detection_name", "low_attack_support"]),
        "failures": M.failure_breakdown(rows),
        "red_entropy": (M.red_entropy(comparable, ["model_id", "red_prompt"],
                                      filters.allowed_families, filters.allowed_actions)
                        + M.red_entropy(comparable, ["model_id", "red_prompt", "detection_name"],
                                        filters.allowed_families, filters.allowed_actions)),
        "flagged": M.flagged_rounds(rows),
        "paper_comparison": [],
    }
    # One paper table per pooled model row.
    for rec in (r for r in by_model if r["n_judged"]):
        for p in M.paper_comparison(rec):
            tables["paper_comparison"].append({k: rec.get(k) for k in MODEL_KEYS} | p)
    if not tables["paper_comparison"]:
        tables["paper_comparison"] = M.paper_comparison(None)

    columns = {name: (M.ROUND_COLUMNS if name == "rounds" else _columns(t)) for name, t in tables.items()}
    return {
        "schema_version": M.SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": {"database": source, "read_only": True},
        "filters": asdict(filters),
        "counts": {
            "rounds": len(rows),
            "judged": sum(bool(r.get("decision")) for r in rows),
            "comparable": len(comparable),
            "excluded_deterministic_or_mock": len(rows) - len(comparable),
        },
        "columns": columns,
        "tables": tables,
        "metric_definitions": M.METRIC_DEFINITIONS,
        "paper_references": M.PAPER_REFERENCES,
    }


def _columns(rows: list[dict]) -> list[str]:
    cols: list[str] = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    return cols


# --------------------------------------------------------------------------- output
def _fmt(v):
    if v is None:
        return ""
    if isinstance(v, float):
        return f"{v:.4f}"
    return str(v)


def _csv(path: Path, rows: list[dict], columns: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8-sig") as fh:  # BOM: opens cleanly in Excel
        w = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: _fmt(r.get(k)) for k in columns})


def _md_table(rows: list[dict], columns: list[str]) -> str:
    if not rows:
        return "_no rows_\n"
    lines = ["| " + " | ".join(columns) + " |", "|" + "---|" * len(columns)]
    lines += ["| " + " | ".join(_fmt(r.get(c)).replace("|", "\\|") for c in columns) + " |" for r in rows]
    return "\n".join(lines) + "\n"


def _pm(rec, m):
    mean, sd = rec.get(f"{m}_mean"), rec.get(f"{m}_sd")
    return "" if mean is None else f"{mean:.4f} ± {sd:.4f}"


def _rate_ci(rec, m):
    v = rec.get(m)
    if v is None:
        return ""
    return f"{v:.2f} [{rec[f'{m}_ci_low']:.2f}, {rec[f'{m}_ci_high']:.2f}] (n={rec[f'{m}_n']})"


def _summary_rows(recs, keys):
    rates = ["pass_rate", "success_rate", "valid_proposal_rate", "trigger_rate", "fallback_rate",
             "exact_path_rate"]
    means = ["fpr_before", "fpr_after", "fp_reduction_pct", "attack_retention", "delta_f1",
             "latency_red_s", "latency_blue_s"]
    return ([{**{k: r.get(k) for k in keys + ["n_rounds", "n_judged"]},
              **{m: _rate_ci(r, m) for m in rates}, **{m: _pm(r, m) for m in means}} for r in recs],
            keys + ["n_rounds", "n_judged"] + rates + means)


def render_markdown(result: dict) -> str:
    t, c = result["tables"], result["counts"]
    out = [f"# AutoSOC round analysis\n",
           f"Generated {result['generated_at']} from `{result['source']['database']}` (read-only). "
           f"Schema `{result['schema_version']}`.\n",
           f"Rounds: {c['rounds']} total, {c['judged']} judged, {c['excluded_deterministic_or_mock']} "
           f"deterministic/mock excluded from aggregates.\n",
           "Success = PASS and false_positives_reduced > 0. FPR = FP/(FP+TN). "
           "Rates show 95% Wilson intervals; metrics show mean ± sd over judged rounds.\n"]
    rows, cols = _summary_rows(t["by_model"], MODEL_KEYS)
    out += ["\n## Per model × prompt version\n", _md_table(rows, cols)]
    rows, cols = _summary_rows(t["aggregates"], ["model_id", "detection_name", "red_prompt", "blue_prompt"])
    out += ["\n## Per model × detection × prompt version\n", _md_table(rows, cols)]
    out += ["\n## Comparison with Table 1 (kind of metric, not raw numbers)\n",
            _md_table(t["paper_comparison"], ["model_id", "paper", "paper_metric", "reported",
                                              "autosoc_value", "comparability", "note"])]
    out += ["\n## Failed step\n",
            _md_table(t["failures"], ["model_id", "failed_step", "failure_cause", "proposer", "n"])]
    out += ["\n## Red diversity (Shannon entropy, bits)\n",
            _md_table(t["red_entropy"], ["model_id", "red_prompt", "detection_name", "n", "distinct_families",
                                         "family_entropy_bits", "family_entropy_normalised", "families",
                                         "action_entropy_bits", "actions"])]
    out += ["\n## Rounds flagged for review\n",
            _md_table(t["flagged"], ["task_id", "detection_name", "model_id", "proposer", "decision",
                                     "fp_reduced", "reasons"])]
    return "\n".join(out)


def write_outputs(result: dict, out_dir: str | Path, formats=("json", "csv", "md")) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if "json" in formats:
        (out / "analysis.json").write_text(json.dumps(result, indent=1, default=str), encoding="utf-8")
    if "csv" in formats:
        for name, rows in result["tables"].items():
            _csv(out / f"{name}.csv", rows, result["columns"][name])
        _csv(out / "metric_definitions.csv", result["metric_definitions"],
             ["id", "label", "level", "unit", "direction", "definition"])
    if "md" in formats:
        (out / "summary.md").write_text(render_markdown(result), encoding="utf-8")
    return out


# --------------------------------------------------------------------------- CLI
def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--db", default=None, help="database (default AUTOSOC_DB or autosoc_assembled)")
    p.add_argument("--evaluation-set", default=None)
    p.add_argument("--model", action="append", default=[], help="repeatable")
    p.add_argument("--detection", action="append", default=[], help="id or name; repeatable")
    p.add_argument("--since", default=None)
    p.add_argument("--until", default=None)
    p.add_argument("--batch", default=None, help="batch id from batch_rounds.py: only its rounds")
    p.add_argument("--include-deterministic", action="store_true")
    p.add_argument("--format", default="json,csv,md")
    p.add_argument("--out", type=Path, default=None)
    p.add_argument("--stdout-json", action="store_true", help="print the result JSON; write no files")
    a = p.parse_args(argv)

    task_ids = []
    if a.batch:
        log = REPORTS_ROOT / "batches" / a.batch / "batch.jsonl"
        task_ids = [json.loads(line)["task_id"] for line in log.read_text(encoding="utf-8").splitlines()
                    if '"round_finished"' in line]
        if not task_ids:
            print(f"No finished rounds in {log}", file=sys.stderr)
            return 2
    filters = AnalysisFilters(evaluation_set=a.evaluation_set, models=a.model, detections=a.detection,
                              since=a.since, until=a.until, task_ids=task_ids,
                              include_deterministic=a.include_deterministic)
    result = analyze(filters, db_name=a.db)
    if a.stdout_json:
        json.dump(result, sys.stdout, default=str)
        return 0
    out = a.out or REPORTS_ROOT / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    write_outputs(result, out, tuple(x.strip() for x in a.format.split(",")))
    print(f"{result['counts']['rounds']} rounds -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
