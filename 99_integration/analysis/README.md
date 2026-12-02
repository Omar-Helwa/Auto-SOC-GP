# Analysis and batch runs

Read-only analysis of assembled rounds, plus a batch runner for benchmarking.
Nothing here writes to MongoDB or changes `00_shared_contracts`.

| File | What it is |
|---|---|
| `analysis_metrics.py` | Pure functions (no I/O): per-round row, aggregates, entropy, Wilson intervals, metric catalogue, Table 1 mapping |
| `analyze_rounds.py` | Loads MongoDB (find() only) and returns or writes the tables. CLI and `analyze()` API |
| `batch_rounds.py` | Plans and runs N rounds per detection through `run_with_real_red_and_blue.py`. CLI and API |
| `../adapters/batch_approval.py` | Batch approval grant (`--approval-mode grant`) |

## Analysis

```bash
python 99_integration/analysis/analyze_rounds.py --evaluation-set evalset-ps4104-v2 --model openai/gpt-oss-120b
python 99_integration/analysis/analyze_rounds.py --batch <batch_id>
python 99_integration/analysis/analyze_rounds.py --stdout-json      # whole result on stdout
```

Output goes to `99_integration/reports/analysis/<UTC>/`:
`analysis.json`, one CSV per table (UTF-8 with BOM, so it opens in Excel), `metric_definitions.csv`, `summary.md`.

Tables (`result["tables"]`, column order in `result["columns"]`):

| Table | Rows |
|---|---|
| `rounds` | One per round, all rounds including failed ones and deterministic/mock |
| `by_model` | Pooled per model × Red prompt × Blue prompt |
| `aggregates` | Per model × evaluation set × detection × prompt versions |
| `by_detection` | Per model × detection, split by low attack support (≤1 attack event matched) |
| `failures` | Count per model × failed step × failure cause × proposer |
| `red_entropy` | Shannon entropy of Red scenario families and workflow actions |
| `flagged` | Rounds to review: exact paths, host/user fields, no-op PASS, fallback, weak attack side |
| `paper_comparison` | Each Table 1 metric next to the matching AutoSOC value per model |

Conventions:

- **Success** is a PASS with `false_positives_reduced > 0`.
- **FPR** is `FP/(FP+TN)`.
- **Rates** come with 95% Wilson intervals: `<rate>`, `<rate>_ci_low`, `<rate>_ci_high` and `<rate>_n`.
- **Metrics** come as `<metric>_mean`, `<metric>_sd` and `<metric>_n`, computed over judged rounds.
- **Exclusions:** deterministic-fallback and mock rounds are left out of the aggregates unless you pass `--include-deterministic`. `fallback_rate` is still computed over all rounds.
- **Latency:** `latency_total_s` includes the time you spend typing approvals in interactive mode. Compare it only across `approval_mode=grant` rounds. `latency_red_s` and `latency_blue_s` measure model time.
- **Not recorded yet:** token counts and cost (`red_tokens` and `blue_tokens` are always empty), and Red retry counts.

### GUI integration

```python
import sys; sys.path.insert(0, r"E:/College/GP/Auto-SOC-GP/99_integration/analysis")
from analyze_rounds import analyze, AnalysisFilters, write_outputs

result = analyze(AnalysisFilters(evaluation_set="evalset-ps4104-v2",
                                 models=["openai/gpt-oss-120b"], since="2026-12-01"))
rows = result["tables"]["by_model"]              # list[dict], JSON-serialisable
cols = result["columns"]["by_model"]
meta = {m["id"]: m for m in result["metric_definitions"]}   # label, unit, direction, definition (tooltip)
```

- `analyze()` never prints and returns only plain data. Check `schema_version` before relying on column names.
- `direction` is `+1` when higher is better, `-1` when lower is better, and `0` for descriptive metrics. Use it for colouring.
- You can pass `db=` to reuse an open pymongo `Database`.

## Batch runs

```bash
# preview: no files written, nothing run
python 99_integration/analysis/batch_rounds.py --n 5 --dry-run
# interactive approval: type APPROVE for every search, exactly as in a manual run
python 99_integration/analysis/batch_rounds.py --n 5 --allow-lab-telemetry-to-hosted-model
# grant approval: approve the whole plan once, then the batch runs unattended
python 99_integration/analysis/batch_rounds.py --n 5 --approval-mode grant --allow-lab-telemetry-to-hosted-model
# resume a stopped batch (rounds that already finished are skipped)
python 99_integration/analysis/batch_rounds.py --resume <batch_id>
```

Each batch gets its own folder, `99_integration/reports/analysis/batches/<batch_id>/`, containing:
`plan.json`, `grant.json`, `grant.usage.jsonl` (every approved search with its SPL), `batch.jsonl` (progress events) and `logs/<task_id>.log`.

GUI integration:

```python
from batch_rounds import list_detections, plan_batch, plan_text, approve_batch, run_batch
batch = plan_batch(n=5, approval_mode="grant", allow_lab_telemetry_to_hosted_model=True)
# show plan_text(batch) in a confirmation dialog; only on explicit confirm:
approve_batch(batch, approved_by=current_user, hours=8)
stop = threading.Event()
threading.Thread(target=run_batch, args=(batch,), kwargs={"on_event": queue.put, "stop": stop}).start()
```

Events: `batch_started`, `round_started`, `round_finished` (exit_code, state, decision, wall_s, log), `batch_stopped` and `batch_finished`.
When a run ends, call `analyze(AnalysisFilters(task_ids=[r["task_id"] for r in batch["rounds"]]))`.
A GUI can't use interactive mode because it needs a terminal, so `run_batch` refuses it without a TTY.

## Approval modes

- **`interactive` (default):** this is unchanged. Every search prompts for `APPROVE apv-...`.
- **`grant`:** you approve a plan once. The grant binds:
  - the Splunk index and time range;
  - the dataset ID, version, evaluation set and checksum;
  - the exact planned task IDs and the detection each one runs;
  - the purposes `telemetry`, `baseline` and `candidate`, each usable once per task;
  - an expiry of at most 24 h.

  Each search still passes the read-only, index-scoped SPL check and the `apv-` binding check. Only the typing step is replaced.

  What you give up: you don't see the candidate SPL from Blue's edits before it runs. It is logged in `grant.usage.jsonl` so you can review it afterwards.

  The grant file's hash detects edits to the file. It isn't a signature, so keep grants short-lived.
