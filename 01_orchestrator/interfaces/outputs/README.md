# Orchestrator outputs

`OrchestratorOutputAdapter` builds validated component inputs and the final
feedback record from the frozen round request and stored contract artifacts.
The caller or `RoundWorkflow` sends each built input to its recipient.

## Builders

| Method | When to call | Result |
|---|---|---|
| `build_red_input(round_id)` | After opening a round | Red input derived from frozen config; executable rule text is excluded. The input is saved and audited. |
| `build_blue_input(round_id, evidence_view, edit_constraints, ...)` | After evidence verification | Blue input with reviewed case projections and a rule representation validated against Blue's input schema. |
| `build_judge_input(round_id)` | After candidate execution | Temporary local Judge bundle after stored evidence is reloaded and cross-checked. |
| `build_feedback_record(round_id)` | After accepting a Judge result | Shared feedback record with the Judge result, pinned versions, and artifact references. |
| `complete_round(round_id)` | After `JUDGED` | Saves feedback first, then closes the round using its returned reference and Judge decision. |

## Blue input

Blue's input schema accepts `rule_format: sigma` and `rule_format: spl`. When
no alternate representation is supplied, the builder maps the frozen
`round_request` language `splunk_spl` to Blue's `spl` format and carries the
same rule text. A caller may supply an approved, identity- and version-matched
Sigma or SPL representation through `blue_detection`. The caller also
supplies `edit_constraints`; their policy source/version is not currently
frozen in `round_request`. `RoundWorkflow` obtains these constraints from the
Platform each time it prepares a Blue attempt, so a retry can receive a
different constraint set. This is a reproducibility gap if constraints are
expected to stay fixed for the round. Freeze a policy version/reference in the
round request or persist the first resolved constraint set and reuse it on
retries.

## Judge input

`build_judge_input` assembles the Judge input defined by the supplied
`judge_input` schema. It preserves the shared `match_set` and
`reviewed_label_set` messages, includes a stable `judge_input_id`, and copies
the frozen criteria thresholds and pinned versions. The development Judge
validator uses these same bundle fields.

## Judge result and feedback

The input adapter validates returned `judge_result` messages against the
published shared schema and requires their task identity to match the active
round. In particular, an INCONCLUSIVE result with a null task ID is rejected
from round feedback because it cannot be attributed to this round. For
PASS/REJECT, the adapter checks all provenance IDs, criteria, contract
versions, and evaluation summary identities against the frozen request and
stored evidence artifacts.

For a round-associated Judge result, `complete_round` stores a shared
`feedback_record` before transitioning the manager to `COMPLETED` for
PASS/REJECT or `INCONCLUSIVE` for an inconclusive decision. It does not change
prompts, rule versions, or criteria. Use `workflow.outputs.feedback_store` to
retrieve the record and its linked source artifacts; only PASS is marked
retrieval-eligible by that read-time hint.

The temporary schemas and their status are listed in
[`../contracts/README.md`](../contracts/README.md).
