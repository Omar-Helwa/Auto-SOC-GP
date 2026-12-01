# Orchestrator workflow

`RoundWorkflow` runs one Architecture 1 round through the public interface
adapters. It owns sequencing and retry behavior while `RoundManager` owns
persisted state and terminal outcomes. `shared_services.controller.RoundController`
is the Mongo-backed application facade over this workflow.

## Composition

The application injects the protocols in `services.py`: `red.run`,
`blue.run`, `judge.run`, and the Platform operations. The workflow package
contains protocols and development mocks, not production component clients.
The application composition belongs in `99_integration/`.

For durable storage use `create_mongo_workflow(repository, services)`. It
shares a repository across round, contract-artifact, and audit stores. Use
`create_workflow(..., allow_non_mongo_stores=True)` for tests and development.
If the lower-level factory receives Mongo stores, also supply a Mongo audit
writer; otherwise audit storage defaults to memory.

Red, Blue, and Judge return contract payloads directly or a
`WorkflowStepOutput` with messages, raw response, and model metadata. Platform
returns a `WorkflowStepOutput` for telemetry collection, evidence
verification, and candidate execution.

## Running and resuming rounds

`run_round(round_request)` validates and opens a round, then runs each step in
order. `run_open_round(round_id)` continues a saved nonterminal round when
there is no active attempt. Retryable failures are persisted through the
`error_response` contract and retried within the frozen attempt limit. A
nonretryable failure closes the round. If a process restarts while an attempt
is still `running`, the workflow refuses to dispatch a duplicate call; after
the step deadline it closes the round as timed out with completion unknown.

Each service call runs in a bounded worker and receives a
`WorkflowExecutionContext` (deadline, cancellation signal, and idempotency key
`autosoc:<round_id>:<state>`). At the step deadline the workflow closes the
round as a nonretryable timeout and discards any late result before validation
or persistence. Python cannot stop a call that ignores cancellation, so
services must check `execution_context.raise_if_cancelled()` before side
effects. At most eight calls run per `RoundWorkflow` (`max_in_flight_calls`).
Each attempt's time, including the time an operator takes to approve a Splunk
search, counts against `limits.step_timeout_seconds` (default 300).

## Audit and artifacts

The workflow records round-opened, component start/completion/failure, and
round-closed events. Events link to input/output artifact references, attempts,
state transitions, validation results, execution references, component output,
errors, and Judge decisions. Exact-payload retries reuse artifacts, while the
round record only treats artifacts attached to its transition history as
accepted. Artifacts inserted before a known bundle-save or transition failure
are deleted; an ambiguous network failure can still leave an unreferenced
document.

Mongo audit writes use the shared repository's `audit_record` mapping and are
validated against `00_shared_contracts/audit_records`. On a transaction-capable
Mongo (replica set or sharded cluster, including Atlas), the component-success
transition and its `component_call_completed` event commit together.
Standalone Mongo and `mongomock` write them separately.

## Integration requirements

The workflow assembles the shared `judge_input` contract from the frozen
baseline/candidate match sets, reviewed labels, criteria, and pinned versions.
The deterministic Judge validates that bundle and returns the shared
`judge_result`.

Blue accepts the explicit `sigma` and `spl` formats. The Platform's trusted
rule-view adapter must supply a supported format and a detection
identity/version matching the frozen request. The Orchestrator does not
implicitly convert or relabel rule text.

The production Platform service must enforce approved-operation
authorization. `99_integration/adapters/platform_service.py` implements this
protocol over approval-bound Splunk searches. See
`99_integration/assembled_runs/README.md`.
