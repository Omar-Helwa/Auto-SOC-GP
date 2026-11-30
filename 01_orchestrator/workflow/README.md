# Orchestrator workflow

`RoundWorkflow` coordinates an Architecture 1 round. It uses the public
interface adapters for validation and persistence and leaves round state,
attempt limits, and terminal outcomes to `RoundManager`.

## Composition

The application injects implementations of the protocols in `services.py`:
`red.run`, `blue.run`, `judge.run`, and the four Platform methods. This folder
contains the protocols and mock implementations under `dev/mocks`; it does
not contain production clients or a production service composition.

For durable production storage, use `create_mongo_workflow(repository,
services)`. It initializes repository collections and round indexes, then
shares the repository across round, contract-artifact, and audit storage. Use
`create_workflow(..., allow_non_mongo_stores=True)` for tests and development.
If the lower-level factory receives Mongo stores, also pass a Mongo audit
writer; without one, audit storage defaults to memory. Prefer
`create_mongo_workflow` for production.

```python
from workflow import create_mongo_workflow

workflow = create_mongo_workflow(repository, services)
result = workflow.run_round(round_request)
```

Red, Blue, and Judge return their contract payloads. They may return a mapping
directly or a `WorkflowStepOutput` containing `messages`, the original
`raw_output`, and `model_id`. The Platform returns a `WorkflowStepOutput` for
telemetry collection, evidence verification, and candidate execution. See
`services.py` and `models.py` for the method and value shapes.

## Running and resuming rounds

`run_round(round_request)` validates and opens the round, then runs each step
in order. `run_open_round(round_id)` continues a saved nonterminal round when
there is no active attempt. Retryable failures are persisted through the
`error_response` contract and retried within the frozen attempt limit. A
nonretryable failure closes the round. If a process restarts with a running
attempt, the workflow will not dispatch a duplicate call; it blocks until the
step deadline, then closes the round as timed out with completion marked
unknown.

Each service call runs in a bounded daemon worker. At the step deadline the
workflow returns, signals cancellation through `WorkflowExecutionContext`,
closes the round as nonretryable, and discards any late result before artifact
validation or persistence. Python cannot forcibly stop a synchronous function
that ignores cancellation, so service implementations must apply the supplied
deadline/cancellation signal to their own network and subprocess operations.
Use `execution_context.raise_if_cancelled()` before side effects and between
blocking operations, set each client request timeout from
`execution_context.remaining_seconds`, and pass its idempotency key to
side-effecting services.
There are at most eight in-flight calls per `RoundWorkflow` by default; set
`max_in_flight_calls` to change that cap. Each attempt receives a stable
idempotency key (`autosoc:<round_id>:<state>`) so external side effects can
deduplicate an ambiguous completion.

## Audit and artifacts

The workflow records `round_opened`, component start/completion/failure, and
`round_closed` events. Events link to input/output artifact references,
attempts, state transitions, validation results, execution references,
component output, errors, and Judge decisions. Contract payloads remain in
the contract artifact store. Exact-payload retries reuse existing artifact
references; the round record only treats artifacts attached to its transition
history as accepted. Newly inserted artifacts are deleted when a later bundle
save or known state transition fails. Mongo writes across contract collections
and the round record are not transactional, so ambiguous network failures can
still leave an unreferenced document.

Mongo audit writes use the shared repository's `audit_record` mapping and
published shared schema. The Orchestrator also checks strict JSON values and
required event identifiers before persistence.

For workflows using Mongo stores and `MongoAuditRecordStore`, the
component-success transition and its `component_call_completed` event are
committed in one database transaction on a transaction-capable Mongo deployment
(replica set or sharded cluster). Standalone Mongo remains supported with
separate writes, where a failure between the writes can leave them out of sync.

## Integration gaps

The Orchestrator Judge input now follows the supplied Judge-input schema and
the bundle shape consumed by the deterministic Judge validator. The schema is
maintained in the Orchestrator's local contracts; publish the same schema
under `00_shared_contracts` before using the Judge's default contract lookup,
which reads schemas from that shared directory.

Blue's input supports Sigma and SPL. The workflow maps the current
`round_request` language `splunk_spl` to Blue's `spl` format and can also
accept a trusted, identity- and version-matched alternate representation.
Blue edit constraints are supplied by the Platform each time a Blue attempt is
prepared and are not frozen or versioned in the request. A retry can therefore
receive different constraints; see the output adapter README for the impact
and options to make the policy stable across a round.

The Platform service must be implemented by the application composition and
provide approved-search authorization. The current end-to-end and Mongo
reload tests use mocks; they do not verify real Blue or Judge compatibility.
See [`../interfaces/outputs/README.md`](../interfaces/outputs/README.md) for
input details.
