# Orchestrator

The Orchestrator opens and manages one detection-improvement round. It freezes
the accepted `round_request`, coordinates the Red, Platform, Blue, and Judge
steps through `RoundWorkflow`, validates each contract boundary, stores
artifacts by reference, and closes the round as completed, failed, or
inconclusive. It does not calculate the Judge's decision.

The Python workflow is implemented, and a mock-only full-round runner is
available. Production use still needs real services to be supplied through the
`WorkflowServices` interface; this folder does not contain a production
composition for the component clients.

## Requirements and commands

- Python 3.10 or newer
- Install dependencies with `python -m pip install -r requirements.txt`.
- Run commands from this `01_orchestrator` directory.

Run the complete Orchestrator test suite:

```powershell
python -m unittest discover -s dev/tests -v
```

The suite exercises in-memory and Mongo persistence, contract checks, mock
round outcomes, and a fresh-workflow reload. Mongo integration tests are
skipped when no MongoDB server is reachable. The successful end-to-end round
uses mocks; it does not prove compatibility with the real Blue or Judge
interfaces.

Run a mock round in memory:

```powershell
python -m dev.sandbox.run_mock_round --scenario pass
```

See [`dev/sandbox/README.md`](dev/sandbox/README.md) for all scenarios and Mongo
options.

## Package layout

- [`round_management/`](round_management/): frozen request model, round state
  machine, attempt/retry policy, and in-memory, JSON-file, and Mongo stores.
- [`interfaces/`](interfaces/): input/output builders, contract validation,
  artifact storage adapters, and cross-contract evidence checks.
- [`workflow/`](workflow/): service protocols, workflow runner, and production
  Mongo composition helper.
- [`audit_records/`](audit_records/): immutable event model and Mongo/in-memory
  audit stores.
- [`feedback_store/`](feedback_store/): query facade for shared feedback
  records and the artifacts they reference; it does not duplicate records.
- [`dev/`](dev/): fixed fixtures, mock services, tests, and sandbox runner.

## Round lifecycle

```text
CREATED -> RED_PROPOSED -> TELEMETRY_COLLECTED -> EVIDENCE_VERIFIED
        -> BLUE_PROPOSED -> CANDIDATE_EXECUTED -> JUDGED
        -> COMPLETED (PASS or REJECT)
```

Any nonterminal state can instead end as `FAILED` or `INCONCLUSIVE`. The
Orchestrator requires each forward step in order. `INCONCLUSIVE` from the
Judge is a valid Judge outcome; missing required evidence can also cause the
Orchestrator to close a round as inconclusive before calling the Judge.

`task_id` is also the round ID. The frozen request contains detection, benign
constraints, dataset identity, Judge criteria, pinned versions, optional
permitted evidence references, and attempt/step-time limits. The schemas in
`00_shared_contracts/` define the canonical message shapes where published.

## Workflow and storage

`create_mongo_workflow(repository, services)` initializes repository
collections and round indexes, then wires Mongo-backed round, contract
artifact, and audit stores to that repository. Use this factory for durable
production persistence. `create_workflow(...,
allow_non_mongo_stores=True)` is intended for tests and development.

The `services` argument must provide `red.run`, `blue.run`, `judge.run`, and
the Platform methods listed in [`workflow/services.py`](workflow/services.py).
The workflow stores the accepted `round_request`, component contract outputs,
feedback record, audit events, and references to those records. `RoundManager`
is authoritative for the round's state and transition history.

The workflow retries classified retryable failures up to the frozen per-step
limit. Calls receive a deadline, cancellation signal, and stable idempotency
key; late results are discarded and a timed-out round is closed as
nonretryable. Python cannot forcibly stop a synchronous service call that
ignores cancellation, so injected services must enforce the deadline in their
own network and subprocess operations. See the workflow README for details.

## Current production gaps

- **Real service composition (item 4):** production Red, Blue, Judge, and
  Platform clients are not bound in this folder. An application composition
  must inject them and provide Platform's approved-search authorization.
- **Service cancellation:** the workflow signals cancellation at timeout, but
  injected services must honor it to stop their own blocked operations.
- **Restart recovery:** a process restart with an unexpired attempt blocks
  duplicate dispatch; after its deadline the round is closed as timed out.
  External completion is still unknown, so recovery deliberately does not
  replay that operation.
- **Partial writes:** artifacts written before a known bundle-save or state-
  transition failure are deleted before retry. There is no cross-collection
  Mongo transaction; a network failure with an ambiguous insert/commit result
  can still leave an unreferenced document.
- **Audit store selection (item 9):** `create_mongo_workflow()` selects Mongo
  audit storage. A caller that builds Mongo stores through the lower-level
  `create_workflow()` must explicitly supply a Mongo audit writer or audit
  events remain in memory.
- **Audit data handling:** exact inputs and optional raw component outputs may
  be embedded in audit events. Production redaction, size, access, and
  retention policies are not configured here.
- **Mongo transaction support:** with `MongoAuditRecordStore`, successful
  component state transitions and their completion event commit together on
  replica-set or sharded Mongo deployments. Standalone Mongo remains supported
  with separate writes; there the two records can still diverge if a write
  fails between them.
- **Real-component integration tests (item 11):** full-round tests use mock
  services. Blue's Sigma handoff and the Judge's real input/output round trip
  are not covered by an integration test.
- **Judge input schema location:** the Orchestrator now validates and emits the
  supplied Judge-input shape. The Judge's default schema lookup reads from
  `00_shared_contracts`, so publish the same schema there before integration.
- **Blue input:** Blue accepts Sigma and SPL; the Orchestrator maps the current
  `splunk_spl` request language to Blue's `spl` format and accepts a trusted,
  identity/version-matched alternate representation. The edit-constraint
  policy is still not versioned in the frozen round request.

The detailed interface limitations are in
[`workflow/README.md`](workflow/README.md) and
[`interfaces/outputs/README.md`](interfaces/outputs/README.md).

## Integrity and feedback

`RoundManager.verify_integrity(round_id)` checks the persisted request
fingerprint, state history, timestamps, attempts, artifacts, and terminal
outcome. It detects inconsistent records; it is not a protection against
deliberate database edits.

After a Judge result is accepted, the workflow persists a shared
`feedback_record` before closing the round. `workflow.outputs.feedback_store`
can retrieve that record and resolve its linked artifacts. Its
`retrieval_eligible` hint is true only for a `PASS`; automatic feedback-memory
selection and prompt updates are not implemented.
