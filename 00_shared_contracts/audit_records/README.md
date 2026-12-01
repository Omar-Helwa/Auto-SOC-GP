# Audit record

The audit record is the shared event format for the AutoSOC round history. The
Orchestrator writes these immutable events as it accepts a round request,
prepares and invokes components, accepts or rejects outputs, and closes a
round. Operations, investigation, and governance tools can consume the same
format without depending on Orchestrator-specific Python models or database
documents.

This is shared because the record crosses the Orchestrator's write boundary:
the Orchestrator produces it, while audit storage and any authorized event
readers need a stable, versioned contract. It is an auxiliary record, not a
component handoff message. Contract payloads remain in their own collections;
the audit event links to them with artifact references and may include the
exact input snapshot, validation result, decision, error, and diagnostic
output relevant to that event.

## Contract

- Contract name: `audit_record` (stored in MongoDB's `audit_records` collection)
- Schema: [`audit_records.schema.json`](audit_records.schema.json)
- Schema ID: `autosoc://contracts/audit_record/0.2.0`
- Version field: `audit_record_version`
- Examples: [`valid_audit_records.json`](examples/valid_audit_records.json) and
  [`invalid_audit_records.json`](examples/invalid_audit_records.json)

`audit_id` uniquely identifies an event. `task_id` and `round_id` associate it
with the round. `event_type` identifies the lifecycle or component-call event,
and `occurred_at` is its UTC timestamp. Optional fields carry correlation,
attempt and transition positions, contract versions, artifact references,
payload snapshots, execution references, decisions, validation, errors, and
details. The schema rejects undeclared top-level fields so additions require a
contract revision.

The event contract permits `raw_output` and `input_payload` because they support
investigation and replay. Producers and storage operators must apply the
system's data classification, redaction, size, access, and retention policies
before using real or sensitive data.

The Orchestrator currently emits audit record version `0.2.0`. The shared
repository maps the singular contract name `audit_record` to the plural
collection name `audit_records` and validates documents against this schema.
