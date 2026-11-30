# Temporary Orchestrator interface schemas

Published schemas in `00_shared_contracts/` and component interface folders
are authoritative. A local schema is used only when the Orchestrator needs a
boundary schema and no shared one exists.

| Local schema | Why it is temporary | Replace/remove when |
|---|---|---|
| `telemetry_evidence.schema.json` | The shared telemetry folder defines `evidence_reference` and `reviewed_label_set`, but not the full evidence envelope currently stored by the Orchestrator. Mongo currently uses this local schema as a fallback too. | A complete shared `telemetry_evidence` schema is published and the repository/Orchestrator use it. |
| `judge_input.schema.json` | Local validation copy of the supplied `autosoc://contracts/judge_input/0.1.0` schema. The deterministic Judge's default schema lookup reads from `00_shared_contracts`. | Publish the same schema under `00_shared_contracts/judge_input/` and have both components load that shared copy. |

The `judge_result` and `feedback_record` messages use the published shared
schemas directly. Blue's evidence view is an internal projection, not a
separate contract; the completed Blue input is validated against Blue's
published schema.

The Judge input builder and the local schema now use the supplied contract's
`judge_input_id`, match-set, reviewed-label, criteria, and version fields. The
Judge's default lookup still requires the schema to be published in the shared
contracts directory.

Keep this local Judge-input schema byte-for-byte aligned in meaning with the
supplied shared-contract definition. Once the schema is published under
`00_shared_contracts`, remove this local copy and let `InterfaceValidator`
load the canonical contract.
