# Blue role (`03_blue_role`)

Blue is the defender in AutoSOC. Given a detection rule (Sigma, or a plain Splunk search), the benign events it wrongly
alerts on (**false positives**) and the attack events it must keep catching (**must-detect**),
Blue proposes a **small edit** to the rule: an exclusion, or a narrower selection.

Blue only proposes. It never runs an attack, never judges its own work, and cannot change the
judge's criteria. The platform compiles and runs the edit, and the deterministic judge decides.

This folder is a standalone Python package, `autosoc_blue`. It imports nothing from other AutoSOC
folders, so it works inside the project (through an adapter) and outside it (Python, CLI, HTTP).

## How it works

```
blue_input --> validate --> context --> Proposer --> normalise --> PRE-FLIGHT --> blue_proposal
                                          ^                          |
                                          |   rejected: retry once   |
                                          +-- with the reasons ------+
                                          after the retry: deterministic fallback
```

Pre-flight applies the edits to the Sigma rule and checks them with a small local matcher:

- every false positive is no longer matched;
- every must-detect event is still matched;
- no exclusion relies only on attacker-controllable fields (for example `CommandLine`);
- the edit count is within `max_edits`; only allowed operations and fields; no wildcards.

If nothing passes, Blue returns an `error_response` (`missing_information`): the evidence does not
separate the false positives from the attacks. The judge stays the authority; pre-flight only avoids
wasting a Splunk run on an edit that is obviously wrong.

## Architecture (hexagonal)

```
autosoc_blue/
  core/        BlueEngine, context, normalise, pre-flight, feedback. Depends only on ports.py.
  ports.py     ModelGateway, EvidenceSource, FeedbackSource, RuleValidator, Proposer (interfaces)
  adapters/
    deterministic.py   baseline proposer, no AI, always the same answer
    llm.py             LLM proposer: versioned prompt, JSON-only answer, max_attempts on invalid output
    validators.py      RuleValidator backed by the local Sigma matcher
    evidence.py        EvidenceSource: none / in-memory
    gateways/          mock (tests, demo), plus legacy standalone provider adapters
  prompts/     blue_system / blue_task, versions 0.1.0 and 0.2.0 + registry (package data, versioned)
  contracts/   JSON Schemas shipped with the package (copies of the shared contracts)
  schemas/     typed models + validation;  rule_edits/  apply edits + local Sigma matcher
  role.py      BlueRole.run(blue_input) -> dict   (what the orchestrator calls)
  cli.py, api.py, factory.py
```

`schemas/` and `rule_edits/` at the top of this folder are thin aliases of the package modules, so old
imports keep working.

**Deterministic proposer.** Builds an `add_exclusion` from the false positive's own `observed_fields`
(`equals` conditions) on allowed fields that the attacker does not control. It picks the smallest
set of conditions that makes every must-detect event fail at least one condition, then adds one more
safe condition to keep the exclusion narrow (for example `User` AND `ParentImage`). Attacker-controllable
fields are used only as extra conditions, never alone. If exclusions cannot work it tries
`narrow_selection` with values that all attack events share. Several false positives that use the same
fields are merged into one edit when that stays safe.

**LLM proposer.** Sends the system and task prompts to a `ModelGateway`, expects one JSON object, and
treats everything in the events as data. The answer goes through the same pre-flight as everything else.

## Install

```bash
pip install -e 03_blue_role                    # core: jsonschema + PyYAML
pip install -e "03_blue_role[http]"            # + FastAPI / uvicorn
pip install -e "03_blue_role[anthropic]"       # + anthropic SDK   (or [openai])
pip install -e "03_blue_role[dev]"             # + pytest, httpx, FastAPI
```

Python 3.11 or newer (the team uses 3.12).

## Run

**Python API**

```python
from autosoc_blue import BlueRole, build_engine

role = BlueRole()                       # deterministic proposer, no AI
proposal = role.run(blue_input)         # blue_proposal, or an error_response dict

engine = build_engine("mock")           # or "anthropic" / "openai"
result = engine.propose_with_trace(blue_input)
result.proposal, result.trace()         # trace = every attempt and why it was rejected
```

**CLI**

```bash
python -m autosoc_blue propose --input 03_blue_role/dev/fixtures/inputs/single_fp.json
python -m autosoc_blue propose --input blue_input.json --provider mock --out proposal.json --trace
python -m autosoc_blue validate --input proposal.json          # blue_input or blue_proposal
```

Exit codes: 0 ok, 1 no proposal (an `error_response` is printed), 2 configuration error.

**HTTP**

```bash
python -m autosoc_blue serve --port 8080       # needs the [http] extra
curl -X POST localhost:8080/propose -H 'content-type: application/json' \
     --data-binary @03_blue_role/dev/fixtures/inputs/single_fp.json
curl localhost:8080/health
```

`POST /propose` returns the proposal (200) or an `error_response` (422). `?trace=true` adds the attempts.

**Docker**

```bash
docker build -t autosoc-blue 03_blue_role
docker run -p 8080:8080 autosoc-blue
```

## SPL support

Sigma stays the internal model. SPL (a plain Splunk search) is accepted and produced **at the edges**:
`detection.rule_format = "spl"` with `rule_text` = the search. Blue converts it to the same internal
rule (selections + condition), so pre-flight, the deterministic proposer and the LLM proposer work unchanged.
The proposal's `edits` stay structured (`field` / `modifier` / `values`); the edited rule can be rendered
as a ready-to-run search **beside** the contract object (the `blue_proposal` contract is not changed).

```
index=winlogs (Image="*\powershell.exe" OR Image="*\pwsh.exe") (CommandLine="* -enc *" OR CommandLine="* -EncodedCommand *")
```
becomes, after an `add_exclusion`:
```
index=winlogs (Image="*\powershell.exe" OR Image="*\pwsh.exe") (CommandLine="* -enc *" OR CommandLine="* -EncodedCommand *") NOT (User="CORP\svc_inventory" AND ParentImage="C:\Windows\System32\svchost.exe")
```

```bash
python -m autosoc_blue propose --input spl_input.json --out proposal.json --render spl   # also writes proposal.edited.spl
python -m autosoc_blue propose --input spl_input.json --render spl --rule-out edited.spl
python -m autosoc_blue convert --from sigma --to spl rule.yml [--index winlogs]
python -m autosoc_blue convert --from spl --to sigma search.spl
curl -X POST 'localhost:8080/propose?render=spl' ...     # {"blue_proposal": ..., "edited_rule": {"format","text"}}
curl -X POST localhost:8080/convert -d '{"from":"sigma","to":"spl","rule_text":"..."}'
```
Python: `engine.propose(blue_input, render="spl")` returns `{"blue_proposal", "edited_rule"}`;
`BlueRole.run()` still returns only the contract object (`role.last_edited_rule` holds the rendered rule).

**Supported SPL**: `index=` / `sourcetype=` / `source=` / `earliest=` / `latest=` (kept as scope, not as detection
logic); `field=value`, quoted values, `*` wildcards (become `contains` / `startswith` / `endswith` / `equals`);
`!=`, `NOT`, `AND` (also implicit), `OR`, parentheses, `field IN (a, b, c)`; Splunk precedence (NOT, then OR,
then AND); field names case-sensitive, values case-insensitive; `\` and `\"` escapes in values (single
backslashes in Windows paths are tolerated); an optional leading `search`; a trailing `| table ...` or
`| fields ...` (ignored).

**Refused, with a plain explanation** (an `error_response`, category `validation`): any other pipe command
(`eval`, `rex`, `regex`, `stats`, `lookup`, `where`, ...), subsearches `[...]`, macros `` `x` ``, `TERM()`, `CASE()`,
comparisons (`<`, `>`), free-text terms, lowercase `and/or/not`, escaped `\*`, `?` in values, scope terms inside
OR/NOT, a search with no detection condition.

Limits: `field!=v` is treated as `NOT field=v` (Splunk's `!=` also requires the field to exist). Sigma
modifiers beyond `contains/startswith/endswith/all` (`re`, `cidr`, ...), null checks and aggregation have no
SPL rendering and are refused. Sigma -> SPL carries no index unless `--index` is given. The rendered search is
canonical (re-rendered, not the original text), so spacing and parenthesisation can differ from the input.

**Edited rule inside the proposal.** `blue_proposal` (0.1.0) has an optional `edited_rule: {format, text}` field.
`BlueRole(embed_edited_rule=True)` or `BLUE_EMBED_EDITED_RULE=1` fills it, in the input rule's own format
(ready-to-run SPL for an SPL input). It is off by default so a consumer still holding an older copy of the
schema is not affected; the platform still compiles and runs the edits itself.

## Versioned prompts (blue-system@0.2.0)

Blue's prompts are `blue_system.v<version>.md` and `blue_task.v<version>.md`, loaded by version through
`prompts/registry.py`, exactly like Red's `red-system@...`. Existing versions are never edited: a change is a new
version and new files.

| Version | What it is |
|---|---|
| `blue-system@0.1.0` | first prompt, unchanged |
| `blue-system@0.2.0` | adds a `<judge_feedback>` block (verdicts of earlier rounds) and rule 9: never repeat an edit the judge measured as bad |

The version comes from `blue_input.prompt_version` (the orchestrator pins it from `round_request.versions.blue_prompt`;
the assembled runner pins the adapter's `BLUE_PROMPT_VERSION = "blue-system@0.2.0"`). An unknown version falls back to the latest.
**The version a model really used is written into `blue_proposal.prompt_version`**, into each attempt of the trace and
into `trace()["prompt_version"]`. When no model ran (deterministic proposer or fallback) the input's label is echoed.

## Feedback loop

Blue learns from what the deterministic judge said about its earlier edits for the same detection.

```
feedback_record (embeds judge_result) + that round's blue_proposal
        -> parse_round_feedback()          pure, in core/feedback.py
        -> build_feedback_context()        newest rounds for the prompt, index of edits to avoid
        -> prompt (0.2.0) + pre-flight + deterministic proposer
```

- **Forbidden edits.** An edit is not proposed again when its round was `REJECT` (lost attack detections, new benign
  matches, or a failed gate), or when it left false positives matching without removing any (`false_positives_reduced <= 0`).
  `INCONCLUSIVE` rounds are summarised in the prompt but nothing is forbidden (the edit was never measured). The
  comparison ignores the order of conditions/values and letter case. Pre-flight reports a repeat as
  `repeats_failed_edit` with the round id and the reason; the deterministic proposer picks the next safest exclusion
  (and returns no proposal rather than a repeat when none is left). The index covers every round given; only the prompt
  text is limited to the newest 5.
- **Summary in the prompt.** Each earlier round becomes one line: round id, verdict, edits tried, the judge's reasons,
  attack retention. It is wrapped in `<judge_feedback>` and treated as data.
- **Where the rounds come from.** Explicitly (`engine.propose_with_trace(blue_input, feedback=[...])`, `BlueRole.run(blue_input,
  feedback=[...])`; items are `{"feedback_record": ..., "blue_proposal": ...}` or a `FeedbackContext`), or from an optional
  `FeedbackSource` port given to `BlueEngine(feedback_source=...)`. A source that fails never breaks a round (a note is kept).
- **No contract change.** `blue_input.prior_blue_edits` (platform-owned) still works and is shown as before.
  `FeedbackContext.prior_blue_edits()` produces that shape from the same rounds if the platform wants to fill it.
- **Trace.** `result.trace()["feedback_rounds"]` and `BlueRole.last_trace` list the rounds used.

The functions in `core/feedback.py` are pure (no I/O, no clock, no model): `edit_fingerprint`, `parse_round_feedback`,
`build_feedback_context`, `feedback_context_from_bundles`, `prior_blue_edit_entry`. They are unit-tested in
`dev/tests/test_feedback.py` and `test_feedback_engine.py`.

## Invalid model output: max_attempts

`LLMProposer(gateway, max_attempts=N)` (default 1; the integrated hosted run uses 3, like Red) asks again when the
answer is not JSON, has no edits, or is not a valid `blue_proposal` (checked against the contract schema). The new ask
carries what was wrong. Gateway timeouts and outages are never retried (the caller owns that). Pre-flight rejections are
retried by the engine as before (one more try with the reasons), then the deterministic fallback runs. Standalone,
`BLUE_MODEL_MAX_ATTEMPTS` or `build_engine(model_attempts=N)` sets it.

## Hosted model in an integrated run

The integrated project uses the Platform-owned model gateway, injected by
`99_integration/adapters/blue_service.py`. Set `AUTOSOC_MODEL_PROVIDER=xai`
with `XAI_API_KEY` for xAI Grok, or `AUTOSOC_MODEL_PROVIDER=groq` with
`GROQ_API_KEY` or `GROQ_KEY` for Groq-hosted models, as described in
[`05_platform_integrations/README.md`](../05_platform_integrations/README.md),
then run the assembled integration command. Blue itself still supports its
offline deterministic and mock modes for standalone development.

The adapter honours the same telemetry policy as the runner: a hosted provider (`xai`, `grok`, `groq`) sends the
projected fields of Splunk-measured events to that provider, so `build_blue_service` / `build_blue_workflow_service`
refuse to build one unless the caller passes `hosted_telemetry_confirmed=True`. The runner passes it only after its own
check (public-dataset-only set plus `--allow-public-telemetry-to-hosted-model`; lab telemetry is refused). A gateway
injected by the caller (tests) is not treated as hosted.

Legacy direct-provider configuration is retained for standalone compatibility:

| Variable | Meaning |
|---|---|
| `BLUE_MODEL_PROVIDER` | `none` (default, deterministic only), `mock`, `anthropic`, `openai` |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | key for the chosen provider |
| `BLUE_MODEL_ID` | model id. Default `claude-sonnet-5-5` (Anthropic) or `gpt-4.1` (OpenAI) |
| `BLUE_MODEL_TIMEOUT` | seconds, default 60 |
| `BLUE_ALLOW_PARTIAL` | `1` accepts a proposal that removes only some false positives |
| `BLUE_MOCK_MODE` | for the mock: `normal`, `bad_then_good`, `always_bad`, `malformed`, `timeout`, ... |

```bash
export BLUE_MODEL_PROVIDER=anthropic ANTHROPIC_API_KEY=...
python -m autosoc_blue propose --input blue_input.json --trace
```

If the model is down, times out, answers badly twice, or its edit fails pre-flight twice, Blue falls
back to the deterministic proposer. A missing key is a clear configuration error (exit 2), not a silent fallback.

## How it plugs into AutoSOC

- The orchestrator calls `BlueRole().run(blue_input)`. Same signature as its `MockBlueRole`;
  `task_id`, `prompt_version` and `detection_under_test` are copied from the input.
- `99_integration/adapters/blue_service.py` wraps Blue as a controller Service (same shape as
  `red_service.py`) and builds a full `blue_input` for the round, because the controller's default blue
  step only passes `task_id`.
- `build_blue_workflow_service(...)` is Blue as an orchestrator `BlueService` (`run(blue_input, *, execution_context)`).
  It returns a `WorkflowStepOutput`, so the audit record of the Blue step carries the model id and a `raw_output` with the
  proposal and Blue's provenance: prompt version used, proposer, earlier rounds whose feedback was used, every attempt
  with its status and reasons. The raw model text is not stored. `build_blue_service` (the `Service.handle` shape) is
  unchanged.
- Step deadline: Blue stops before any work if the step is already cancelled or expired, and a `DeadlineGateway` checks the
  deadline before every model call (first ask and each retry). After the deadline Blue answers from its deterministic
  fallback with no further I/O; the orchestrator discards a late result as before.
- `RepositoryFeedbackSource(repo)` reads earlier `feedback_record`s of the same detection (and their `blue_proposal`) from the
  shared `MongoRepository`, read-only. The assembled runner wires it in.
- Edits use the operations and condition shapes of the `blue_proposal` contract, so the platform's rule
  compiler can turn them into a candidate rule.
- Demo of a full round with the real Red and the real Blue, stored in MongoDB:

```bash
docker run -d --name autosoc-mongo -p 27017:27017 mongo:7
python 99_integration/assembled_runs/run_with_real_red_and_blue.py [--provider mock]
```

The assembled runner uses the real Platform adapter: approved Splunk searches
over a frozen, human-reviewed evaluation set. It fails closed when labels are
unreviewed. See `99_integration/assembled_runs/README.md`.

## Tests

```bash
cd 03_blue_role && python -m pytest          # pre-existing contract tests + the new ones
```

New in this milestone (no network, the gateway and the repository are fakes): `test_feedback.py` (pure functions),
`test_feedback_engine.py` (engine, pre-flight, deterministic detour, source), `test_prompts.py` (versions, recorded
version), `test_llm_retry.py` (`max_attempts`), `test_integration_feedback.py` (adapter: deadline, hosted policy, audit
provenance, repository source). Without `pymongo` installed the adapter tests register a stand-in module for the
import of `shared_services`; `test_integration_adapter.py::test_service_returns_a_blue_proposal` needs the real
`pymongo` (see `shared_services/requirements.txt`).

Fixtures: `dev/fixtures/inputs/` (single false positive, two false positives, narrow only,
needs an attacker-controllable field, inseparable evidence).

## Not done / limits

- No retrieval or RAG; reference rules are not used (`reference_rules` is left out).
- The local matcher supports a subset of Sigma (see `rule_edits/sigma_match.py`); anything else is
  reported as "unverifiable", never as a pass.
- The deterministic proposer builds exact `equals` conditions: safe, but it only removes the false
  positives it has seen. Generalising is the job of a model, and of the judge's measurements.
- `autosoc_blue/contracts/` holds copies of the shared schemas; a test fails if they drift from the originals.
