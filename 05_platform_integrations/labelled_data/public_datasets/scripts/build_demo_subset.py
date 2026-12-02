"""Build a compact, unreviewed evaluation subset for one or more detections.

Default (no --detection-id): the LSASS remote-thread demo. Attack events are
those matching the rule's initial search, and all benign events are kept.

With --detection-id: attack events are the events from that detection's own
Security Content test files (index.json "attack_test_files") plus every other
attack event from the same log sources, so the rule has more real detections
to keep (--test-files-only keeps just the test files). Benign events are those
from the same log sources, or every benign event with --all-benign. This keeps
a per-detection set under the Splunk result cap without truncating it.

--detection-id can be repeated. The set then holds the union of the events
selected for each detection and lists every one of them, so rules that read
the same log share one frozen evaluation set. Choose the rule for a round with
the assembled runner's --detection-id.

Labels keep their review status. The subset is not judge-ready until a human
reviews it with review_labels.py.

    python build_demo_subset.py --source-eval-set evalset-ps-v2 --eval-set-id evalset-ps-v2-getdc \\
        --detection-id 676b600a-a94d-4951-b346-11329431e6c1
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

from paths import CONTRACTS, prepared_dir


SOURCE_EVAL_SET = "evalset-multi-v1"
DETECTION_ID = "67d4dbef-9564-4699-8da8-03a151529edc"
RULE_SOURCES = {
    "WinEventLog:Microsoft-Windows-Sysmon/Operational",
    "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
}
SPLUNK_RESULT_CAP = 1000


def _checksum(event_ids: set[str]) -> str:
    return hashlib.sha256("\n".join(sorted(event_ids)).encode("utf-8")).hexdigest()


def _matches_rule_head(event: dict[str, Any]) -> bool:
    fields = event.get("fields")
    if not isinstance(fields, dict):
        return False
    target_image = fields.get("TargetImage")
    return (
        event.get("source") in RULE_SOURCES
        and str(fields.get("EventID", "")) == "8"
        and isinstance(target_image, str)
        and target_image.casefold().endswith("\\lsass.exe")
    )


def _file_of(label: dict[str, Any]) -> str:
    """File name from a label's provenance_ref ("<file>@sha256:<hash>")."""
    return str(label.get("provenance_ref", "")).split("@sha256:", 1)[0]


def _selectors(
    index_entry: dict[str, Any],
    label_by_id: dict[str, dict[str, Any]],
    detection_id: str | None,
    all_benign: bool,
    test_files_only: bool = False,
) -> tuple[Callable[[dict], bool], Callable[[dict], bool], dict[str, Any]]:
    """Return (wanted_attack, wanted_benign, selection description)."""
    if detection_id is None:
        return (
            _matches_rule_head,
            lambda event: True,
            {"attack_events": "initial search matches", "benign_events": "all available"},
        )

    test_files = index_entry.get("attack_test_files")
    if not test_files:
        raise ValueError(
            "index.json has no attack_test_files for this detection; run "
            "download_attack_data.py --tests-for-eval-set and prepare_rules.py first"
        )
    wanted_files = {(item["scenario_id"], item["file"]) for item in test_files}
    rule_sources = {item["source"] for item in test_files if item.get("source")}

    def wanted_attack(event: dict[str, Any]) -> bool:
        label = label_by_id.get(event["event_id"], {})
        if (label.get("scenario_id"), _file_of(label)) in wanted_files:
            return True
        return not test_files_only and bool(rule_sources) and event.get("source") in rule_sources

    def wanted_benign(event: dict[str, Any]) -> bool:
        return all_benign or not rule_sources or event.get("source") in rule_sources

    selection = {
        "attack_events": (
            "events from the detection's own test files" if test_files_only or not rule_sources
            else f"the detection's own test files plus all attack events from {sorted(rule_sources)}"
        ),
        "attack_test_files": sorted(f"{scenario}/{name}" for scenario, name in wanted_files),
        "benign_events": (
            "all available" if all_benign or not rule_sources
            else f"benign events from the rule's log sources: {sorted(rule_sources)}"
        ),
    }
    return wanted_attack, wanted_benign, selection


def build_demo_subset(
    source_eval_set: str = SOURCE_EVAL_SET,
    output_eval_set: str = "evalset-demo-lsass-v1",
    detection_id: str | list[str] | None = None,
    all_benign: bool = False,
    test_files_only: bool = False,
) -> Path:
    source_dir = prepared_dir(source_eval_set)
    output_dir = prepared_dir(output_eval_set)
    if source_dir == output_dir:
        raise ValueError("the demo set must not overwrite its source evaluation set")
    if output_dir.exists():
        raise FileExistsError(f"refusing to overwrite existing prepared set: {output_dir}")

    if isinstance(detection_id, str):
        detection_ids: list[str | None] = [detection_id]
    elif detection_id:
        detection_ids = list(dict.fromkeys(detection_id))
    else:
        detection_ids = [None]
    detection_index = json.loads(
        (source_dir / "detections" / "index.json").read_text(encoding="utf-8")
    )
    label_path = source_dir / "labels" / "reviewed_label_set.json"
    label_set = json.loads(label_path.read_text(encoding="utf-8"))
    label_by_id = {label["event_id"]: label for label in label_set["labels"]}

    chosen: list[dict[str, Any]] = []
    for one_id in detection_ids:
        selected_detection = one_id or DETECTION_ID
        source_detection = source_dir / "detections" / f"{selected_detection}.json"
        matching_index = [
            item for item in detection_index if item.get("detection_id") == selected_detection
        ]
        if not source_detection.exists() or len(matching_index) != 1:
            raise ValueError(f"detection {selected_detection} is missing or ambiguous")
        attack_sel, benign_sel, selection = _selectors(
            matching_index[0], label_by_id, one_id, all_benign, test_files_only
        )
        chosen.append({
            "index": matching_index[0],
            "file": source_detection,
            "detection": json.loads(source_detection.read_text(encoding="utf-8")),
            "attack": attack_sel,
            "benign": benign_sel,
            "selection": selection,
        })

    def wanted_attack(event: dict[str, Any]) -> bool:
        return any(item["attack"](event) for item in chosen)

    def wanted_benign(event: dict[str, Any]) -> bool:
        return any(item["benign"](event) for item in chosen)

    events_path = source_dir / "events" / "events.jsonl"
    selected_events: list[dict[str, Any]] = []
    with events_path.open(encoding="utf-8") as source:
        for line in source:
            event = json.loads(line)
            if (event.get("index") == "autosoc_benign" and wanted_benign(event)) or (
                event.get("index") == "autosoc_attack" and wanted_attack(event)
            ):
                selected_events.append(event)

    selected_ids = {event["event_id"] for event in selected_events}
    if len(selected_ids) != len(selected_events):
        raise ValueError("source evaluation set contains duplicate selected event IDs")
    if not any(event.get("index") == "autosoc_attack" for event in selected_events):
        raise ValueError("no attack events were selected for this detection")
    if not any(event.get("index") == "autosoc_benign" for event in selected_events):
        raise ValueError("no benign events were selected for this detection")

    labels = [
        label for label in label_set["labels"] if label["event_id"] in selected_ids
    ]
    label_ids = {label["event_id"] for label in labels}
    if label_ids != selected_ids:
        raise ValueError("selected events and source labels do not have identical coverage")
    label_set["label_set_id"] = f"labels-{output_eval_set}"
    label_set["dataset"]["evaluation_set_id"] = output_eval_set
    label_set["dataset"]["evaluation_set_checksum"] = _checksum(selected_ids)
    label_set["coverage"] = {
        "total_events": len(labels),
        "complete": bool(labels)
        and all(label["review"]["status"] == "reviewed" for label in labels),
    }
    label_set["labels"] = labels

    source_hec_path = source_dir / "events" / "splunk_hec.jsonl"
    selected_hec: list[str] = []
    with source_hec_path.open(encoding="utf-8") as source:
        for line in source:
            payload = json.loads(line)
            event_id = payload.get("fields", {}).get("event_id")
            if event_id in selected_ids:
                payload["fields"]["autosoc_eval_set"] = output_eval_set
                selected_hec.append(json.dumps(payload, ensure_ascii=False))
    if {
        json.loads(line)["fields"]["event_id"] for line in selected_hec
    } != selected_ids:
        raise ValueError("selected HEC events do not match the normalized event IDs")

    output_dir.mkdir(parents=True)
    (output_dir / "events").mkdir()
    (output_dir / "labels").mkdir()
    (output_dir / "detections").mkdir()
    (output_dir / "events" / "events.jsonl").write_text(
        "".join(json.dumps(event, ensure_ascii=False) + "\n" for event in selected_events),
        encoding="utf-8",
    )
    (output_dir / "events" / "splunk_hec.jsonl").write_text(
        "".join(line + "\n" for line in selected_hec), encoding="utf-8"
    )
    (output_dir / "labels" / "reviewed_label_set.json").write_text(
        json.dumps(label_set, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    for item in chosen:
        (output_dir / "detections" / item["file"].name).write_text(
            item["file"].read_text(encoding="utf-8"), encoding="utf-8"
        )
    (output_dir / "detections" / "index.json").write_text(
        json.dumps([item["index"] for item in chosen], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    attack_count = sum(event["index"] == "autosoc_attack" for event in selected_events)
    benign_count = sum(event["index"] == "autosoc_benign" for event in selected_events)
    manifest = {
        "evaluation_set_id": output_eval_set,
        "source_evaluation_set_id": source_eval_set,
        "evaluation_set_checksum": label_set["dataset"]["evaluation_set_checksum"],
        "selection": [
            {
                "detection_id": item["index"]["detection_id"],
                "name": item["index"].get("name"),
                "rule_version": item["detection"].get("rule_version"),
                **item["selection"],
            }
            for item in chosen
        ],
        "counts": {"attack": attack_count, "benign": benign_count},
        "labels_reviewed": label_set["coverage"]["complete"],
    }
    (output_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return output_dir


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--source-eval-set", default=SOURCE_EVAL_SET)
    parser.add_argument("--eval-set-id", default=None)
    parser.add_argument("--detection-id", action="append", default=None,
                        help="build the subset for this detection from its own test files "
                             "(repeat for several detections sharing one set)")
    parser.add_argument("--all-benign", action="store_true",
                        help="keep every benign event, not only those from the rule's log sources")
    parser.add_argument("--test-files-only", action="store_true",
                        help="attack events only from the detection's own test files")
    args = parser.parse_args()
    if args.detection_id and not args.eval_set_id:
        parser.error("--eval-set-id is required with --detection-id")
    output_dir = build_demo_subset(
        args.source_eval_set,
        args.eval_set_id or "evalset-demo-lsass-v1",
        detection_id=args.detection_id,
        all_benign=args.all_benign,
        test_files_only=args.test_files_only,
    )
    labels = json.loads(
        (output_dir / "labels" / "reviewed_label_set.json").read_text(encoding="utf-8")
    )
    schema = json.loads(
        (CONTRACTS / "telemetry_evidence" / "reviewed_label_set.schema.json").read_text(
            encoding="utf-8"
        )
    )
    import jsonschema

    jsonschema.validate(labels, schema)
    counts = json.loads((output_dir / "manifest.json").read_text(encoding="utf-8"))["counts"]
    print(f"prepared={output_dir}")
    print(f"events={labels['coverage']['total_events']} "
          f"(attack={counts['attack']} benign={counts['benign']})")
    print(f"labels_reviewed={labels['coverage']['complete']}")
    print(f"checksum={labels['dataset']['evaluation_set_checksum']}")
    if labels["coverage"]["total_events"] > SPLUNK_RESULT_CAP:
        print(f"WARNING: more than {SPLUNK_RESULT_CAP} events; raise AUTOSOC_SPLUNK_MAX_EVENTS "
              "or the round will be refused at preflight.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
