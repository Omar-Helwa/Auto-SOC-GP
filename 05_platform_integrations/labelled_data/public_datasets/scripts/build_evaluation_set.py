"""Convert downloaded logs into AutoSOC formats.

Inputs
  original/attacks/splunk_attack_data/<scenario>/  (from download_attack_data.py)  -> label "attack"
  original/attacks/benign/<anything>/*.log|*.xml|*.jsonl  (your lab / SOCBED) -> label "benign"
     Optional original/attacks/benign/<folder>/manifest.yml with sourcetype/source keys.

Outputs (in prepared/<evaluation_set_id>/)
  events.jsonl           normalized events, one per line, with stable event_id
  splunk_hec.jsonl       Splunk HEC /services/collector/event payloads (attack -> autosoc_attack,
                         benign -> autosoc_benign); event_id is an indexed field
  reviewed_label_set.json  matches 00_shared_contracts/telemetry_evidence/reviewed_label_set.schema.json
  manifest.json          what went in, counts, checksum

Labels are file-level: every event in an attack file is "attack". They are written as
"unreviewed" unless you pass --reviewer after spot-checking them.

Usage:
    python build_evaluation_set.py --eval-set-id evalset-ps-v1
    python build_evaluation_set.py --eval-set-id evalset-ps-v1 --reviewer "Ahmed Fahmy"
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

import yaml

csv.field_size_limit(2**31 - 1)  # CSV exports hold whole events in one field

from paths import ATTACKS, BENIGN, ROOT as HERE, prepared_dir

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def _sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_xml_event(line: str) -> dict:
    """Flatten one Windows XML event into a dict of fields."""
    root = ET.fromstring(line)
    fields: dict[str, str] = {}
    system = root.find(f"{NS}System")
    if system is not None:
        for child in system:
            tag = child.tag.replace(NS, "")
            if tag == "TimeCreated":
                fields["_time"] = child.get("SystemTime", "")
            elif tag == "Provider":
                fields["Provider"] = child.get("Name", "")
            elif tag == "Execution":
                fields["ExecProcessID"] = child.get("ProcessID", "")
            elif tag == "Security":
                fields["UserID"] = child.get("UserID", "")
            elif child.text and child.text.strip():
                fields[tag] = child.text.strip()
    for section in ("EventData", "UserData"):
        node = root.find(f"{NS}{section}")
        if node is None:
            continue
        for d in node.iter():
            name = d.get("Name") or d.tag.replace(NS, "")
            if d is not node and d.text and d.text.strip():
                fields[name] = d.text.strip()
    return fields


class ParseStats:
    """Counts records that could not be parsed and were therefore not labelled."""

    def __init__(self) -> None:
        self.dropped = 0
        self.examples: list[str] = []

    def drop(self, path: Path, text: str) -> None:
        self.dropped += 1
        if len(self.examples) < 5:
            self.examples.append(f"{path.name}: {text[:80]!r}")


def _strip_events_wrapper(text: str) -> str:
    """Remove an <Events> ... </Events> wrapper (wevtutil exports) around one event."""
    if text.startswith("<Events>"):
        text = text[len("<Events>"):]
    if text.endswith("</Events>"):
        text = text[: -len("</Events>")]
    return text.strip()


def _csv_header(line: str) -> list[str] | None:
    """Return the column names if ``line`` is a Splunk CSV export header with _raw."""
    if line.startswith("<") or "," not in line:
        return None
    columns = next(csv.reader([line]))
    return columns if "_raw" in columns else None


def iter_records(path: Path, stats: ParseStats | None = None) -> Iterator[tuple[str, dict]]:
    """Yield (raw_text, fields) for each event in ``path``.

    Supports Windows XML events (one per line, or spread over several lines when
    a field such as ScriptBlockText or TaskContent contains line breaks), JSON
    lines, and Splunk CSV export sections (a header row with a ``_raw`` column;
    the event is taken from ``_raw``). Text that is not a complete, parseable
    event is dropped and counted in ``stats``: a fragment is not an event and
    must not get a label.
    """
    stats = stats if stats is not None else ParseStats()

    def emit(raw: str) -> Iterator[tuple[str, dict]]:
        try:
            fields = parse_xml_event(raw)
        except ET.ParseError:
            stats.drop(path, raw)
            return
        if fields:
            yield raw, fields
        else:
            stats.drop(path, raw)

    # Text mode translates \r\n and lone \r to \n, exactly as line-by-line file
    # iteration did, so raw text, and therefore event IDs, match earlier builds.
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        lines = fh.read().split("\n")

    buf: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if buf:
            buf.append(line)
            if "</Event>" not in line:
                continue
            raw = _strip_events_wrapper("\n".join(buf))
            buf = []
            yield from emit(raw)
            continue
        stripped = _strip_events_wrapper(line.strip())
        if not stripped:
            continue
        if stripped.startswith("<Event ") or stripped.startswith("<Event>"):
            if "</Event>" in stripped:
                yield from emit(stripped)
            else:
                buf = [stripped]
            continue
        if stripped.startswith("{"):
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError:
                stats.drop(path, stripped)
                continue
            if isinstance(record, dict) and record:
                yield stripped, record
            else:
                stats.drop(path, stripped)
            continue
        header = _csv_header(stripped)
        if header is None:
            stats.drop(path, stripped)
            continue
        # Splunk CSV export section: read rows until the next line that starts an
        # XML event (a new section) or the end of the file.
        position = [i]

        def section_lines() -> Iterator[str]:
            while position[0] < len(lines):
                next_line = lines[position[0]]
                if next_line.lstrip().startswith("<Event"):
                    return
                position[0] += 1
                yield next_line

        raw_index = header.index("_raw")
        for row in csv.reader(section_lines()):
            if not any(cell.strip() for cell in row):
                continue
            if len(row) != len(header):
                stats.drop(path, ",".join(row))
                continue
            raw = _strip_events_wrapper(row[raw_index].strip())
            if raw.startswith("<Event"):
                yield from emit(raw)
            else:
                stats.drop(path, raw or ",".join(row))
        i = position[0]
    if buf:
        stats.drop(path, "\n".join(buf))  # file ended inside an event


def collect_sources() -> list[dict]:
    """Return one entry per log file with label + Splunk metadata."""
    sources: list[dict] = []
    for label, base in (("attack", ATTACKS), ("benign", BENIGN)):
        if not base.exists():
            continue
        for scen in sorted(p for p in base.iterdir() if p.is_dir()):
            man = {}
            if (scen / "manifest.yml").exists():
                man = yaml.safe_load((scen / "manifest.yml").read_text(encoding="utf-8")) or {}
            # test_files.yml: detection test files fetched by download_attack_data.py
            # --tests-for-eval-set; it adds per-file source/sourcetype for files
            # the upstream manifest does not list. The manifest wins on conflicts.
            extra = {}
            if (scen / "test_files.yml").exists():
                extra = yaml.safe_load((scen / "test_files.yml").read_text(encoding="utf-8")) or {}
            techniques = [t for t in (man.get("mitre_technique") or extra.get("mitre_technique") or [])
                          if TECH_RE.match(str(t))]
            by_name = {Path(d["path"]).name: d for d in extra.get("datasets", []) if "path" in d}
            by_name.update({Path(d["path"]).name: d for d in man.get("datasets", []) if "path" in d})
            for f in sorted(scen.iterdir()):
                if f.name in ("manifest.yml", "test_files.yml") or f.suffix not in (".log", ".xml", ".json", ".jsonl"):
                    continue
                meta = by_name.get(f.name, {})
                sources.append({
                    "label": label,
                    "scenario_id": scen.name,
                    "file": f,
                    "technique": techniques[0] if techniques and label == "attack" else None,
                    "sourcetype": meta.get("sourcetype", man.get("sourcetype", "XmlWinEventLog")),
                    "source": meta.get("source", man.get("source", f.name)),
                })
    return sources


def _epoch(ts: str) -> float | None:
    if not ts:
        return None
    try:
        ts = re.sub(r"(\.\d{6})\d+", r"\1", ts).replace("Z", "+00:00")
        return datetime.fromisoformat(ts).timestamp()
    except ValueError:
        return None


def build(eval_set_id: str, reviewer: str | None, dataset_version: str) -> Path:
    sources = collect_sources()
    if not sources:
        raise SystemExit("No input files. Run download_attack_data.py and/or add files under original/attacks/benign/.")
    if not any(s["label"] == "benign" for s in sources):
        print("WARNING: no benign data in original/attacks/benign/ - the judge cannot measure false-positive removal.")

    out = prepared_dir(eval_set_id)
    for sub in ("events", "labels"):
        (out / sub).mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    labels: list[dict] = []
    counts: dict[str, int] = {"attack": 0, "benign": 0, "duplicates_skipped": 0}
    now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    review = {"status": "reviewed", "reviewer": reviewer, "reviewed_at": now} if reviewer else {"status": "unreviewed"}
    files_meta = []
    parse_stats = ParseStats()

    with (out / "events" / "events.jsonl").open("w", encoding="utf-8", newline="\n") as ev_fh, \
         (out / "events" / "splunk_hec.jsonl").open("w", encoding="utf-8", newline="\n") as hec_fh:
        for src in sources:
            try:
                file_sha = _sha256(src["file"].read_bytes())
            except OSError as exc:
                # Usually antivirus blocking a file with real malicious content.
                print(f"WARNING: skipped unreadable {src['file'].name} ({exc.strerror}); "
                      "add an antivirus exclusion for original/ if you need it")
                counts.setdefault("files_skipped", 0)
                counts["files_skipped"] += 1
                continue
            files_meta.append({"path": str(src["file"].relative_to(HERE)), "sha256": file_sha,
                               "label": src["label"], "scenario_id": src["scenario_id"]})
            for raw, fields in iter_records(src["file"], parse_stats):
                event_id = "evt-" + _sha256(raw.encode("utf-8"))[:32]
                if event_id in seen:
                    counts["duplicates_skipped"] += 1
                    continue
                seen.add(event_id)
                index = "autosoc_attack" if src["label"] == "attack" else "autosoc_benign"
                ev_fh.write(json.dumps({
                    "event_id": event_id, "index": index, "sourcetype": src["sourcetype"],
                    "source": src["source"], "host": fields.get("Computer", "unknown"),
                    "_time": fields.get("_time"), "fields": fields, "raw": raw,
                }, ensure_ascii=False) + "\n")
                hec = {"event": raw, "index": index, "sourcetype": src["sourcetype"],
                       "source": src["source"], "host": fields.get("Computer", "unknown"),
                       "fields": {"event_id": event_id, "autosoc_eval_set": eval_set_id}}
                t = _epoch(fields.get("_time", ""))
                if t is not None:
                    hec["time"] = t
                hec_fh.write(json.dumps(hec, ensure_ascii=False) + "\n")

                lab = {"event_id": event_id, "label": src["label"],
                       # Both attack and SOCBED benign sets are public. Use lab_telemetry
                       # only for benign folders you recorded yourself (name starts "lab__").
                       "source": ("lab_telemetry" if src["scenario_id"].startswith("lab__")
                                  else "public_dataset"),
                       "scenario_id": src["scenario_id"], "review": dict(review),
                       "provenance_ref": f"{src['file'].name}@sha256:{file_sha}"}
                if src["technique"]:
                    lab["attack_technique"] = src["technique"]
                labels.append(lab)
                counts[src["label"]] += 1

    counts["unparsed_dropped"] = parse_stats.dropped
    checksum = _sha256("\n".join(sorted(seen)).encode("utf-8"))
    label_set = {
        "contract_version": "0.1.0",
        "label_set_id": f"labels-{eval_set_id}",
        "label_set_version": "1",
        "dataset": {"dataset_id": "splunk-attack-data+benign", "dataset_version": dataset_version,
                    "evaluation_set_id": eval_set_id, "evaluation_set_checksum": checksum},
        "coverage": {"total_events": len(labels), "complete": bool(reviewer)},
        "labels": labels,
    }
    (out / "labels" / "reviewed_label_set.json").write_text(json.dumps(label_set, indent=2), encoding="utf-8")
    (out / "manifest.json").write_text(json.dumps({
        "evaluation_set_id": eval_set_id, "created_at": now, "counts": counts,
        "evaluation_set_checksum": checksum, "files": files_meta}, indent=2), encoding="utf-8")
    print(f"attack={counts['attack']} benign={counts['benign']} dup_skipped={counts['duplicates_skipped']} "
          f"unparsed_dropped={parse_stats.dropped}")
    for example in parse_stats.examples:
        print(f"  dropped: {example}")
    print(f"written to {out}")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--eval-set-id", required=True)
    ap.add_argument("--dataset-version", default=datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    ap.add_argument("--reviewer", help="mark labels reviewed (only after spot-checking)")
    args = ap.parse_args()
    build(args.eval_set_id, args.reviewer, args.dataset_version)


if __name__ == "__main__":
    main()
