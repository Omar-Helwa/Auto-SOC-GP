"""Download Splunk Attack Data scenarios (https://github.com/splunk/attack_data).

Each scenario folder has a YAML manifest (technique, sourcetype, source) plus
log files stored in Git LFS. LFS files are fetched from media.githubusercontent.com.

Usage:
    python download_attack_data.py                       # default scenarios
    python download_attack_data.py T1059.001/encoded_powershell T1003.001/atomic_red_team
    python download_attack_data.py --tests-for-eval-set evalset-ps-v2

--tests-for-eval-set downloads the test files that each prepared detection lists
under tests.attack_data in its Security Content YAML (for example getdc.log for
"GetDomainController with PowerShell Script Block"). Scenario manifests often do
not list these files. They go into the same scenario folder; the upstream
manifest.yml is left unchanged and a sidecar test_files.yml records each file's
source, sourcetype, and the detections that use it.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

import re

import yaml  # pip install pyyaml

REPO = "splunk/attack_data"
BRANCH = "master"
API = f"https://api.github.com/repos/{REPO}/contents/datasets/attack_techniques"
RAW = f"https://raw.githubusercontent.com/{REPO}/{BRANCH}"
MEDIA = f"https://media.githubusercontent.com/media/{REPO}/{BRANCH}"

DEFAULT_SCENARIOS = [
    "T1059.001/encoded_powershell",
    "T1059.001/hidden_powershell",
    "T1059.001/powershell_script_block_logging",
]

from paths import ATTACKS as RAW_DIR, RULES, prepared_dir

TEST_URL_RE = re.compile(r"/datasets/attack_techniques/([^/]+)/([^/]+)/([^/?#]+)$")
SIDECAR = "test_files.yml"


def _get(url: str, timeout: int = 120) -> bytes:
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "autosoc-dataset-loader"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except Exception as exc:  # noqa: BLE001 - retry any network error
            if attempt == 2:
                raise RuntimeError(f"download failed: {url}: {exc}") from exc
            time.sleep(2 * (attempt + 1))
    raise AssertionError("unreachable")


def download_scenario(scenario: str, force: bool = False) -> Path:
    """scenario = '<technique>/<folder>', e.g. 'T1059.001/encoded_powershell'."""
    out = RAW_DIR / scenario.replace("/", "__")
    out.mkdir(parents=True, exist_ok=True)

    listing = json.loads(_get(f"{API}/{scenario}"))
    yml_files = [f for f in listing if f["name"].endswith((".yml", ".yaml"))]
    if not yml_files:
        raise RuntimeError(f"no manifest .yml in {scenario}")
    manifest_bytes = _get(yml_files[0]["download_url"])
    (out / "manifest.yml").write_bytes(manifest_bytes)
    manifest = yaml.safe_load(manifest_bytes)

    for ds in manifest.get("datasets", []):
        rel = ds["path"].lstrip("/")
        target = out / Path(rel).name
        if target.exists() and target.stat().st_size > 1024 and not force:
            print(f"  skip (exists) {target.name}")
            continue
        data = _fetch_lfs(rel)
        target.write_bytes(data)
        print(f"  {target.name}: {len(data):,} bytes")
    return out


def _fetch_lfs(rel: str) -> bytes:
    data = _get(f"{MEDIA}/{rel}")
    if data.startswith(b"version https://git-lfs"):
        data = _get(f"{RAW}/{rel}")  # not actually in LFS
    return data


def detection_test_files(eval_set_id: str) -> dict[str, dict]:
    """Map each tests.attack_data URL of the prepared detections to its metadata."""
    index_path = prepared_dir(eval_set_id) / "detections" / "index.json"
    if not index_path.exists():
        raise RuntimeError(f"{index_path} not found; run prepare_rules.py --eval-set-id {eval_set_id} first")
    files: dict[str, dict] = {}
    for item in json.loads(index_path.read_text(encoding="utf-8")):
        rule_file = RULES / Path(item["original_file"].replace("\\", "/"))
        det = yaml.safe_load(rule_file.read_text(encoding="utf-8")) or {}
        techniques = (det.get("tags") or {}).get("mitre_attack_id") or []
        for test in det.get("tests") or []:
            for ad in test.get("attack_data") or []:
                url = str(ad.get("data", ""))
                m = TEST_URL_RE.search(url)
                if not m:
                    print(f"  skip (not under attack_techniques): {url}")
                    continue
                entry = files.setdefault(url, {
                    "scenario": f"{m.group(1)}__{m.group(2)}",
                    "rel": f"datasets/attack_techniques/{m.group(1)}/{m.group(2)}/{m.group(3)}",
                    "name": m.group(3),
                    "source": ad.get("source"),
                    "sourcetype": ad.get("sourcetype"),
                    "techniques": [t for t in techniques if t == m.group(1)] or [m.group(1)],
                    "detections": [],
                })
                if det.get("name") not in entry["detections"]:
                    entry["detections"].append(det.get("name"))
    return files


def download_detection_tests(eval_set_id: str, force: bool = False) -> int:
    files = detection_test_files(eval_set_id)
    by_scenario: dict[str, list[dict]] = {}
    for entry in files.values():
        by_scenario.setdefault(entry["scenario"], []).append(entry)
    fetched = 0
    for scenario, entries in sorted(by_scenario.items()):
        out = RAW_DIR / scenario
        out.mkdir(parents=True, exist_ok=True)
        print(f"[{scenario}]")
        sidecar_path = out / SIDECAR
        sidecar = yaml.safe_load(sidecar_path.read_text(encoding="utf-8")) if sidecar_path.exists() else {}
        sidecar = sidecar or {}
        known = {d["path"]: d for d in sidecar.get("datasets", [])}
        for entry in sorted(entries, key=lambda e: e["name"]):
            target = out / entry["name"]
            if target.exists() and target.stat().st_size > 0 and not force:
                print(f"  skip (exists) {entry['name']}")
            else:
                data = _fetch_lfs(entry["rel"])
                target.write_bytes(data)
                fetched += 1
                print(f"  {entry['name']}: {len(data):,} bytes")
            known[entry["name"]] = {
                "name": Path(entry["name"]).stem,
                "path": entry["name"],
                "source": entry["source"],
                "sourcetype": entry["sourcetype"],
                "detections": sorted(entry["detections"]),
            }
        sidecar = {
            "note": "Written by download_attack_data.py --tests-for-eval-set. Files that "
                    "Security Content detections use as test data; manifest.yml is upstream and unchanged.",
            "mitre_technique": sorted({t for e in entries for t in e["techniques"]}),
            "datasets": [known[k] for k in sorted(known)],
        }
        sidecar_path.write_text(yaml.safe_dump(sidecar, sort_keys=False), encoding="utf-8")
    print(f"{fetched} file(s) downloaded for {len(files)} test file reference(s)")
    return fetched


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scenarios", nargs="*", default=DEFAULT_SCENARIOS)
    ap.add_argument("--force", action="store_true", help="re-download existing files")
    ap.add_argument("--tests-for-eval-set", metavar="EVAL_SET_ID",
                    help="download the tests.attack_data files of this prepared set's detections")
    args = ap.parse_args(argv)
    if args.tests_for_eval_set:
        try:
            download_detection_tests(args.tests_for_eval_set, args.force)
        except Exception as exc:  # noqa: BLE001
            print(f"  ERROR: {exc}", file=sys.stderr)
            return 1
        return 0
    for s in args.scenarios:
        print(f"[{s}]")
        try:
            print(f"  -> {download_scenario(s, args.force)}")
        except Exception as exc:  # noqa: BLE001
            print(f"  ERROR: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
