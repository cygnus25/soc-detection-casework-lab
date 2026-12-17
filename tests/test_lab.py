"""Automated verification tests for real-EVTX Sigma compilation, replay, and tuning."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from soc_lab.cli import main as cli_main
from soc_lab.compile_rules import compile_rule_text, discover_rule_files
from soc_lab.evtx_eval import replay_corpus, tuning_benchmark

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_evtx_manifest_hashes() -> None:
    manifest = json.loads((REPO_ROOT / "telemetry" / "MANIFEST.json").read_text(encoding="utf-8"))
    assert len(manifest) == 7
    for entry in manifest:
        evtx_path = REPO_ROOT / entry["local_path"]
        assert evtx_path.is_file(), f"Missing EVTX file: {evtx_path}"
        data = evtx_path.read_bytes()
        assert len(data) == entry["bytes"]
        assert hashlib.sha256(data).hexdigest() == entry["sha256"]


def test_sigma_compiles_and_matches_committed_queries() -> None:
    rule_files = discover_rule_files(REPO_ROOT)
    assert len(rule_files) == 6
    for rule_path in rule_files:
        compiled = compile_rule_text(rule_path.read_text(encoding="utf-8"))
        for target in ("kql", "spl", "lucene"):
            query_file = REPO_ROOT / "detections" / target / f"{rule_path.stem}.{target}"
            assert query_file.is_file(), f"Missing compiled query: {query_file}"
            assert compiled[target] == query_file.read_text(encoding="utf-8")
            assert len(compiled[target].strip()) > 10


def test_replay_true_positives_and_zero_background_false_positives() -> None:
    report = replay_corpus(REPO_ROOT)
    assert report["total_files"] == 7
    assert report["total_records"] == 213

    by_rule = {item["rule_file"]: item for item in report["rules"]}

    expected_record_ids = {
        "sigma_01_mshta_rundll32_schtasks.yml": [4126, 4127, 4129],
        "sigma_02_lsass_credential_access.yml": [314461, 314462],
        "sigma_03_local_admin_group_addition.yml": [191029, 191030],
        "sigma_04_winrm_wsmprovhost_child.yml": [18002],
        "sigma_05_eventlog_cleared.yml": [27736, 452811],
    }

    for rule_file, expected_ids in expected_record_ids.items():
        hits = by_rule[rule_file]["hits"]
        actual_ids = sorted(int(h["EventRecordID"]) for h in hits)
        assert actual_ids == sorted(expected_ids), f"Mismatch for {rule_file}: {actual_ids}"

    # Verify the legitimate background AppX rundll32 invocation in privesc_unquoted_svc_sysmon_1_11.evtx is not flagged.
    lolbin_sources = {h["SourceFile"] for h in by_rule["sigma_01_mshta_rundll32_schtasks.yml"]["hits"]}
    assert lolbin_sources == {"exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx"}


def test_tuning_benchmark_reduces_noise_with_full_recall() -> None:
    bench = tuning_benchmark(REPO_ROOT)
    assert bench["total_records"] == 213
    assert bench["v1_alerts"] == 112
    assert bench["v2_alerts"] == 2
    assert bench["v1_false_positives"] == 110
    assert bench["v2_false_positives"] == 0
    assert sorted(bench["v2_record_ids"]) == [314461, 314462]
    assert bench["noise_reduction_pct"] >= 95.0


def test_cli_replay_writes_artifacts(tmp_path: Path) -> None:
    rc = cli_main(["replay", "--output", str(tmp_path)])
    assert rc == 0
    assert (tmp_path / "replay.json").is_file()
    assert (tmp_path / "replay-summary.md").is_file()
