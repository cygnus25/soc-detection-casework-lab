"""CLI entrypoint for compiling Sigma rules, replaying real EVTX telemetry, and reporting tuning metrics."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from soc_lab.compile_rules import compile_all
from soc_lab.evtx_eval import replay_corpus, tuning_benchmark


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="soc-lab", description="Real-telemetry Windows EVTX detection lab")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("compile", help="Validate Sigma YAML rules and compile to KQL, SPL, and Lucene")

    replay_p = sub.add_parser("replay", help="Replay real EVTX files against Sigma detection rules")
    replay_p.add_argument("--output", type=Path, help="Optional directory to write replay JSON and Markdown summary")

    tune_p = sub.add_parser("tune-report", help="Compare untuned v1 baseline vs tuned v2 rule across the EVTX corpus")
    tune_p.add_argument("--json", action="store_true", help="Print tuning benchmark as JSON")

    args = parser.parse_args(argv)
    root = _repo_root()

    if args.command == "compile":
        compiled = compile_all(root)
        print(f"Compiled {len(compiled)} Sigma rules to KQL, SPL, and Lucene under detections/.")
        for item in compiled:
            print(f"  - {item['rule']}")
        return 0

    if args.command == "replay":
        report = replay_corpus(root)
        print(f"Replayed {report['total_records']} EVTX records across {report['total_files']} files:")
        for r in report["rules"]:
            rec_ids = [str(h["EventRecordID"]) for h in r["hits"]]
            print(f"  - {r['rule_file']} [{r['level']}]: {r['hit_count']} hit(s) (RecordIDs: {', '.join(rec_ids) or 'none'})")
        if args.output:
            args.output.mkdir(parents=True, exist_ok=True)
            (args.output / "replay.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
            lines = [
                "# EVTX Replay Summary",
                "",
                f"Total records evaluated: **{report['total_records']}** across **{report['total_files']}** EVTX files.",
                "",
                "| Rule | Severity | Hits | Matched Files & RecordIDs |",
                "|---|---|---:|---|",
            ]
            for r in report["rules"]:
                locs = ", ".join(f"{h['SourceFile']}#{h['EventRecordID']}" for h in r["hits"])
                lines.append(f"| `{r['rule_file']}` | {r['level']} | {r['hit_count']} | {locs} |")
            (args.output / "replay-summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return 0

    if args.command == "tune-report":
        bench = tuning_benchmark(root)
        if args.json:
            print(json.dumps(bench, indent=2))
        else:
            print(f"Corpus evaluated: {bench['total_records']} real EVTX records")
            print(f"  v1 ({bench['v1_rule']}): {bench['v1_alerts']} alerts ({bench['v1_false_positives']} false positives)")
            print(f"  v2 ({bench['v2_rule']}): {bench['v2_alerts']} alerts ({bench['v2_false_positives']} false positives)")
            print(f"  True-positive RecordIDs retained: {bench['v2_record_ids']}")
            print(f"  Noise reduction: {bench['noise_reduction_pct']}%")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
