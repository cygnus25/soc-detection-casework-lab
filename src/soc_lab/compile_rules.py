"""Compile Sigma YAML detection rules to Sentinel KQL, Splunk SPL, and Lucene."""

from __future__ import annotations

from pathlib import Path

from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_logsource_pipeline


def _build_pipeline():
    return sysmon_pipeline() + windows_logsource_pipeline()


def compile_rule_text(yaml_text: str) -> dict[str, str]:
    """Compile one Sigma YAML string into KQL, SPL, and Lucene queries."""
    backends = {
        "kql": lambda: KustoBackend(processing_pipeline=_build_pipeline()),
        "spl": lambda: SplunkBackend(processing_pipeline=_build_pipeline()),
        "lucene": lambda: LuceneBackend(processing_pipeline=_build_pipeline()),
    }
    compiled: dict[str, str] = {}
    for target, factory in backends.items():
        # Parse a fresh SigmaCollection per backend to avoid in-place AST mutation.
        collection = SigmaCollection.from_yaml(yaml_text)
        queries = factory().convert(collection)
        if not queries:
            raise ValueError(f"Empty compilation output for target {target}")
        compiled[target] = queries[0].strip() + "\n"
    return compiled


def discover_rule_files(repo_root: Path) -> list[Path]:
    """Return all Sigma YAML files under rules/sigma and rules/tuning in sorted order."""
    sigma_files = sorted((repo_root / "rules" / "sigma").glob("*.yml"))
    tuning_files = sorted((repo_root / "rules" / "tuning").glob("*.yml"))
    return sigma_files + tuning_files


def compile_all(repo_root: Path) -> list[dict[str, str]]:
    """Compile all rules and write outputs into detections/{kql,spl,lucene}/."""
    results: list[dict[str, str]] = []
    for rule_path in discover_rule_files(repo_root):
        yaml_text = rule_path.read_text(encoding="utf-8")
        queries = compile_rule_text(yaml_text)
        stem = rule_path.stem
        for target, query in queries.items():
            out_dir = repo_root / "detections" / target
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / f"{stem}.{target}").write_text(query, encoding="utf-8")
        results.append({"rule": rule_path.name, **queries})
    return results
