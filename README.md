# SOC Detection & Casework Lab

A Windows detection engineering and incident-triage lab built on **213 real Windows Event Log (`.evtx`) records** across Security, System, and Sysmon captures. It compiles **Sigma rules via `pySigma`** into Microsoft Sentinel KQL, Splunk SPL, and Elasticsearch/Wazuh Lucene, benchmarks a **98.2% false-positive tuning reduction**, and documents **5 NIST SP 800-61 Rev. 2 incident case reports**.

Instead of synthetic JSON fixtures, every alert, timestamp, `EventRecordID`, SIEM query, and tuning metric in this repository is derived directly from real `.evtx` telemetry.

![SOC Detection and Casework Lab: 98.2% FP reduction and 5-case EVTX detection matrix](assets/soc-casework-findings.jpg)

## Architecture

```mermaid
flowchart LR
  EVTX["7 Real Windows EVTX Captures<br/>(213 records: Security, System, Sysmon)"] --> EVAL["evtx_eval.py<br/>Deterministic Replay & Tuning"]
  SIGMA["rules/sigma/*.yml<br/>rules/tuning/*.yml"] --> COMP["compile_rules.py (pySigma)<br/>Kusto / Splunk / Elasticsearch"]
  SIGMA --> EVAL
  COMP --> KQL["detections/kql/*.kql<br/>(Microsoft Sentinel)"]
  COMP --> SPL["detections/spl/*.spl<br/>(Splunk SPL)"]
  COMP --> LUC["detections/lucene/*.lucene<br/>(Wazuh / Elastic)"]
  EVAL --> CASES["cases/INC-001..005.md<br/>TUNING_REPORT.md"]
```

## Quick Start

Requires Python `>=3.11,<3.14` ([`uv`](https://docs.astral.sh/uv/) recommended):

```powershell
uv sync --python 3.11
uv run python -m soc_lab compile
uv run python -m soc_lab replay
uv run python -m soc_lab tune-report
uv run pytest -v
```

### CLI Commands

`soc_lab` exposes both `python -m soc_lab` and the installed `soc-lab` console script:

| Command | Purpose |
|---|---|
| `python -m soc_lab compile` | Validate Sigma YAML rules and write `.kql`, `.spl`, and `.lucene` queries under `detections/` |
| `python -m soc_lab replay` | Replay all `213` EVTX records against the `5` Sigma rules and print hit counts and `EventRecordID`s |
| `python -m soc_lab replay --output artifacts` | Write machine-readable `replay.json` and `replay-summary.md` to `artifacts/` |
| `python -m soc_lab tune-report` | Compare the untuned `v1` baseline against the tuned `v2` rule across the EVTX corpus |
| `python -m soc_lab tune-report --json` | Output the tuning benchmark metrics and sample false-positive details as JSON |

## Verified Detection & Casework Matrix

| Case | Rule | MITRE ATT&CK | Real EVTX Source | Verified Hits (`EventRecordID`) |
|---|---|---|---|---|
| [INC-001](cases/INC-001.md) | [`sigma_01_mshta_rundll32_schtasks.yml`](rules/sigma/sigma_01_mshta_rundll32_schtasks.yml) | `T1218.011`, `T1218.005`, `T1053.005` | `exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx` | `3` (`4126`, `4127`, `4129`) · `0` FP on background `rundll32` (`27803`) |
| [INC-002](cases/INC-002.md) | [`sigma_02_lsass_credential_access.yml`](rules/sigma/sigma_02_lsass_credential_access.yml) | `T1003.001` | `CA_hashdump_4663_4656_lsass_access.evtx` | `2` (`314461`, `314462`) · `0` FP on `110` benign `4663` Registry reads |
| [INC-003](cases/INC-003.md) | [`sigma_03_local_admin_group_addition.yml`](rules/sigma/sigma_03_local_admin_group_addition.yml) | `T1098` | `Network_Service_Guest_added_to_admins_4732.evtx` | `2` (`191029`, `191030`) |
| [INC-004](cases/INC-004.md) | [`sigma_04_winrm_wsmprovhost_child.yml`](rules/sigma/sigma_04_winrm_wsmprovhost_child.yml) | `T1021.006` | `LM_PowershellRemoting_sysmon_1_wsmprovhost.evtx` | `1` (`18002`) · `0` FP across `83` other Sysmon Event ID `1` records |
| [INC-005](cases/INC-005.md) | [`sigma_05_eventlog_cleared.yml`](rules/sigma/sigma_05_eventlog_cleared.yml) | `T1070.001` | `DE_104_system_log_cleared.evtx`, `DE_1102_security_log_cleared.evtx` | `2` (`27736`, `452811`) |

## False-Positive Tuning Benchmark (`v1` -> `v2`)

Broad Object Access rules (`EventID` `4656` / `4663`) trigger heavily on routine Registry Key reads by `svchost.exe` (`NT AUTHORITY\LOCAL SERVICE`). Scoping `v2` to `ObjectType: Process` and `ObjectName|endswith: \lsass.exe` eliminates background noise while preserving full recall. Full analysis is in [cases/TUNING_REPORT.md](cases/TUNING_REPORT.md).

| Rule Version | Scope | Total Alerts (213 records) | False Positives | True Positives Retained | Noise Reduction |
|---|---|---:|---:|---:|---:|
| [`v1_broad_object_access.yml`](rules/tuning/v1_broad_object_access.yml) | Broad `EventID` `4656` / `4663` | `112` | `110` (`svchost.exe` Registry Key reads) | `2` | Baseline |
| [`sigma_02_lsass_credential_access.yml`](rules/sigma/sigma_02_lsass_credential_access.yml) | Added `ObjectType: Process` + `ObjectName\|endswith: \lsass.exe` | `2` | `0` | `2` (`100%` recall) | **`98.2%`** |

## Repository Layout

| Path | Contents |
|---|---|
| [`src/soc_lab/`](src/soc_lab/) | CLI entrypoint (`cli.py`), `pySigma` compiler (`compile_rules.py`), and EVTX replay/tuning engine (`evtx_eval.py`) |
| [`rules/sigma/`](rules/sigma/) | `5` production Sigma v2 detection rules covering execution, credential access, persistence, lateral movement, and defense evasion |
| [`rules/tuning/`](rules/tuning/) | Untuned `v1_broad_object_access.yml` baseline used for the false-positive reduction benchmark |
| [`detections/`](detections/) | Compiled SIEM queries organized by backend: [`kql/`](detections/kql/), [`spl/`](detections/spl/), and [`lucene/`](detections/lucene/) |
| [`telemetry/`](telemetry/) | `7` real Windows `.evtx` captures (`telemetry/evtx/`) and SHA-256 verification manifest ([`MANIFEST.json`](telemetry/MANIFEST.json)) |
| [`cases/`](cases/) | `5` NIST SP 800-61 Rev. 2 incident case reports (`INC-001.md`..`INC-005.md`) and [`TUNING_REPORT.md`](cases/TUNING_REPORT.md) |
| [`tests/test_lab.py`](tests/test_lab.py) | `5` automated pytest checks verifying EVTX SHA-256 integrity, Sigma query parity, replay hits, tuning metrics, and artifact output |

## Using These Detections in a SIEM

> [!NOTE]
> The compiled queries target unified Windows event field schemas via `pySigma`'s `sysmon` and `windows` pipelines. Adapt table names or index prefixes to match your ingestion pipeline before deploying.

- **Microsoft Sentinel:** Copy any `.kql` file from [`detections/kql/`](detections/kql/) into Analytics Rules (map `Channel` filters to `SecurityEvent`, `Event`, or your Sysmon table if not using a unified schema).
- **Splunk:** Prepend your target `index=` and `sourcetype=` to any `.spl` file from [`detections/spl/`](detections/spl/).
- **Wazuh / Elastic:** Apply the Lucene filters in [`detections/lucene/`](detections/lucene/) or compile directly from the YAML sources in [`rules/sigma/`](rules/sigma/).

## Telemetry Attribution & Scope

- **Telemetry source & integrity:** All 7 Windows `.evtx` captures in `telemetry/evtx/` come from [`sbousseaden/EVTX-ATTACK-SAMPLES`](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (MIT License) and are verified against SHA-256 checksums in [`telemetry/MANIFEST.json`](telemetry/MANIFEST.json).
- **Corpus size:** `213` records across `7` captures provides real Registry Key `4663` and background `rundll32.exe` noise for deterministic benchmarking, but is smaller than a multi-day enterprise SIEM index.
- **Evaluator scope:** `src/soc_lab/evtx_eval.py` implements deterministic offline evaluation for the Sigma modifiers and conditions used in this repository (`endswith`, `startswith`, `contains`, `all`, boolean logic, and `logsource` scoping); production SIEM ingestion uses the compiled KQL, SPL, and Lucene queries.
- **Development disclosure:** Built with AI coding assistance under human review; every EVTX capture was parsed directly, every rule compilation and replay command was executed locally and in [CI](.github/workflows/ci.yml), and all case reports reflect verified output only.
