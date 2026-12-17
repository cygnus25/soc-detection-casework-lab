# SOC Detection & Casework Lab

A real-telemetry Windows detection engineering and incident-triage repository built around **213 real Windows Event Log (`.evtx`) records**, **Sigma v2 rules compiled via `pySigma`** to Microsoft Sentinel KQL, Splunk SPL, and Elasticsearch/Wazuh Lucene, a **98.2% false-positive tuning benchmark**, and **5 NIST SP 800-61 incident case reports**.

Instead of relying on synthetic JSON logs, every alert, timestamp, `EventRecordID`, query, and tuning number in this repository comes directly from real Windows Security, System, and Sysmon `.evtx` captures.

## Architecture

```mermaid
flowchart LR
  EVTX["7 Real Windows EVTX Captures<br/>(213 records: Security, System, Sysmon)"] --> EVAL["evtx_eval.py<br/>Deterministic EVTX Replay & Tuning"]
  SIGMA["rules/sigma/*.yml<br/>+ rules/tuning/*.yml"] --> COMP["compile_rules.py (pySigma)<br/>Kusto / Splunk / Elasticsearch"]
  SIGMA --> EVAL
  COMP --> KQL["detections/kql/*.kql<br/>(Microsoft Sentinel)"]
  COMP --> SPL["detections/spl/*.spl<br/>(Splunk SPL)"]
  COMP --> LUC["detections/lucene/*.lucene<br/>(Wazuh / Elastic)"]
  EVAL --> CASES["cases/INC-001..005.md<br/>+ TUNING_REPORT.md"]
```

## Verified Detection & Casework Matrix

| Case | Rule | MITRE ATT&CK | Real EVTX Source | Verified Hits (`EventRecordID`) |
|---|---|---|---|---|
| [INC-001](cases/INC-001.md) | [`sigma_01_mshta_rundll32_schtasks.yml`](rules/sigma/sigma_01_mshta_rundll32_schtasks.yml) | `T1218.011`, `T1218.005`, `T1053.005` | `exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx` | `3` (`4126`, `4127`, `4129`) · `0` FP on background `rundll32` (`27803`) |
| [INC-002](cases/INC-002.md) | [`sigma_02_lsass_credential_access.yml`](rules/sigma/sigma_02_lsass_credential_access.yml) | `T1003.001` | `CA_hashdump_4663_4656_lsass_access.evtx` | `2` (`314461`, `314462`) · `0` FP on `110` benign `4663` Registry reads |
| [INC-003](cases/INC-003.md) | [`sigma_03_local_admin_group_addition.yml`](rules/sigma/sigma_03_local_admin_group_addition.yml) | `T1098` | `Network_Service_Guest_added_to_admins_4732.evtx` | `2` (`191029`, `191030`) |
| [INC-004](cases/INC-004.md) | [`sigma_04_winrm_wsmprovhost_child.yml`](rules/sigma/sigma_04_winrm_wsmprovhost_child.yml) | `T1021.006` | `LM_PowershellRemoting_sysmon_1_wsmprovhost.evtx` | `1` (`18002`) · `0` FP across `83` other Sysmon Event ID `1` records |
| [INC-005](cases/INC-005.md) | [`sigma_05_eventlog_cleared.yml`](rules/sigma/sigma_05_eventlog_cleared.yml) | `T1070.001` | `DE_104_system_log_cleared.evtx`, `DE_1102_security_log_cleared.evtx` | `2` (`27736`, `452811`) |

## False-Positive Tuning Benchmark (`v1` -> `v2`)

Full details in [cases/TUNING_REPORT.md](cases/TUNING_REPORT.md). Re-run with `python -m soc_lab tune-report`.

| Rule Version | Scope | Total Alerts (213 records) | False Positives | True Positives Retained | Noise Reduction |
|---|---|---:|---:|---:|---:|
| [`v1_broad_object_access.yml`](rules/tuning/v1_broad_object_access.yml) | Broad `EventID` `4656` / `4663` | `112` | `110` (`svchost.exe` Registry Key reads) | `2` | Baseline |
| [`sigma_02_lsass_credential_access.yml`](rules/sigma/sigma_02_lsass_credential_access.yml) | Added `ObjectType: Process` + `ObjectName\|endswith: \lsass.exe` | `2` | `0` | `2` (`100%` recall) | **`98.2%`** |

## Quickstart

Requires Python 3.11+ (`uv` recommended):

```powershell
uv sync --python 3.11
uv run python -m soc_lab compile
uv run python -m soc_lab replay
uv run python -m soc_lab tune-report
uv run pytest -v
```

To write replay artefacts (`replay.json` and `replay-summary.md`) into `artifacts/`:

```powershell
uv run python -m soc_lab replay --output artifacts
```

## Telemetry Attribution & Integrity

All 7 Windows `.evtx` samples in `telemetry/evtx/` come from [`sbousseaden/EVTX-ATTACK-SAMPLES`](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (MIT License) and are integrity-verified via SHA-256 checksums in [`telemetry/MANIFEST.json`](telemetry/MANIFEST.json).

## Using These Detections in a Live SIEM

- **Microsoft Sentinel:** Copy any `.kql` file from [`detections/kql/`](detections/kql/) into Analytics Rules (adjust table names such as `SecurityEvent` / `Event` if not ingesting into unified `Channel` schemas).
- **Splunk:** Paste any `.spl` file from [`detections/spl/`](detections/spl/) after your target `index=` and `sourcetype=`.
- **Wazuh / Elastic:** Use the Lucene queries in [`detections/lucene/`](detections/lucene/) or import the source Sigma YAML directly into your detection pipeline.

## Known Limitations & AI-Assistance Disclosure

- **Corpus size:** `213` records across `7` captures is large enough to benchmark real Registry Key `4663` and background `rundll32.exe` noise, but smaller than a full multi-day enterprise SIEM index.
- **Evaluator scope:** `src/soc_lab/evtx_eval.py` implements deterministic offline evaluation of the Sigma field modifiers and conditions used in this repository (`endswith`, `startswith`, `contains`, `all`, boolean logic, `logsource` scoping); production SIEM ingestion uses the compiled KQL/SPL/Lucene queries.
- **Development disclosure:** Built with AI coding assistance under human review; every EVTX capture was parsed directly, every rule compilation and replay command was executed locally and in CI, and all case reports reflect verified output only.
