# Detection Tuning Report: Windows Object Access (`v1` -> `v2`)

- **Corpus Evaluated:** `213` real Windows EVTX records across `7` captures in `telemetry/evtx/`
- **Baseline Rule (v1):** [`rules/tuning/v1_broad_object_access.yml`](../rules/tuning/v1_broad_object_access.yml)
- **Tuned Rule (v2):** [`rules/sigma/sigma_02_lsass_credential_access.yml`](../rules/sigma/sigma_02_lsass_credential_access.yml)
- **Verification Command:** `python -m soc_lab tune-report`

## 1. Before / After Benchmark Results

| Metric | v1 (Untuned Baseline) | v2 (Tuned Detection) | Change |
|---|---:|---:|---|
| Total Alerts Fired | `112` | `2` | **`-98.2%` alert volume** |
| True-Positive Alerts (`lsass.exe` handle access) | `2` (`RecordIDs 314461, 314462`) | `2` (`RecordIDs 314461, 314462`) | **`100%` TP recall retained** |
| False-Positive Alerts (benign OS background) | `110` | `0` | **`-100%` false positives in corpus** |

## 2. Why `v1` Produced 110 False Positives

Windows Security Event IDs `4656` (handle requested) and `4663` (object accessed) are noisy whenever Object Access Auditing is enabled. In `DE_1102_security_log_cleared.evtx`, `110` out of `112` records are routine Registry Key reads by `NT AUTHORITY\LOCAL SERVICE` (`C:\Windows\System32\svchost.exe`).

Representative false positives from `tune-report --json`:
- `RecordID 452813` (`2019-03-19T23:35:14.6344261Z`, `PC01.example.corp`): `svchost.exe` (`LOCAL SERVICE`) read `ObjectType: Key`, `ObjectName: \REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa\FipsAlgorithmPolicy` (`AccessMask: 0x1`).
- `RecordID 452814` (`2019-03-19T23:35:14.6344261Z`, `PC01.example.corp`): `svchost.exe` (`LOCAL SERVICE`) read `ObjectType: Key`, `ObjectName: \REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa` (`AccessMask: 0x1`).
- `RecordID 452815` (`2019-03-19T23:35:14.7646133Z`, `PC01.example.corp`): `svchost.exe` (`LOCAL SERVICE`) read `ObjectType: Key`, `ObjectName: \REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa\FipsAlgorithmPolicy` (`AccessMask: 0x1`).

## 3. Exact Tuning Change Applied

**v1 (noisy):**
```yaml
selection:
  EventID: [4656, 4663]
```

**v2 (tuned):**
```yaml
selection:
  EventID: [4656, 4663]
  ObjectType: Process
  ObjectName|endswith: '\lsass.exe'
```

Compiled Sentinel KQL delta:
- `v1`: `Channel =~ "Security" and (EventID in~ ("4656", "4663"))`
- `v2`: `Channel =~ "Security" and ((EventID in~ ("4656", "4663")) and ObjectType =~ "Process" and ObjectName endswith "\\lsass.exe")`

## 4. Remaining Blind Spots & Next Tuning Steps
1. **Legitimate security software accessing LSASS:** Antivirus, EDR, and Windows Task Manager / WER processes may still trigger `4656`/`4663` against `lsass.exe` in production; a live deployment should add an explicit `filter_trusted` block scoped by signed `ProcessName` and low `AccessMask` (e.g., `0x1400` / `0x1000` query-limited-information vs `0x10` `PROCESS_VM_READ`).
2. **Sysmon Event ID 10 parity:** Not every endpoint has Security `4656`/`4663` Process Access auditing enabled; pairing `sigma_02` with a Sysmon Event ID `10` (`TargetImage|endswith: \lsass.exe`) rule covers both telemetry pipelines.
