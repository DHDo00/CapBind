# CapBind

Research artifact for **CapBind: Verifying Fact Participation in Android PendingIntent Decisions**.

CapBind asks whether a particular input affects a named Android framework decision. The offline verifier combines a scoped source analysis with recorded event chains, matched pairs and per-call predictions. This repository contains the frozen verifiers, the evidence needed for replay and small Java reference fixtures.

> **Open discrepancy in Table 14.** The masked-read query `M1` in joint mode returns `ASSIGNED/B` on replay. The archive records `UNRESOLVED/U`. The separate read-set audit reproduces 16 of 17 outputs and exits with a failure for this case. [Compare the two records](docs/readset.md).

## Run locally

Use Python 3.12 on Linux. The default run uses only the standard library. It works offline without an Android SDK, device, emulator or elevated privileges.

```sh
python3 replay.py
```

The core run verifies [file checksums](SHA256SUMS), reconstructs 58 distinct inputs and checks 68 responses. Ten Java fixture inputs each go to two verifiers. Of the 68 comparisons, 66 use archived outputs and two use new consistency checks for the unpaired M3 views. Each verifier receives only the input JSON on standard input.

| Command | What it checks |
| --- | --- |
| `python3 replay.py --suite ablation` | All 38 inputs for Table 13, including both full controls |
| `python3 replay.py --suite views` | Six reduced evidence views for the two decisions |
| `python3 replay.py --suite versions` | Android 15 and 17 replications, four bundles |
| `python3 replay.py --suite fixtures` | Ten Java-derived inputs each for CapBind and a handwritten comparator |
| `python3 replay.py --java` | Core run plus compilation and execution of the Java references with a JDK |
| `python3 replay.py --suite readset` | Separate Table 14 audit of 12 source-only and five joint runs |
| `python3 replay.py --suite all` | All 85 executions, including the open Table 14 mismatch |

The last two commands currently exit with code 1. To inspect individual records, use `--out` with a new directory. For example, the following commands reconstruct Table 13 and replay one input directly.

```sh
python3 replay.py --suite ablation --out replay-output
python3 -B -S engines/ir09/engine.py < replay-output/ablation/U01_local_prediction.json
```

## Reading the results

| Decision under review | Differential pairs on Android 16 | Joint result |
| --- | ---: | --- |
| U01, action merge | 24 | **B**. The retained action bit changes the local result as predicted. |
| U02, immutability check | 40 | **O**. The submitted bit is visible and the scoped predicate excludes it. |

**U** means that admitted evidence is insufficient for a joint conclusion. **INVALID_INPUT** means the input failed validation before joint evaluation. An unchanged endpoint alone cannot establish non-use. The [Java examples](results/fixtures.csv) share one endpoint projection and produce B, O and U.

The [five-gate matrix](results/ablation.csv) contains four assignments, 26 abstentions and eight schema rejections. The assignments include two full bundles and two substitutions of a well-formed artifact digest. The offline verifier checks source hashes and the recorded correspondence status. An external build and load audit establishes binary identity.

## Artifact guide

- [Paper map and interpretation](docs/experiments.md) links tables to scripts, data and the limits of each comparison.
- [Run ledger](results/replay.csv) gives each input hash, reference output hash, verifier and reference type.
- [Reconstruction code](tools/bundles.py) expands shared snapshots and applies the recorded evidence changes.
- [Read-set audit](results/readset_audit.csv) lists archived and observed results separately.
- [Provenance and third-party terms](docs/provenance.md) identifies the frozen versions and Android source notices.

This release covers offline replay and selected aggregate measurements. It omits raw device logs, device images, binaries, signing material, author information and submission files.
