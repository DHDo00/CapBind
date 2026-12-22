# Provenance and reuse

## Verifier versions

Each suite runs the archived Python files directly. Three freezes are kept separate because their source analysis components differ. The [checksum list](../SHA256SUMS) records the full SHA-256 values.

| Suite | Directory | Engine prefix | Source reasoner prefix |
| --- | --- | --- | --- |
| Android 16, reduced views, ablation and read-set diagnostics | [IR09](../engines/ir09) | `3d67b3fd8066` | `b1c673b6acbf` |
| Android 15 and 17 | [Cross-version freeze](../engines/cross_version) | `145d3cd219e9` | `e8c42ed6e802` |
| Executable Java fixtures | [Scripted evaluation](../engines/fixtures) | `145d3cd219e9` | `c8063ad0e470` |

The Java comparison also runs the original [handwritten verifier](../engines/fixtures/baseline.py). The participation checker implements bounded, analyst-assisted decisions. It relies on the supplied task registration and source scope.

## Data lineage

| Record | Archive identifier |
| --- | --- |
| Development and reduced inputs | `CAPBIND_CS_REVISION_V2_20261103T094521Z` |
| Five evidence checks | `CAPBIND_FIVE_GATE_ABLATION_20261221T043122Z` |
| Java comparison and regression outputs | `CAPBIND_SCRIPTED_EVAL_20261127T174258Z` |
| Read-set queries | `CAPBIND_READSET_INTEGRITY_20261212T020057Z` |
| Cross-version evidence | `CAPBIND_CROSS_B_O_A15_A17_PREP_20261201T080000Z` |
| Cross-version freeze | `CAPBIND_HELDOUT_A16_NEW_PATHS_PREP_20261130T141455Z` |
| Admission and follow-up | `CAPBIND_CS_F1_OFFLINE_EVIDENCE_ROBUSTNESS_V1_20260918T072218Z` and `CAPBIND_CONTRIBUTION_VALIDATION_20261008T015822Z` |
| Concurrent attribution | `CAPBIND_CS_F2_S2_FIXED_10_WAVE_VALIDATION_V1_20260920T074646Z` |
| Timing | `CAPBIND_B02_FINAL_FORMAL_BENCHMARK_FINAL_AFTER_SCOPE_FIX_20260914T135357Z` and `CAPBIND_RQ4_ORDER_CROSSOVER_20261209T153321Z` |

The repository uses relative paths. Snapshot references and shared fields in packaged JSON are storage conventions. [The reconstruction code](../tools/bundles.py) expands these before hashing. Each file in the [snapshot index](../data/snapshots/index.csv) has a one-line distribution notice followed by the original text. The index hashes the original text. The repository checksum list hashes each complete packaged file. For an engine input, the replay ledger hashes the exact serialized JSON bytes, including any final line ending.

The U01/U02 records retain opaque join identifiers, relative event ordering, test component names and experimental values needed for deterministic replay. The read-set records also contain lab application UIDs and event offsets. Keep this scope in mind when interpreting the data. The U02 correspondence grade records that the complete source revision is unknown. No claimed binary identity is derived from the syntax of a digest.

## Java provenance

The historical Java input builder had a checksum discrepancy. The earlier code manifest identifies `af6502f49b8bba821ed9c2074e37e6f23ff23eb7e3434cbe09cc84259382bb7e`. The builder present in the archive hashes to `0f4c415010af424585eb2aa839d203506b4a9a793764bf587f14c9b12272e13f`. Its change history is unverified. The builder is omitted here.

The release reconstructs the ten inputs from the recorded Java evidence, registrations, fixture sources and recorded class digests. All ten serialized inputs match the locked input hashes. No reference verdict is passed to a verifier. An optional JDK run compiles only the files under [java](../java), compares the generated reference bytes and independently reports class digest comparisons. Compiler versions may produce different class bytes. The read-set Java program emits a manually specified reference table.

The package was checked on Linux with CPython 3.12.3 and OpenJDK 11.0.33.1. Compilation can emit a note about unchecked operations in `Main.java`.

## Third-party notices

The Android snapshots with Android Open Source Project headers are distributed under the [Apache License 2.0](../third_party/android/LICENSE.txt). See the [applicable Android attribution](../third_party/android/NOTICE.txt). Their original notices are preserved. Instrumented snapshots carry an additional notice identifying the CapBind observation changes. The snapshots are inputs to offline analysis and are never compiled by the reproduction script.

This repository does not grant a project-wide license for the original CapBind material. Existing file-specific terms continue to apply.
