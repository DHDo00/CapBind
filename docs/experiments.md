# Paper map

Table numbers refer to the Cybersecurity manuscript. Replaying an input does not add any new device observations.

| Paper location | Evidence and operation | Coverage |
| --- | --- | --- |
| Section 6.1.1, Table 8 | [Java fixtures](../java/fixtures) and [verifier outcomes](../results/fixtures.csv) | Three complete fixtures with identical terminal and receipt projections |
| Section 6.2.1, Table 9 | [Android 16 cohorts](../data/cohorts) and [pair counts](../results/cross_version.csv) | U01 and U02 through their full M4 inputs |
| Section 6.3.2, Table 12 | [Evidence projections](../tools/bundles.py) and [reference hashes](../results/replay.csv) | M1–M3 for each unit, with M4 reused from Table 13 |
| Section 6.3.3, Table 13 | [Evidence-removal matrix](../results/ablation.csv) | All 38 archived inputs and responses |
| Section 6.3.3, Table 14 | [Read-set comparison](readset.md) | 12 source-only and five joint executions. One joint result differs. |
| Section 6.3.4, Table 15 | [Admission counts](../results/admission.csv), [controls](../results/controls.csv), [follow-up](../results/admission_followup.csv) and [wave counts](../results/attribution.csv) | Arithmetic checks on aggregated records |
| Section 6.4.1, Table 16 | [Version matrix](../results/cross_version.csv) | Four Android 15 and 17 bundles, plus the two Android 16 controls |
| Section 6.4.3, Table 17 | [Fixture results](../results/fixtures.csv) and [handwritten verifier](../engines/fixtures/baseline.py) | Ten shared inputs, two verifiers. Lines of code are a separate manual accounting. |
| Section 6.5 and Appendix A, Table 18 | [Pixel 8 deltas](../data/timing/pixel8_per_boot.csv), [Cuttlefish statistics](../data/timing/cuttlefish_ns.json) and [converted table](../results/cuttlefish_us.csv) | Aggregate conversions and mean deltas only |

## Development cohorts and views

U01 contains 96 invocations forming 24 differential pairs and 24 equal-fact control pairs. The action-merge contrast uses the differential pairs. U02 contains 80 invocations forming 40 differential pairs. Both cohorts span two boots.

| View | Evidence supplied | Interpretation |
| --- | --- | --- |
| M1 | Source snapshots and task | Source proposition only. A native B in this view describes a static dependency. |
| M2 | Paired terminal and receipt observations | Endpoint contrast only |
| M3 | Source, contract and unpaired local events | Within-run order is preserved and aliases of the varied fact are removed. |
| M4 | Source, contract, paired executions, local events and correspondence | Joint evidence check |

All six reduced input hashes match their archived files. The M1 and M2 outputs also match archived regression outputs. For M3, the release records two fresh checks against the archived inputs. The absence of an archived response is explicit in the `reference` column of the [ledger](../results/replay.csv).

## Evidence removal

Each unit contributes a complete control, 14 changed inputs and four malformed controls. Each variant starts from the same full input. Where one arm is required, the generator uses the nonzero arm of the first ascending differential pair in stored order.

| Condition | Isolated failures across both cohorts | What the check protects |
| --- | ---: | --- |
| Source | 0 | An unsupported proposition blocks local rule evaluation. Recomputing a source checksum restores internal consistency only. |
| Link | 4 | A status withdrawal or source digest mismatch breaks the attribution of the observed behavior to the reviewed text. |
| Events | 4 | A visible value inconsistent with the request or a missing handoff breaks the chain. |
| Pair | 4 | Order imbalance or a missing control invalidates the registered contrast. |
| Local | 6 | A contradiction, unmet premise or missing local field prevents per-arm verification. |

Eight additional perturbations fail multiple checks. Removing arrival or all local events also prevents local comparison. Masking the source anchor leaves the raw local flag false because the source branch never runs. Withholding the original digest update also breaks the link.

In `U01_local_prediction` one recorded `changes` bit conflicts with the action update, while all 24 differential pairs still change locally. In `U02_local_prediction` one pre-check flag conflicts with the post-check flag, while all 40 pairs have identical post-check states. Both cases yield U.

The [150 omission rows](../results/omission_projection.csv) remove each of the five Boolean terms from the recorded checks on the 30 admitted inputs. They describe which source branch would remain supported by that reduced conjunction. They do not measure error rates or execute a modified engine. The main diagnostic fields for the full cohorts are `native.integration_gates` and `execution_results`.

## Device records and aggregates

For Table 15 the original importer rejected 673 of 675 invalid inputs and accepted all 20 valid ones. Four unresolved expectations are separate. The later replay withheld both affected files at file scope. This outcome concerns the historical importer, outside the M4 verdict count. The callback summary covers 10 waves, 140 comparable events and 20 complete sends.

The Cuttlefish table uses the included A23 block only. A24 failed trace closure and is excluded. Each archived nanosecond statistic is divided by 1,000 and formatted to three decimal places. Pixel 8 data contains rounded per-boot deltas for the eight instrumented boots. These reproduce mean differences of 0.842 ms for send and 1.603 ms for fill-in merge. The raw timing samples, resampling analysis and acquisition procedures are outside this release.

The release makes no independent human-review claim. It does not rerun device collection, build/load correspondence audits, extended task adaptations or the separate background-activity experiments.
