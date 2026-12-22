# Table 14 reproducibility audit

The read-set experiment has 12 source-only runs and five joint runs. All 12 source-only responses and four joint responses match the archived bytes. The remaining case is **query M1 in M4 mode**. Here `M1` is a case identifier. The same string also denotes the source-only mode in other tables.

```sh
python3 replay.py --suite readset --out out/readset-audit
```

The command checks all 17 runs and exits with code 1. Compare the [original output](../results/readset_audit/M1_M4.archive.json), the [observed replay](../results/readset_audit/M1_M4.replay.json) and the [complete audit](../results/readset_audit.csv). The [original table extract](../results/readset.csv) and the [run ledger](../results/replay.csv) retain the historical result.

| Observation | Archived response | Replay of the stored input |
| --- | --- | --- |
| Joint outcome | UNRESOLVED / U | ASSIGNED / B |
| Source conclusion | STATIC_DEPENDENCY_PATH | STATIC_DEPENDENCY_PATH |
| Event chains accepted | 0 of 80 | 80 of 80 |
| Pairs with local change | 0 of 40 | 40 of 40 |
| Pairs with endpoint change | 0 of 40 | 0 of 40 |
| Event and local gates | Both false | Both true |

The [case metadata](../data/readset/M1_M4.json) names a masked read. The stored input shares its full local event array, source snapshots, guard definition, contract and correspondence with [positive control B2](../data/readset/B2_M4.json). Differences are confined to the unit identifier, the text of `task.fact` and the terminal and receipt records of the 80 invocations. The event chains still encode different branch outcomes. The archived and replayed source evidence is identical.

The [Java reference](../java/readset/Reference.java) prints a handwritten expectation table. Its two M1 rows describe a read with an unchanged local outcome. Rebuilding this table verifies the recorded expectations only. The available input does not establish the intended masked-read scenario, and the origin of the archived U remains unresolved. Neither the archived U nor the replayed B should be treated as a validated result for that scenario.

The masked-read fixture in **Table 8** is a separate executable Java example. It reproduces U with the local gate alone failing. The **38 Table 13 inputs** form another distinct experiment.
