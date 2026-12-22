"""Compare verifier output with the paper-facing ledgers and aggregate records."""
from collections import Counter
import json
from statistics import mean

from .bundles import DATA, ROOT, archived, fixture, load, require, rows

RESULTS = ROOT / "results"
GATES = ("Src", "Link", "Events", "Pair", "Local")
BRANCHES = {"STATIC_DEPENDENCY_PATH": "B", "NAMED_PREDICATE_NONCONSUMPTION": "O"}


def outcome(result):
    if result["status"] == "ASSIGNED":
        return result["relation"]
    return "U" if result["status"] == "UNRESOLVED" else result["status"]


def failures(gates):
    flags = [gates["source_conclusion"] in BRANCHES, gates["source_runtime_correspondence"],
             gates["event_subset_closed"], gates["pair_controls_and_boot_balance"],
             gates["source_scope_instantiated"]]
    return [name for name, passed in zip(GATES, flags) if not passed]


def verify_ablation(results):
    matrix = rows(RESULTS / "ablation.csv")
    require(len(results) == len(matrix) == 38, "ablation denominator")
    projections = []
    strata, isolated = Counter(), Counter()
    for row in matrix:
        key = row["Case"]
        result = results[key, "ir09"]
        verdict = outcome(result)
        require(verdict == row["Verdict"] and result["reason"] == row["Exact Reason"], key)
        strata[row["Coupling"]] += 1
        if verdict == "INVALID_INPUT":
            require(row["Schema"] == "REJECT" and not result["native"] and
                    all(row[name] == "N/A" for name in GATES), key)
            continue
        n = result["native"]
        gates = n["integration_gates"]
        missing = failures(gates)
        branch = BRANCHES.get(gates["source_conclusion"], "absent")
        require(row["Schema"] == "ADMITTED", key)
        for name in GATES:
            cell = "FAIL" if name in missing else "PASS"
            if name == "Local" and branch == "absent":
                require(not gates["source_scope_instantiated"], key)
                cell = "FALSE (blocked)"
            require(cell == row[name], f"{key}: {name}")
        if len(missing) == 1:
            isolated[missing[0]] += 1
            require(row["Coupling"] == "isolated" and verdict == "U", key)
        if len(missing) > 1:
            require(row["Coupling"] == "coupled" and verdict == "U", key)
        for column, field in [("Accepted", "accepted"), ("Rejected", "rejected")]:
            require(n["internal"][field] == int(row[column]), key)
        for column, field in [("Differential", "differential"), ("Invalid Pairs", "invalid"),
                              ("Local Changed", "local_changed"), ("Local Unchanged", "local_unchanged")]:
            require(n["pairs"][field] == int(row[column]), key)

        # These are Boolean projections only. The archived program is never modified.
        for term in GATES:
            remaining = [item for item in missing if item != term]
            projections.append(dict(Case=key, Term_omitted=term, Recorded=verdict,
                                    Source_branch=branch, Failed_before="+".join(missing) or "none",
                                    Remaining_failures="+".join(remaining) or "none",
                                    Remaining_conjunction=str(not remaining),
                                    Projected_branch=branch if not remaining else "blocked"))
    require(projections == rows(RESULTS / "omission_projection.csv"), "omission projections")
    require(isolated == {"Link": 4, "Events": 4, "Pair": 4, "Local": 6}, "isolated gates")
    require(strata == {"baseline": 2, "unflagged": 2, "schema reject": 8,
                       "coupled": 8, "isolated": 18}, "evidence groups")
    for unit, field, count in (("U01", "local_changed", 24), ("U02", "local_unchanged", 40)):
        result = results[unit + "_local_prediction", "ir09"]
        require(result["native"]["pairs"][field] == count and outcome(result) == "U",
                f"{unit}: single-arm inconsistency")
        require(results[unit + "_link_artifact", "ir09"] == results[unit + "_full", "ir09"],
                f"{unit}: well-formed artifact digest")
    print("  Table 13: 4 assigned, 26 U (18 isolated, 8 coupled), 8 INVALID_INPUT")
    print(f"  {len(projections)} analytical term omissions checked")


def verify_pairs(results, version_suite):
    cells = 0
    for row in rows(RESULTS / "cross_version.csv"):
        if (row["android"] != "16") != version_suite:
            continue
        cells += 1
        key = row["case"]
        result = results[key, "cross_version" if version_suite else "ir09"]
        n = result["native"]
        require(outcome(result) == row["verdict"] and len(n["by_boot"]) == int(row["boots"])
                and n["internal"]["accepted"] == int(row["accepted"]), key)
        for field in ("controls", "differential", "local_changed", "local_unchanged",
                      "external_changed", "external_unchanged"):
            require(n["pairs"][field] == int(row[field]), f"{key}: {field}")
    require(cells == (4 if version_suite else 2), "version cells")


def verify_views(results):
    require(len(results) == 6, "M1-M3 views")
    for unit, count in (("U01", 24), ("U02", 40)):
        static, external, unpaired = [results[f"{unit}_M{i}", "ir09"] for i in (1, 2, 3)]
        conclusion = static["native"]["source_evidence"]["source_conclusion"]
        require(BRANCHES[conclusion] == ("B" if unit == "U01" else "O"), unit)
        key = "external_changed" if unit == "U01" else "external_unchanged"
        require(external["native"]["pairs"][key] == count, unit)
        require(unpaired["native"]["internal"]["rejected"] == 0, unit)
        require(outcome(external) == outcome(unpaired) == "U", unit)


def verify_fixtures(results):
    require(len(results) == 20, "fixture denominator")
    endpoints = set()
    for group in ("B", "O", "U"):
        key = group + "_full"
        for arm in fixture(key)["executions"]:
            endpoints.add(json.dumps([arm["terminal"], arm["receipt"]], sort_keys=True))
        require(outcome(results[key, "fixtures"]) == group, key)
    require(len(endpoints) == 1, "shared Java endpoint projection")
    reference = load(DATA / "fixtures" / "U.json")["reference"]
    require({r["flagsRead_evaluated"] for r in reference} == {0, 1} and
            len({r["merged_action"] for r in reference}) == 1, "masked read")
    require(failures(results["U_full", "fixtures"]["native"]["integration_gates"]) == ["Local"],
            "masked fixture gate")
    for row in rows(RESULTS / "fixtures.csv"):
        key = row["case"]
        engine = "fixtures" if row["verifier"] == "capbind" else "baseline"
        observed = results[key, engine]
        require(outcome(observed) == row["outcome"] and observed["reason"] == row["reason"], key)
        require(outcome(results[key, "fixtures"]) == outcome(results[key, "baseline"]), key)
    print("  One shared endpoint projection, three complete fixture outcomes B/O/U")


def verify_readset(results):
    require(len(results) == 17, "read-set denominator")
    control, masked = archived("B2_M4", "readset"), archived("M1_M4", "readset")
    require(control["runs"] == masked["runs"] and control["sources"] == masked["sources"]
            and control["task"]["guard"] == masked["task"]["guard"], "read-set input comparison")
    print("  Read-set query M1, M4 mode: archived U, replay "
          + outcome(results["M1_M4", "ir09"]) + ". See docs/readset.md")


def verify_suite(suite, results):
    if suite == "ablation":
        verify_ablation(results)
        verify_pairs(results, False)
    elif suite == "versions":
        verify_pairs(results, True)
    elif suite == "views":
        verify_views(results)
    elif suite == "fixtures":
        verify_fixtures(results)
    elif suite == "readset":
        verify_readset(results)


def verify_summaries():
    """Check arithmetic on published aggregates without simulating a device run."""
    totals = Counter()
    for row in rows(RESULTS / "admission.csv"):
        totals[row["expectation"], row["observed"]] += int(row["inputs"])
    require(totals == {("INVALID", "REJECT"): 673, ("INVALID", "ACCEPT"): 2,
                       ("VALID", "ACCEPT"): 20, ("EXPECTATION_UNRESOLVED", "REJECT"): 4},
            "admission totals")
    controls = rows(RESULTS / "controls.csv")
    require(len(controls) == 4 and sum(int(r["accepted_chains"]) for r in controls) == 176,
            "clean files")
    followup = rows(RESULTS / "admission_followup.csv")
    require(len(followup) == 2 and all(r["after"] == "UNRESOLVED" for r in followup)
            and sum(int(r["withheld"]) for r in followup) == 80, "file abstentions")
    waves = rows(RESULTS / "attribution.csv")
    require(len(waves) == 10 and sum(r["platform_overlap_status"] == "ESTABLISHED"
                                     for r in waves) == 9, "overlap")
    for field, count in {"scorable_events": 140, "complete_chains": 20, "misattributions": 0}.items():
        require(sum(int(r[field]) for r in waves) == count, field)
    timings = load(DATA / "timing" / "cuttlefish_ns.json")
    table = rows(RESULTS / "cuttlefish_us.csv")
    require(len(table) == 15 and timings["metrics_unit"] == "ns", "timing summary")
    for row in table:
        values = timings["endpoints"][row["endpoint"]]["metrics"][row["mode"]]
        for name in ("mean", "median", "p95", "p99"):
            require(row[name + "_us"] == f"{values[name] / 1000:.3f}", row["endpoint"])
    pixel = rows(DATA / "timing" / "pixel8_per_boot.csv")
    for workload, expected in (("send", "0.842"), ("fillInMerge", "1.603")):
        values = [float(r["delta_mean_us"]) for r in pixel if r["workload"] == workload]
        require(len(values) == 8 and f"{mean(values)/1000:.3f}" == expected, workload)
    print("Summaries: admission counts, callback agreement and timing aggregates checked")
