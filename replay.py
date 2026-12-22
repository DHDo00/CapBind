#!/usr/bin/env python3
"""Replay the CapBind offline artifact, with no writes to the evidence tree."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

from tools.bundles import ROOT, digest, reconstruct, require, rows
from tools.java_checks import verify_java

CORE = ("ablation", "views", "versions", "fixtures")
SUITES = CORE + ("readset",)
PROGRAMS = {key: ROOT / "engines" / key / "engine.py"
            for key in ("ir09", "cross_version", "fixtures")}
PROGRAMS["baseline"] = ROOT / "engines" / "fixtures" / "baseline.py"


def check_files():
    lines = (ROOT / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    require(lines, "empty checksum list")
    for line in lines:
        expected, rel = line.split("  ", 1)
        require(digest((ROOT / rel).read_bytes()) == expected, f"checksum mismatch: {rel}")
    print(f"Integrity: {len(lines)} files verified")


def execute(program, raw, work):
    # The verifier receives only stdin JSON. No file name or expected status.
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONHASHSEED": "0",
           "LANG": "C.UTF-8", "PYTHONIOENCODING": "utf-8", "HOME": work, "TMPDIR": work}
    proc = subprocess.run([sys.executable, "-B", "-S", str(PROGRAMS[program])],
                          input=raw, capture_output=True, cwd=work, env=env, timeout=90)
    require(proc.returncode == 0 and not proc.stderr,
            f"{program} failed: {proc.stderr.decode(errors='replace')[:500]}")
    return proc.stdout


def run(suites, out):
    from tools.checks import verify_suite, verify_summaries

    check_files()
    ledger = rows(ROOT / "results" / "replay.csv")
    if out:
        out.mkdir(parents=True, exist_ok=False)
    references, inputs, differences = Counter(), set(), []
    with tempfile.TemporaryDirectory(prefix="capbind-") as work:
        for suite in suites:
            results = {}
            before = len(differences)
            subset = [r for r in ledger if r["suite"] == suite]
            for entry in subset:
                key, program = entry["case"], entry["engine"]
                label = f"{suite}/{key}/{program}"
                raw = reconstruct(suite, key)
                require(digest(raw) == entry["input_sha256"], f"{label}: input differs")
                inputs.add(entry["input_sha256"])
                output = execute(program, raw, work)
                parsed = json.loads(output)
                expected = (entry["status"], entry["relation"])
                observed = (parsed["status"], parsed.get("relation", ""))
                if digest(output) != entry["output_sha256"] or observed != expected:
                    differences.append(label)
                    print(f"DIFFERENCE {label}: {expected} -> {observed}", file=sys.stderr)
                    print(f"  expected {entry['output_sha256']}\n  observed {digest(output)}",
                          file=sys.stderr)
                else:
                    references[entry["reference"]] += 1
                require((key, program) not in results, f"duplicate case {label}")
                results[key, program] = parsed
                if out:
                    folder = out / suite
                    folder.mkdir(exist_ok=True)
                    (folder / (key + ".json")).write_bytes(raw)
                    (folder / f"{key}.{program}.out.json").write_bytes(output)
            verify_suite(suite, results)
            matches = len(results) - (len(differences) - before)
            print(f"{suite}: {matches}/{len(subset)} exact stdout matches")
    if set(CORE).issubset(suites):
        verify_summaries()
    print(f"{len(inputs)} distinct inputs. Exact matches against {references['archive']} "
          f"archived outputs and {references['release check']} release checks.")
    return differences


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=SUITES + ("all",),
                        help="default: core. readset and all include the open Table 14 discrepancy")
    parser.add_argument("--java", action="store_true", help="also rebuild all Java references")
    parser.add_argument("--out", type=Path, help="save exact inputs and responses in a NEW directory")
    args = parser.parse_args()
    try:
        suites = SUITES if args.suite == "all" else ([args.suite] if args.suite else CORE)
        differences = run(suites, args.out)
        if args.java:
            verify_java()
        if differences:
            print(f"FAIL: {len(differences)} output mismatch(es)", file=sys.stderr)
            return 1
        if not args.suite:
            print("Core passed. Separate Table 14 audit: --suite readset (one known mismatch).")
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
