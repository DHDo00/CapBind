"""Reconstruct the archived stdin bytes without importing either verifier."""
from collections import defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
ALIASES = {"flags_values", "submitted_value", "value", "retained_fill_in_flags",
           "pending_intent_flags", "key_flags"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(path):
    return json.loads(path.read_bytes())


def rows(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def digest(blob):
    return sha256(blob).hexdigest()


def archived(name, group="cohorts"):
    """Expand shared fields first, then restore the exact archived source bytes."""
    doc = load(DATA / group / (name + ".json"))
    for field, value in doc.items():
        if isinstance(value, dict) and set(value) == {"copy_from"}:
            origin = value["copy_from"]
            require(origin in {"B2_M4", "U01", "U02"}, "unknown shared bundle")
            src = "readset" if origin == "B2_M4" else "cohorts"
            doc[field] = load(DATA / src / (origin + ".json"))[field]
    for item in doc["sources"]:
        path = DATA / "snapshots" / item.pop("snapshot")
        header, text = path.read_bytes().split(b"\n", 1)
        require(header.startswith(b"// CapBind "), "snapshot notice missing")
        require(digest(text)[:12] in path.name, f"source mismatch in {path.name}")
        item["text"] = text.decode("utf-8")
    return doc


def view(unit, method):
    doc = archived(unit)
    result = {"method": method, "unit": unit}
    if method in {"M1", "M3"}:
        result.update(task=doc["task"], sources=doc["sources"])
    if method == "M2":
        omit = {"app_offsets", "next_send_offset", "internal_id"}
        result["executions"] = [{k: v for k, v in e.items() if k not in omit}
                                for e in doc["executions"]]
    if method == "M3":
        result.update(contract=doc["contract"], runs=doc["runs"])
        for run in result["runs"]:
            # Unpaired logs retain rank within each run, dropping transport gaps.
            for rank, event in enumerate(run["events"]):
                event["order"] = rank
                for alias in ALIASES:
                    event["values"].pop(alias, None)
    return result


def first_ascending(doc):
    pairs = defaultdict(list)
    for arm in doc["executions"]:
        pairs[arm["boot"], arm["pair"]].append(arm)
    for pair in pairs.values():
        left, right = sorted(pair, key=lambda a: a["position"])
        if left["fact"] == 0 and right["fact"] > 0:
            matches = [r for r in doc["runs"] if r["id"] == right["internal_id"]]
            require(len(matches) == 1 and matches[0]["boot"] == right["boot"], "arm join")
            return left, right, matches[0]
    raise ValueError("missing ascending differential pair")


def change_digit(text):
    return ("1" if text[0] == "0" else "0") + text[1:]


def perturb(unit, condition):
    """Table 13. Every call starts from a newly decoded full input."""
    doc = archived(unit)
    if condition == "full":
        return doc
    merge = unit == "U01"
    before, after = ("PRE", "POST") if merge else ("FLAG_GATE_PRE", "FLAG_SKIP_POST")
    left, right, run = first_ascending(doc)
    values = {event["kind"]: event["values"] for event in run["events"]}
    link = doc["correspondence"]
    if condition in {"source_mask", "source_diag"}:
        src = next(s for s in doc["sources"] if s["id"] == "S01")
        anchor = "final Key key;"
        require(src["text"].count(anchor) == 1, "source anchor is ambiguous")
        src["text"] = src["text"].replace(anchor, " " * len(anchor))
        if condition == "source_diag":
            link["source_hashes"]["S01"] = digest(src["text"].encode())
    elif condition == "link_status":
        link["status"] = "UNRESOLVED"
    elif condition == "link_source_hash":
        link["source_hashes"]["S01"] = change_digit(link["source_hashes"]["S01"])
    elif condition == "link_artifact":
        link["artifact_sha256"] = change_digit(link["artifact_sha256"])
    elif condition == "event_visibility":
        key = "retained_fill_in_flags" if merge else "submitted_value"
        require(values[before][key] == right["fact"], "initial visibility mismatch")
        values[before][key] = 0
    elif condition in {"event_contract", "event_arrival"}:
        omit = "HANDOFF" if condition == "event_contract" else before
        run["events"] = [e for e in run["events"] if e["kind"] != omit]
    elif condition == "event_all_local":
        for current in doc["runs"]:
            current["events"] = [e for e in current["events"] if e["kind"] not in {before, after}]
    elif condition == "pair_order":
        left["position"], right["position"] = right["position"], left["position"]
    elif condition == "pair_control":
        del right["controls"]["flags_mask" if merge else "request_code"]
    elif condition == "local_prediction":
        if merge:
            values[after]["changes"] = 0
        else:
            values[before]["flags"] = 1
    elif condition == "local_premise":
        if merge:
            values[before]["base_action_digest"] = values[before]["fill_in_action_digest"]
        else:
            values[before]["immutable"] = False
    elif condition == "local_missing":
        del values[after]["changes" if merge else "flags"]
    elif condition == "schema_hash":
        link["artifact_sha256"] = link["artifact_sha256"][:-1]
    elif condition in {"schema_runs", "schema_sources", "schema_executions"}:
        del doc[condition.split("_")[1]]
    else:
        raise ValueError(condition)
    return doc


def fixture_sources(group):
    folder = ROOT / "java" / "fixtures"
    variant = "masked" if group == "U" else "standard"
    return [folder / (variant if item == "S02" else "common") / (item + ".java")
            for item in ("S01", "S02", "S03", "S04", "Main")]


def fixture(case):
    """Build an input from the Java evidence array. Never send the reference columns."""
    group, condition = case.split("_", 1)
    reg = load(DATA / "fixtures" / (group + "_registration.json"))
    sources = []
    for path in fixture_sources(group)[:4]:
        raw = path.read_bytes()
        require(digest(raw) == reg["correspondence"]["source_hashes"][path.stem], path.name)
        sources.append({"id": path.stem, "text": raw.decode("utf-8")})
    runs, executions = [], []
    for arm in load(DATA / "fixtures" / (group + ".json"))["evidence"]:
        runs.append(dict(id=arm["internal_id"], boot=arm["boot"], events=arm["events"]))
        key = "exec:{boot}:{pair}:{position}".format_map(arm)
        row = {"id": digest(key.encode())[:20]}
        for field in ("boot", "pair", "position", "fact", "controls", "terminal", "receipt",
                      "internal_id", "app_offsets", "next_send_offset"):
            row[field] = arm[field]
        executions.append(row)
    doc = dict(unit=reg["unit"], method=reg["method"], task=reg["task"], sources=sources,
               contract=reg["contract"], runs=runs, executions=executions,
               correspondence=reg["correspondence"])
    if condition == "miss_arrival":
        omit = {"PRE", "POST"} if group == "B" else {"FLAG_GATE_PRE", "FLAG_SKIP_POST"}
        for run in runs:
            run["events"] = [e for e in run["events"] if e["kind"] not in omit]
    elif condition == "miss_corresp":
        for name in doc["correspondence"]["source_hashes"]:
            doc["correspondence"]["source_hashes"][name] = "0" * 64
    elif condition == "schema_reject":
        del doc[{"B": "runs", "O": "sources", "U": "executions"}[group]]
    else:
        require(condition == "full", case)
    return doc


def reconstruct(suite, case):
    """Preserve each experiment's serialization, including indentation and final LF."""
    if suite == "versions":
        return json.dumps(archived(case), indent=1).encode()
    if suite == "fixtures":
        return json.dumps(fixture(case), indent=1).encode()
    if suite == "readset":
        doc = archived(case, "readset")
        return (json.dumps(doc, indent=2) + "\n").encode()
    unit, variant = case.split("_", 1)
    if suite == "views":
        doc = view(unit, variant)
    else:
        require(suite == "ablation", suite)
        doc = perturb(unit, variant)
        if variant != "full":
            return (json.dumps(doc, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                    + "\n").encode()
    return (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode()
