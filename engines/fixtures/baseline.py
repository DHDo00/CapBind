#!/usr/bin/env python3
"""Conventional per-question implementation (fresh, independent of the frozen engine).

Reuses only stdlib JSON. Implements, per query, the per-question B/O/U rule on local
probes, endpoint-view comparison, and missing-evidence handling. Does not import or
call engine.py / source_reasoner.py.
"""
import json, hashlib, sys
from pathlib import Path

def canon(x): return json.dumps(x, sort_keys=True, separators=(',', ':'))

def sha_text(t): return hashlib.sha256(t.encode()).hexdigest()

def pairs(execs):
    """Endpoint view + local view over differential pairs (per-question fields)."""
    groups = {}
    for e in execs:
        groups.setdefault(e['pair'], []).append(e)
    ep_changed = ep_unchanged = 0
    local_changed = local_unchanged = 0
    differential = 0
    for pp in groups.values():
        if len(pp) != 2:
            continue
        a, b = pp[0], pp[1]
        if a['fact'] == b['fact']:
            continue
        differential += 1
        if (a['terminal'], a['receipt']) != (b['terminal'], b['receipt']):
            ep_changed += 1
        else:
            ep_unchanged += 1
    return dict(differential=differential, endpoint_changed=ep_changed,
                endpoint_unchanged=ep_unchanged)

def analyze(v):
    try:
        if v.get('method') != 'M4':
            return out('INVALID_INPUT', 'method must be M4', [])
        if v['unit'] not in ('U01', 'U02'):
            return out('INVALID_INPUT', 'unknown unit', [])
        task = v['task']
        selector = task.get('boundary_selector')
        if selector not in ('action_update', 'immutability_guard'):
            return out('INVALID_INPUT', 'unsupported boundary_selector', [])
        # required top-level keys (schema-shaped check)
        for key in ('sources', 'contract', 'runs', 'executions', 'correspondence'):
            if key not in v:
                return out('INVALID_INPUT', f'missing key {key}', [])
    except Exception as e:
        return out('INVALID_INPUT', f'{type(e).__name__}:{e}', [])

    gaps = []
    # source-artifact correspondence: recompute the four source hashes.
    try:
        ok = v['correspondence']['status'] == 'FILE_SCOPE_LINKED' and all(
            sha_text(s['text']) == v['correspondence']['source_hashes'].get(s['id'])
            for s in v['sources'])
        if not ok:
            gaps.append('source_artifact_correspondence_mismatch')
    except Exception:
        gaps.append('source_artifact_correspondence_missing')

    runs_by_id = {r['id']: r for r in v.get('runs', [])}
    ep = pairs(v.get('executions', []))
    if ep['endpoint_changed']:
        gaps.append('endpoint_difference_observed')

    if selector == 'action_update':
        return analyze_action(v, runs_by_id, gaps, ep)
    return analyze_guard(v, runs_by_id, gaps, ep)

def analyze_action(v, runs_by_id, gaps, ep):
    # Required per-question evidence: PRE/POST decision-scene probes.
    fact_visible = True
    for ex in v['executions']:
        run = runs_by_id.get(ex['internal_id'])
        if run is None:
            gaps.append('execution_run_join_missing'); fact_visible = False; continue
        vals = {e['kind']: e['values'] for e in run['events']}
        pre = vals.get('PRE'); post = vals.get('POST')
        if pre is None or post is None:
            gaps.append('local_decision_probe_missing(PRE/POST)'); fact_visible = False; continue
        if pre.get('retained_fill_in_flags') != ex['fact'] or post.get('retained_fill_in_flags') != ex['fact']:
            gaps.append('fact_not_visible_at_decision'); fact_visible = False
        if post.get('merge_executed') is not True:
            gaps.append('merge_not_executed')
    if not fact_visible and not gaps:
        gaps.append('fact_not_visible_at_decision')

    # Local correlation: on differential pairs, changes bit follows the fact bit.
    groups = {}
    for e in v['executions']:
        groups.setdefault(e['pair'], []).append(e)
    corr = 0; anti = 0; evaluated = 0
    for pp in groups.values():
        if len(pp) != 2:
            continue
        a, b = pp[0], pp[1]
        if a['fact'] == b['fact']:
            continue
        ra = runs_by_id.get(a['internal_id']); rb = runs_by_id.get(b['internal_id'])
        if not ra or not rb:
            continue
        pa = {e['kind']: e['values'] for e in ra['events']}.get('POST', {})
        pb = {e['kind']: e['values'] for e in rb['events']}.get('POST', {})
        if 'changes' not in pa or 'changes' not in pb:
            gaps.append('changes_probe_missing'); continue
        if pa['changes'] == (a['fact'] & 1) and pb['changes'] == (b['fact'] & 1):
            corr += 1
        else:
            anti += 1
        # evaluation witness: POST.value records the actually read fact.
        if pa.get('value') == a['fact'] and pb.get('value') == b['fact']:
            evaluated += 1

    if gaps:
        return out('U', 'abstain; evidence incomplete: ' + '; '.join(sorted(set(gaps))), gaps)
    if corr > 0 and anti == 0 and corr == ep['differential']:
        return out('B', 'changes bit follows fact bit on all differential pairs', gaps)
    if evaluated == ep['differential'] and corr == 0:
        return out('U', 'fact evaluated (value probe) but local outcome unchanged under fixed runtime condition; B/O criteria unmet', gaps)
    return out('U', 'local outcome does not follow fact and evaluation witness incomplete', gaps)

def analyze_guard(v, runs_by_id, gaps, ep):
    fact_visible = True
    unchanged = 0; total = 0
    for ex in v['executions']:
        run = runs_by_id.get(ex['internal_id'])
        if run is None:
            gaps.append('execution_run_join_missing'); fact_visible = False; continue
        vals = {e['kind']: e['values'] for e in run['events']}
        pre = vals.get('FLAG_GATE_PRE'); post = vals.get('FLAG_SKIP_POST')
        if pre is None or post is None:
            gaps.append('gate_probe_missing(FLAG_GATE_PRE/FLAG_SKIP_POST)'); fact_visible = False; continue
        if pre.get('value') != ex['fact'] or pre.get('submitted_value') != ex['fact']:
            gaps.append('fact_not_visible_at_decision'); fact_visible = False
    if not fact_visible and not gaps:
        gaps.append('fact_not_visible_at_decision')

    groups = {}
    for e in v['executions']:
        groups.setdefault(e['pair'], []).append(e)
    for pp in groups.values():
        if len(pp) != 2:
            continue
        a, b = pp[0], pp[1]
        if a['fact'] == b['fact']:
            continue
        total += 1
        ra = runs_by_id.get(a['internal_id']); rb = runs_by_id.get(b['internal_id'])
        if not ra or not rb:
            continue
        pa = {e['kind']: e['values'] for e in ra['events']}.get('FLAG_SKIP_POST', {})
        pb = {e['kind']: e['values'] for e in rb['events']}.get('FLAG_SKIP_POST', {})
        if 'immutable' not in pa or 'immutable' not in pb or 'flags' not in pa or 'flags' not in pb:
            continue
        if pa.get('immutable') is True and pb.get('immutable') is True and pa.get('flags') == pb.get('flags'):
            unchanged += 1
        else:
            gaps.append('local_state_changed_at_guard')
    if gaps:
        return out('U', 'abstain; evidence incomplete: ' + '; '.join(sorted(set(gaps))), gaps)
    if unchanged == total and total == ep['differential']:
        return out('O', 'fact visible at guard but local flags/immutable unchanged on all differential pairs', gaps)
    return out('U', 'guard local invariance not established', gaps)

def out(status, reason, gaps):
    return dict(method='baseline_conventional', status=status, reason=reason, gaps=sorted(set(gaps)),
                endpoint_view=None)

if __name__ == '__main__':
    p = sys.argv[1] if len(sys.argv) > 1 else None
    if p:
        v = json.load(open(p))
    else:
        v = json.load(sys.stdin)
    res = analyze(v)
    # endpoint view (reported separately): identical endpoints cannot discriminate.
    if res['status'] != 'INVALID_INPUT' and 'executions' in v:
        res['endpoint_view'] = dict(
            differential=pairs(v['executions'])['differential'],
            identical_projections=pairs(v['executions'])['endpoint_unchanged'],
            differing_projections=pairs(v['executions'])['endpoint_changed'])
    print(json.dumps(res, sort_keys=True))
