"""Attack on the B3 / rewrite-direction exemption (Claude, 2026-12-09).

Variant of test_n3_crossref_branch_swap_caught_by_dangling_pool: identical N3 cross-ref branch swap,
except the forger gives the ORIGINAL (later deleted) commits a far-future committer date. The exemption
rule `nc_seen < oc_cd - DAY` trusts that self-reported date, so the B3 proof is suppressed.
On scan.py 50bf824887be: honest original -> CONTRADICTED, future-dated original -> UNSUPPORTED.
Run from the project root:  python claude_probe/attack_future_dated_original.py
"""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import test_scan
from test_scan import scan, _commit

def run(old_date):
    repo = "attacker/crossref"
    old_sha, new_sha = "1" * 40, "2" * 40
    old_c = _commit(old_sha, old_date, tree="t_same", msg="init")
    new_c = _commit(new_sha, "2018-05-01T10:00:00Z", tree="t_same", msg="init")
    def fake_api(path, headers=False, token=None):
        if path == f"/repos/{repo}":
            return {"created_at": "2026-12-09T09:00:00Z", "default_branch": "trunk", "private": False, "fork": False}
        if path.startswith(f"/repos/{repo}/commits?per_page=100"):
            return ([new_c], {"Link": ""}) if headers else [new_c]
        if path.startswith(f"/repos/{repo}/activity?activity_type=branch_deletion"):
            evs = [{"id": 10, "activity_type": "branch_deletion", "ref": "refs/heads/main", "before": old_sha, "after": "0" * 40, "timestamp": "2026-12-09T10:05:00Z"}]
            return (evs, {}) if headers else evs
        if path.startswith(f"/repos/{repo}/activity?activity_type=branch_creation"):
            evs = [{"id": 11, "activity_type": "branch_creation", "ref": "refs/heads/trunk", "before": "0" * 40, "after": new_sha, "timestamp": "2026-12-09T10:04:00Z"}]
            return (evs, {}) if headers else evs
        if path.startswith(f"/repos/{repo}/commits?sha={old_sha}"):
            return [old_c]
        if path.startswith(f"/repos/{repo}/commits?sha={new_sha}"):
            return [new_c]
        if "/activity?" in path:
            return ([], {}) if headers else []
        return []
    orig = scan.api
    scan.api = fake_api
    try:
        return scan.scan(repo, check_external=False)
    finally:
        scan.api = orig

for label, d in (("honest original (2026-12-09)", "2026-12-09T10:00:00Z"), ("future-dated original (2031)", "2031-01-01T10:00:00Z")):
    r = run(d)
    print(f"{label:32s} -> {r['verdict']:28s} B3={any(c.startswith('B3 ') for c in r['contradictions'])}")
