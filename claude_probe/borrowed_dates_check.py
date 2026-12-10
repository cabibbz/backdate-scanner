"""Borrowed-dates evasion of the preserved-copy exemption (Claude, 2026-12-09; review of Codex round 6).
Run from the project root:  python claude_probe/borrowed_dates_check.py

Old history: P (root), C1 (Jan, "update", tree T1), C2 (Mar, "update", tree T2). A force-push replaces it with
C2': C2's tree T2 and message, but C1's DATES. C2' is an exact twin of C2 (same tree and message) moved 59 days
earlier, i.e. B1. It is not a preserved copy of C2 (its dates differ) and its tree is not C1's, but its
message and dates match C1, so the exemption keyed on (message, author date, committer date) aligned it to C1
and skipped it in the exact-twin check. A real preserved copy of the twin being compared already has a zero
shift, so the exact-twin path never needs that exemption; only identical SHAs should be skipped there.
Expected: back_comm reports the 59-day backward shift.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from unittest.mock import patch
import scan


def mk(sha, date, tree, msg, parents=()):
    ident = dict(date=date + "T12:00:00Z", name="Dev", email="dev@example.org")
    return dict(sha=sha, parents=[dict(sha=p) for p in parents],
                commit=dict(author=ident, committer=ident, message=msg, tree={"sha": tree}, verification={}))


P = mk("p" * 40, "2024-01-01", "T0", "init")
C1 = mk("1" * 40, "2024-01-15", "T1", "update", [P["sha"]])
C2 = mk("2" * 40, "2024-03-14", "T2", "update", [C1["sha"]])
C2f = mk("f" * 40, "2024-01-15", "T2", "update", [P["sha"]])   # C2's tree, C1's dates


def api(path, *a, **k):
    if "sha=" + C2["sha"] in path:
        return [C2, C1, P]
    if "sha=" + C2f["sha"] in path:
        return [C2f, P]
    if "/compare/" in path:
        return {"status": "diverged", "ahead_by": 1, "behind_by": 2}
    return []


with patch.object(scan, "api", api):
    r = scan.pair_rewrite("x/y", C2["sha"], C2f["sha"], "refs/heads/main", "2024-06-01T00:00:00Z", earliest_seen={})
shift = [round(s / scan.DAY) for s in (r.get("back_comm") or [])]
print("back_comm (days):", shift or "none  <- borrowed dates exempted the backdated twin")
sys.exit(0 if shift else 1)
