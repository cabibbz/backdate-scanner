"""Moved release tag as a re-delivery anchor (Claude, 2026-12-09; from Codex round 9 finding 1).
Run from the project root:  python -B claude_probe/moved_tag_check.py   (exits 0 when the scanner is right)

B7 treats history under a release published before a default-branch creation as re-delivered. It resolves the
release's tag to its CURRENT target, but a mutable release's tag can be moved at any time (112 of 117 recorded
releases are mutable). Forger: an old repo with a real 2019 release v1 creates its default branch as real history
plus a merged, independently rooted backdated branch, and moves tag v1 onto that merge. The 2019 publication then
vouches for the backdated branch. Honest twin: v1 still points at the real release commit.
A release marked immutable by GitHub (`"immutable": true`) keeps its anchor.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scan
from side_branch_and_rename_check import mk, stub, run

Z = "0" * 40


def case(tag_target, immutable, backdated_branch=True):
    meta = {"created_at": "2015-01-01T00:00:00Z", "default_branch": "main", "private": False, "fork": False,
            "full_name": "x/r", "id": 1}
    A = mk("a" * 40, "2015-02-01T10:00:00Z", "init")
    P = mk("b" * 40, "2019-05-01T10:00:00Z", "release 1.0", [A["sha"]])
    B1 = mk("1" * 40, "2016-03-01T10:00:00Z", "old parser")
    B2 = mk("2" * 40, "2016-04-01T10:00:00Z", "old tests", [B1["sha"]])
    M = mk("c" * 40, "2019-06-01T10:00:00Z", "merge old work", [P["sha"], B2["sha"]])
    release = {"tag_name": "v1", "published_at": "2019-05-01T12:00:00Z", "created_at": "2019-05-01T10:00:00Z",
               "draft": False, "prerelease": False, "immutable": immutable}
    target = {"P": P, "M": M}[tag_target]
    tip, commits = (M, [A, P, B1, B2, M]) if backdated_branch else (P, [A, P])
    cres = [{"id": 1, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": Z,
             "after": tip["sha"], "timestamp": "2024-01-31T00:25:07Z"}]
    base = stub(meta, commits, cres, [])

    def fake_api(path, headers=False, token=None):
        if path.startswith("/repos/x/r/releases"):
            res = [release]
            return (res, {"Link": ""}) if headers else res
        if path.startswith("/repos/x/r/commits/refs%2Ftags%2Fv1"):
            return target
        return base(path, headers, token)
    return run(fake_api)


if __name__ == "__main__":
    checks = [
        ("mutable tag moved onto the backdated merge (forger)", case("M", False), "UNSUPPORTED", True),
        ("mutable tag still on the release commit (honest)", case("P", False), "UNSUPPORTED", True),
        ("immutable release on the release commit (honest)", case("P", True), "UNSUPPORTED", True),
        ("pure rename anchored by an immutable release (honest)", case("P", True, False), "UNSUPPORTED", False),
    ]
    # In the first three the backdated branch is not under a trustworthy anchor, so B7 must fire;
    # the last is a plain rename under an immutable release and must stay clean.
    ok = True
    for label, verdict, target, must_be in checks:
        good = (verdict == target) == must_be
        ok &= good
        print(f"{'ok  ' if good else 'FAIL'} {label:55s} -> {verdict}")
    sys.exit(0 if ok else 1)
