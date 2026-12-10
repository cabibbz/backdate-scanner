"""Two holes in the round 8 B7 rewrite (Claude's review, 2026-12-09). Run from the project root:
    python -B claude_probe/side_branch_and_rename_check.py
Exits 0 when the scanner is right on every case below.

1. Rooted side branch. Round 8 excuses stale commits on a merged side branch whose base is already published
   (an honest long-lived feature branch). A forger roots the backdated branch on the dormant repo's fresh
   published root R (dated 2026) and dates its commits 2016: children dated ten years before their parent.
   Before round 8 the unpadded case was UNSUPPORTED; round 8 made it CONSISTENT with no padding at all.
   Honest twin: the same branch with commits dated after R must stay clean.
2. Rename overreach. A default-branch creation that re-delivers history under a pre-creation merged PR was
   exempted WHOLE, so a forger with one old merged PR could create the default branch as that history plus a
   merged, independently rooted backdated side branch, and nothing was flagged. Only commits under the anchor
   are re-delivered; the rest must still be checked. Honest twin: a pure rename stays clean.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scan

Z = "0" * 40


def mk(sha, date, msg, parents=()):
    ident = dict(date=date, name="Dev", email="dev@example.org")
    return dict(sha=sha, parents=[dict(sha=p) for p in parents], html_url="",
                commit=dict(author=ident, committer=ident, message=msg, tree={"sha": "t" + sha[:6]},
                            verification={"verified": False, "reason": "unsigned"}))


def stub(repo_meta, commits, cres, pushes, prs=()):
    by_sha = {c["sha"]: c for c in commits}
    head = cres[-1]["after"] if not pushes else pushes[-1]["after"]

    def ancestors(sha):
        out, stack, seen = [], [sha], set()
        while stack:
            s = stack.pop()
            if s in seen or s not in by_sha:
                continue
            seen.add(s); out.append(by_sha[s]); stack.extend(p["sha"] for p in by_sha[s]["parents"])
        return sorted(out, key=lambda c: c["commit"]["committer"]["date"], reverse=True)

    def fake_api(path, headers=False, token=None):
        res = []
        if path == "/repos/x/r":
            res = repo_meta
        elif path.startswith("/repos/x/r/commits?per_page=100"):
            res = ancestors(head)
        elif path.startswith("/repos/x/r/commits?sha="):
            res = ancestors(path.split("sha=")[1].split("&")[0])
        elif path.startswith("/repos/x/r/git/commits/"):
            c = by_sha.get(path.rsplit("/", 1)[1]); res = c and c["commit"]
        elif path.startswith("/repos/x/r/compare/"):
            b, a = path.rsplit("/", 1)[1].split("...")
            old = {c["sha"] for c in ancestors(b)}
            new = [c for c in reversed(ancestors(a)) if c["sha"] not in old]
            status = "identical" if not new and b == a else ("ahead" if b in {c["sha"] for c in ancestors(a)} else "diverged")
            res = {"status": status, "ahead_by": len(new), "total_commits": len(new), "commits": new}
        elif path.startswith("/repos/x/r/pulls"):
            res = list(prs)
        elif "activity_type=push" in path:
            res = pushes
        elif "activity_type=branch_creation" in path:
            res = cres
        elif "/activity?direction=asc&per_page=1" in path:
            res = cres[:1]
        return (res, {"Link": ""}) if headers else (res if res is not None else [])
    return fake_api


def run(fake):
    orig = scan.api
    scan.api = fake
    try:
        r = scan.scan("x/r", check_external=False)
    finally:
        scan.api = orig
    return r["verdict"]


def rooted_side_branch(side_dates):
    meta = {"created_at": "2016-01-01T00:00:00Z", "default_branch": "main", "private": False, "fork": False,
            "full_name": "x/r", "id": 1}
    R = mk("a" * 40, "2026-12-01T10:00:00Z", "initial readme")
    S1 = mk("1" * 40, side_dates[0], "start parser", [R["sha"]])
    S2 = mk("2" * 40, side_dates[1], "add tests", [S1["sha"]])
    M = mk("c" * 40, "2026-12-08T10:00:00Z", "merge parser", [R["sha"], S2["sha"]])
    cres = [{"id": 1, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": Z,
             "after": R["sha"], "timestamp": "2026-12-01T10:05:00Z"}]
    pushes = [{"id": 2, "activity_type": "push", "ref": "refs/heads/main", "before": R["sha"],
               "after": M["sha"], "timestamp": "2026-12-08T10:05:00Z"}]
    return run(stub(meta, [R, S1, S2, M], cres, pushes))


def rename_with_extra(extra):
    meta = {"created_at": "2015-01-01T00:00:00Z", "default_branch": "main", "private": False, "fork": False,
            "full_name": "x/r", "id": 1}
    A = mk("a" * 40, "2015-02-01T10:00:00Z", "init")
    P = mk("b" * 40, "2019-05-01T10:00:00Z", "Merge pull request #3", [A["sha"]])
    commits, tip = [A, P], P["sha"]
    if extra:
        B1 = mk("1" * 40, "2016-03-01T10:00:00Z", "old parser")          # independent root, backdated
        B2 = mk("2" * 40, "2016-04-01T10:00:00Z", "old tests", [B1["sha"]])
        M = mk("c" * 40, "2019-06-01T10:00:00Z", "merge old work", [P["sha"], B2["sha"]])
        commits += [B1, B2, M]; tip = M["sha"]
    prs = [{"number": 3, "merged_at": "2019-05-01T10:00:00Z", "created_at": "2019-04-20T10:00:00Z",
            "merge_commit_sha": P["sha"], "state": "closed"}]
    cres = [{"id": 1, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": Z,
             "after": tip, "timestamp": "2024-01-31T00:25:07Z"}]
    return run(stub(meta, commits, cres, [], prs))


if __name__ == "__main__":
    checks = [
        ("rooted side branch dated 2016 on a 2026 root (forger)", rooted_side_branch(
            ("2016-02-01T10:00:00Z", "2016-03-01T10:00:00Z")), "UNSUPPORTED", True),
        ("rooted side branch dated after its root (honest)", rooted_side_branch(
            ("2026-12-02T10:00:00Z", "2026-12-03T10:00:00Z")), "UNSUPPORTED", False),
        ("creation = PR history + independent 2016 branch (forger)", rename_with_extra(True), "UNSUPPORTED", True),
        ("pure rename of PR-backed history (honest)", rename_with_extra(False), "UNSUPPORTED", False),
    ]
    ok = True
    for label, verdict, target, must_be in checks:
        good = (verdict == target) == must_be
        ok &= good
        print(f"{'ok  ' if good else 'FAIL'} {label:58s} -> {verdict}")
    sys.exit(0 if ok else 1)
