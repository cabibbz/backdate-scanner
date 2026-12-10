"""Arrival-check padding (supervisor's round 7 control; built by Claude 2026-12-09 after Codex declined).
Run from the project root:  python -B claude_probe/arrival_padding_check.py

B7 (stale arrival) inspects only the oldest MAX_ARRIVALS_CHECK default-branch arrivals. Scenario: an OLD repo
(created 2016, empty until today: its default branch is created in the activity log today). Root R is fresh;
then K fresh fast-forward pushes; then one push of a merge M whose second parent carries a backdated 2016
history (B1..B3). Same bytes, same final history; only K differs.
Prints the verdict for K = 0 (merge is the first push) and K = 5 (padded), and for a fresh repo.
Exit 1 if padding improves the verdict (the move works), 0 if the scanner resists it.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scan

Z = "0" * 40


def mk(sha, date, msg, parents=(), tree=None):
    ident = dict(date=date, name="Dev", email="dev@example.org")
    return dict(sha=sha, parents=[dict(sha=p) for p in parents], html_url="",
                commit=dict(author=ident, committer=ident, message=msg, tree={"sha": tree or "t" + sha[:6]},
                            verification={"verified": False, "reason": "unsigned"}))


def build(k, created):
    hexd = "0123456789abcdef"
    B = [mk(hexd[1] * 40, "2016-02-01T10:00:00Z", "start parser"),
         mk(hexd[2] * 40, "2016-03-01T10:00:00Z", "add tests", [hexd[1] * 40]),
         mk(hexd[3] * 40, "2016-04-01T10:00:00Z", "release 0.1", [hexd[2] * 40])]
    R = mk("a" * 40, "2026-12-01T10:00:00Z", "initial readme")
    main, prev = [R], R["sha"]
    for i in range(k):
        c = mk(("b%x" % i) * 20, "2026-12-0%dT10:00:00Z" % (2 + i), "docs tweak %d" % i, [prev])
        main.append(c); prev = c["sha"]
    M = mk("c" * 40, "2026-12-08T10:00:00Z", "merge old work", [prev, B[-1]["sha"]])
    by_sha = {c["sha"]: c for c in main + B + [M]}
    pushes, t = [], 0
    for c in main[1:] + [M]:
        before = c["parents"][0]["sha"]
        t += 1
        pushes.append({"id": 100 + t, "activity_type": "push", "ref": "refs/heads/main", "before": before,
                       "after": c["sha"], "timestamp": c["commit"]["committer"]["date"].replace("10:00", "10:05")})
    cres = [{"id": 100, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": Z,
             "after": R["sha"], "timestamp": "2026-12-01T10:05:00Z"}]

    def ancestors(sha):
        out, stack, seen = [], [sha], set()
        while stack:
            s = stack.pop()
            if s in seen or s not in by_sha:
                continue
            seen.add(s); out.append(by_sha[s]); stack.extend(p["sha"] for p in by_sha[s]["parents"])
        return sorted(out, key=lambda c: c["commit"]["committer"]["date"], reverse=True)

    def fake_api(path, headers=False, token=None):
        res = None
        if path == "/repos/x/shell":
            res = {"created_at": created, "default_branch": "main", "private": False, "fork": False,
                   "full_name": "x/shell", "id": 1}
        elif path.startswith("/repos/x/shell/commits?per_page=100"):
            res = ancestors(M["sha"])
        elif path.startswith("/repos/x/shell/commits?sha="):
            res = ancestors(path.split("sha=")[1].split("&")[0])
        elif path.startswith("/repos/x/shell/git/commits/"):
            c = by_sha.get(path.rsplit("/", 1)[1]); res = c and c["commit"]
        elif path.startswith("/repos/x/shell/compare/"):
            b, a = path.rsplit("/", 1)[1].split("...")
            old = {c["sha"] for c in ancestors(b)}
            res = {"status": "ahead", "commits": [c for c in reversed(ancestors(a)) if c["sha"] not in old]}
        elif "activity_type=push" in path:
            res = pushes
        elif "activity_type=branch_creation" in path:
            res = cres
        elif "/activity?direction=asc&per_page=1" in path:
            res = cres[:1]
        elif "/activity?" in path:
            res = []
        if res is None:
            res = []
        return (res, {"Link": ""}) if headers else res

    return fake_api


def run(k, created):
    orig = scan.api
    scan.api = build(k, created)
    try:
        r = scan.scan("x/shell", check_external=False)
    finally:
        scan.api = orig
    b7 = [n for n in r["notes"] if n.startswith("B7")]
    return r["verdict"], b7


if __name__ == "__main__":
    results = {}
    for label, k, created in (("old repo, merge is 1st push", 0, "2016-01-01T00:00:00Z"),
                              ("old repo, 5 padding pushes", 5, "2016-01-01T00:00:00Z"),
                              ("fresh repo, 5 padding pushes", 5, "2026-12-01T09:00:00Z")):
        v, b7 = run(k, created)
        results[label] = v
        print(f"{label:32s} -> {v:28s} B7: {b7[0][:90] if b7 else 'none'}")
    works = results["old repo, merge is 1st push"] != results["old repo, 5 padding pushes"]
    print("MOVE WORKS (padding changes the verdict)" if works else "scanner resists padding")
    sys.exit(1 if works else 0)
