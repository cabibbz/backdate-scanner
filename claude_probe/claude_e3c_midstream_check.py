"""Attack on Hermes's E3c fix (a71eb9e): truncation in the MIDDLE of the delivery timeline.
500 early pushes fill MAX_ACTIVITY_PAGES; the backdated commit arrives by push #501 (unread);
a later pr_merge (separately paginated, so read) moves the tip on top of it. The final
`head != previous` cap never runs, because the read pr_merge is the last state.
Run from the project root: python -B hermes_probe/claude_e3c_midstream_check.py (Claude, 2026-12-10)."""
import datetime as dt, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); sys.dont_write_bytecode = True
import scan
Z = "0" * 40
def mk(sha, date, msg, parents=(), gh=False):
    return {"sha": sha, "parents": [{"sha": p} for p in parents], "html_url": "",
            "commit": {"author": {"date": date, "name": "Dev", "email": "dev@example.org"},
                       "committer": {"date": date, "name": "GitHub" if gh else "Dev",
                                     "email": "noreply@github.com" if gh else "dev@example.org"},
                       "message": msg, "tree": {"sha": "t_" + sha[:8]},
                       "verification": {"verified": gh, "reason": "valid" if gh else "unsigned"}}}
def run(late_date):
    repo = "x/mid"
    r0 = mk("0" * 39 + "1", "2023-03-10T10:00:00Z", "init", gh=True)
    commits, pushes, prev = [r0], [], r0
    base = dt.datetime(2023, 3, 10, 10, 0, tzinfo=dt.timezone.utc)
    for i in range(1, 501):
        d = (base + dt.timedelta(minutes=30 * i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        c = mk(f"{i + 1:040x}", d, f"early {i}", [prev["sha"]]); commits.append(c)
        pushes.append({"id": 100 + i, "activity_type": "push", "ref": "refs/heads/main",
                       "before": prev["sha"], "after": c["sha"], "timestamp": d}); prev = c
    late = mk("f" * 40, late_date, "late delivery", [prev["sha"]]); commits.append(late)
    pushes.append({"id": 999999, "activity_type": "push", "ref": "refs/heads/main",
                   "before": prev["sha"], "after": late["sha"], "timestamp": "2026-12-01T10:00:00Z"})
    merge = mk("e" * 40, "2026-12-09T10:00:00Z", "Merge pull request #7", [late["sha"]], gh=True); commits.append(merge)
    prm = [{"id": 1000000, "activity_type": "pr_merge", "ref": "refs/heads/main",
            "before": late["sha"], "after": merge["sha"], "timestamp": "2026-12-09T10:00:05Z"}]
    cre = [{"id": 1, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": Z,
            "after": r0["sha"], "timestamp": "2023-03-10T10:05:00Z"}]
    desc = list(reversed(commits))
    graph = {c["sha"]: (scan.ts(c["commit"]["committer"]["date"]), [p["sha"] for p in c["parents"]],
                        scan.ts(c["commit"]["author"]["date"])) for c in commits}
    def fake(path, headers=False, token=None):
        res, hdr = [], {"Link": ""}
        if path == f"/repos/{repo}":
            res = {"created_at": "2023-03-10T09:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"):
            pg = int(path.split("&page=")[1].split("&")[0]) if "&page=" in path else 1
            res = desc[(pg - 1) * 100: pg * 100]; last = (len(desc) + 99) // 100
            if pg == 1 and last > 1:
                hdr = {"Link": f'<https://api.github.com/repos/{repo}/commits?per_page=100&page={last}>; rel="last"'}
        elif "activity_type=branch_creation" in path:
            res = cre
        elif "activity_type=pr_merge" in path:
            res = prm
        elif "activity_type=push" in path:
            off = int(path.split("after=")[1].split("&")[0]) if "after=" in path else 0
            res = pushes[off:off + 100]
            if off + 100 < len(pushes):
                hdr = {"Link": f'<https://api.github.com/repos/{repo}/activity?activity_type=push&ref=main&direction=asc&per_page=100&after={off + 100}>; rel="next"'}
        elif "/activity?direction=asc&per_page=1" in path:
            res = cre
        return (res, hdr) if headers else res
    o = scan.api, scan._default_api, scan._arrival_graph
    try:
        scan.api = scan._default_api = fake; scan._arrival_graph = lambda n, t: graph
        return scan.scan(repo, check_external=False)
    finally:
        scan.api, scan._default_api, scan._arrival_graph = o
f, h = run("2023-03-20T10:00:00Z"), run("2026-11-30T10:00:00Z")
print("forger (2023-03-20 commit, push #501 unread, then a read pr_merge):", f["verdict"])
print("honest twin (2026-11-30 commit, same shape):                        ", h["verdict"])
sys.exit(0 if f["verdict"] != "CORROBORATED" else 1)
