"""Item 11: when the treeless git fetch fails (forced timeout on a huge history, too many refused objects,
or git missing), B7 falls back to REST and checks only the FIRST delivery plus one first..head compare,
which it skips when the range exceeds 250 commits. A backdated commit delivered by a later push is then
never judged, and a dormant 2018 web-flow repo keeps CORROBORATED.
Three runs: forger with the graph unavailable (must NOT be CORROBORATED), the same forger with the graph
available (control: B7 catches it, proving the stub is faithful), honest twin with the graph unavailable
(must not be accused: UNSUPPORTED or CONTRADICTED would be a false accusation).
Run from the project root: python -B claude_probe/item11_graph_unavailable_check.py (Claude, 2026-12-11)."""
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
def iso(d):
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")
def run(late_date, graph_available, n_early=300):
    repo = "x/huge"
    r0 = mk("0" * 39 + "1", "2018-03-10T10:00:00Z", "Initial commit", gh=True)
    commits, prev = [r0], r0
    base = dt.datetime(2018, 3, 10, 10, 0, tzinfo=dt.timezone.utc)
    pushes = []
    for i in range(1, n_early + 1):
        d = iso(base + dt.timedelta(hours=1 * i))
        c = mk(f"{i + 1:040x}", d, f"work {i}", [prev["sha"]]); commits.append(c); prev = c
    # The early history arrived in 2018 in one push (honest).
    pushes.append({"id": 101, "activity_type": "push", "ref": "refs/heads/main", "before": r0["sha"],
                   "after": prev["sha"], "timestamp": iso(base + dt.timedelta(hours=1 * n_early, minutes=5))})
    late = mk("f" * 40, late_date, "late delivery", [prev["sha"]]); commits.append(late)
    pushes.append({"id": 102, "activity_type": "push", "ref": "refs/heads/main", "before": prev["sha"],
                   "after": late["sha"], "timestamp": "2026-12-01T10:00:00Z"})
    cre = [{"id": 1, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": Z,
            "after": r0["sha"], "timestamp": "2018-03-10T10:00:05Z"}]
    by_sha = {c["sha"]: c for c in commits}
    desc = list(reversed(commits))
    graph = {c["sha"]: (scan.ts(c["commit"]["committer"]["date"]), [p["sha"] for p in c["parents"]],
                        scan.ts(c["commit"]["author"]["date"]), c["commit"]["tree"]["sha"]) for c in commits}
    def ancestors(sha):
        out, stack = set(), [sha]
        while stack:
            s = stack.pop()
            if s in out or s not in by_sha:
                continue
            out.add(s); stack.extend(p["sha"] for p in by_sha[s]["parents"])
        return out
    def fake(path, headers=False, token=None):
        res, hdr = [], {"Link": ""}
        if path == f"/repos/{repo}":
            res = {"created_at": "2018-03-10T09:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"):
            pg = int(path.split("&page=")[1].split("&")[0]) if "&page=" in path else 1
            res = desc[(pg - 1) * 100: pg * 100]; last = (len(desc) + 99) // 100
            if pg == 1 and last > 1:
                hdr = {"Link": f'<https://api.github.com/repos/{repo}/commits?per_page=100&page={last}>; rel="last"'}
        elif path.startswith(f"/repos/{repo}/commits?sha="):
            tip = path.split("sha=")[1].split("&")[0]
            rows = sorted((by_sha[s] for s in ancestors(tip)), key=lambda c: c["commit"]["committer"]["date"], reverse=True)
            res = rows[:100]
            if len(rows) > 100:
                hdr = {"Link": f'<https://api.github.com/repos/{repo}/commits?sha={tip}&per_page=100&page=2>; rel="next"'}
        elif path.startswith(f"/repos/{repo}/compare/"):
            b, t = path.rsplit("/", 1)[1].split("...")
            rows = sorted((by_sha[s] for s in ancestors(t) - ancestors(b)), key=lambda c: c["commit"]["committer"]["date"])
            res = {"status": "ahead" if rows else "identical", "ahead_by": len(rows), "total_commits": len(rows),
                   "commits": rows[-250:]}
        elif path.startswith(f"/repos/{repo}/git/commits/"):
            c = by_sha.get(path.rsplit("/", 1)[1]); res = c["commit"] if c else None
        elif "activity_type=branch_creation" in path:
            res = cre
        elif "activity_type=push" in path:
            res = pushes
        elif "/activity?direction=asc&per_page=1" in path:
            res = cre
        return (res, hdr) if headers else res
    o = scan.api, scan._default_api, scan._arrival_graph
    try:
        scan.api = scan._default_api = fake
        scan._arrival_graph = (lambda n, t, no_data=None: graph) if graph_available else (lambda n, t, no_data=None: {})
        return scan.scan(repo, check_external=False)
    finally:
        scan.api, scan._default_api, scan._arrival_graph = o
f = run("2018-06-01T10:00:00Z", graph_available=False)
c = run("2018-06-01T10:00:00Z", graph_available=True)
h = run("2026-11-30T10:00:00Z", graph_available=False)
print("forger, git graph unavailable (2018-06-01 commit pushed 2026-12-01):", f["verdict"])
print("control, same forger with the git graph:                          ", c["verdict"])
print("honest twin, git graph unavailable (2026-11-30 commit):           ", h["verdict"])
for label, r in (("forger", f), ("honest", h)):
    for n in r.get("no_data", []):
        if "B7" in n:
            print(f"  {label} no_data: {n}")
faithful = c["verdict"] in ("UNSUPPORTED", "CONTRADICTED")
if not faithful:
    print("SETUP FAILURE: the control is not caught with the graph, so the stub does not reproduce B7")
    sys.exit(2)
ok = f["verdict"] != "CORROBORATED" and h["verdict"] not in ("UNSUPPORTED", "CONTRADICTED")
sys.exit(0 if ok else 1)
