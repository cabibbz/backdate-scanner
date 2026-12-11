"""Variants of open_probe/item11_graph_unavailable_check.py for reviewing the round-17 fix.
Run from the project root: python -B claude_probe/item11_variants_check.py (Claude, 2026-12-11; review of Codex round 17).
All runs have the git graph UNAVAILABLE. Each variant: forger (late commit dated 2018-06-01) must not be
CORROBORATED; honest twin (dated 2026-11-30) must not be UNSUPPORTED or CONTRADICTED."""
import datetime as dt, os, sys
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, root); sys.dont_write_bytecode = True
import scan
Z = "0" * 40
def mk(sha, date, msg, parents=(), gh=False):
    return {"sha": sha, "parents": [{"sha": p} for p in parents], "html_url": "",
            "commit": {"author": {"date": date, "name": "Dev", "email": "dev@example.org"},
                       "committer": {"date": date, "name": "GitHub" if gh else "Dev",
                                     "email": "noreply@github.com" if gh else "dev@example.org"},
                       "message": msg, "tree": {"sha": "t_" + sha[:8]},
                       "verification": {"verified": gh, "reason": "valid" if gh else "unsigned"}}}
iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")
def run(variant, late_date, graph_available=False):
    repo = "x/v"
    seq = iter(range(2, 10 ** 6))
    nid = lambda: f"{next(seq):040x}"
    r0 = mk("0" * 39 + "1", "2018-03-10T10:00:00Z", "Initial commit", gh=True)
    commits, prev, pushes, prm, fps = [r0], r0, [], [], []
    t = dt.datetime(2018, 3, 10, 10, 0, tzinfo=dt.timezone.utc)
    n_early = 300
    for i in range(n_early):
        t += dt.timedelta(hours=1); c = mk(nid(), iso(t), f"work {i}", [prev["sha"]]); commits.append(c); prev = c
    pushes.append({"activity_type": "push", "before": r0["sha"], "after": prev["sha"], "timestamp": iso(t + dt.timedelta(minutes=5))})
    T26 = dt.datetime(2026, 12, 1, 10, 0, tzinfo=dt.timezone.utc)
    def push(before, after, when, kind="push"):
        ev = {"activity_type": kind, "before": before, "after": after, "timestamp": iso(when)}
        (prm if kind == "pr_merge" else fps if kind == "force_push" else pushes).append(ev)
    if variant == "bundle":          # the late commit plus 300 fresh commits arrive in ONE push (range > 250)
        late = mk("f" * 40, late_date, "late", [prev["sha"]]); commits.append(late); top = late
        for i in range(300):
            c = mk(nid(), iso(T26 - dt.timedelta(minutes=300 - i)), f"fresh {i}", [top["sha"]]); commits.append(c); top = c
        push(prev["sha"], top["sha"], T26)
    elif variant == "many_pushes":   # 40 small 2026 pushes; the late commit arrives in push #20
        top = prev
        for i in range(40):
            when = T26 + dt.timedelta(hours=i)
            if i == 20:
                c = mk("f" * 40, late_date, "late", [top["sha"]])
            else:
                c = mk(nid(), iso(when - dt.timedelta(minutes=1)), f"fresh {i}", [top["sha"]])
            commits.append(c); push(top["sha"], c["sha"], when); top = c
    elif variant == "pr_merge":      # the late commit arrives through a PR merge
        late = mk("f" * 40, late_date, "late", [prev["sha"]]); commits.append(late)
        m = mk(nid(), iso(T26), "Merge pull request #7", [prev["sha"], late["sha"]], gh=True); commits.append(m)
        push(prev["sha"], m["sha"], T26 + dt.timedelta(seconds=5), "pr_merge")
    elif variant == "force_push":    # a force push re-delivers the history with the late commit on top
        late = mk("f" * 40, late_date, "late", [prev["sha"]]); commits.append(late)
        stub = mk(nid(), iso(T26 - dt.timedelta(days=2)), "scratch", [prev["sha"]]); commits.append(stub)
        push(prev["sha"], stub["sha"], T26 - dt.timedelta(days=2))
        push(stub["sha"], late["sha"], T26, "force_push")
    for i, e in enumerate(pushes + prm + fps):
        e.update(id=100 + i, ref="refs/heads/main")
    cre = [{"id": 1, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": Z, "after": r0["sha"], "timestamp": "2018-03-10T10:00:05Z"}]
    by_sha = {c["sha"]: c for c in commits}
    head = (prm or fps or pushes)[-1]["after"] if variant != "many_pushes" else pushes[-1]["after"]
    def anc(sha):
        out, st = set(), [sha]
        while st:
            s = st.pop()
            if s in out or s not in by_sha: continue
            out.add(s); st.extend(p["sha"] for p in by_sha[s]["parents"])
        return out
    live = sorted((by_sha[s] for s in anc(head)), key=lambda c: c["commit"]["committer"]["date"], reverse=True)
    graph = {c["sha"]: (scan.ts(c["commit"]["committer"]["date"]), [p["sha"] for p in c["parents"]],
                        scan.ts(c["commit"]["author"]["date"]), c["commit"]["tree"]["sha"]) for c in commits}
    def page(rows, path, per=100):
        n = int(path.split("&page=")[1].split("&")[0]) if "&page=" in path else 1
        last = (len(rows) + per - 1) // per
        base = path.split("&page=")[0]
        hdr = {"Link": f'<https://api.github.com{base}&page={n + 1}>; rel="next", <https://api.github.com{base}&page={last}>; rel="last"'} if n < last else {"Link": ""}
        return rows[(n - 1) * per: n * per], hdr
    def fake(path, headers=False, token=None):
        res, hdr = [], {"Link": ""}
        if path == f"/repos/{repo}":
            res = {"created_at": "2018-03-10T09:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"):
            res, hdr = page(live, path)
        elif path.startswith(f"/repos/{repo}/commits?sha="):
            tip = path.split("sha=")[1].split("&")[0]
            rows = sorted((by_sha[s] for s in anc(tip)), key=lambda c: c["commit"]["committer"]["date"], reverse=True)
            res, hdr = page(rows, path)
        elif path.startswith(f"/repos/{repo}/compare/"):
            spec = path.rsplit("/", 1)[1].split("?")[0]; b, tp = spec.split("...")
            rows = sorted((by_sha[s] for s in anc(tp) - anc(b)), key=lambda c: c["commit"]["committer"]["date"])
            if "page=" in path:   # paginated compare, 100 per page, like GitHub's documented pagination
                n = int(path.split("page=")[1].split("&")[0]); per = int(path.split("per_page=")[1].split("&")[0]) if "per_page=" in path else 250
                res = {"status": "ahead" if rows else "identical", "ahead_by": len(rows), "behind_by": 0, "total_commits": len(rows), "commits": rows[(n - 1) * per: n * per]}
            else:
                res = {"status": "ahead" if rows else "identical", "ahead_by": len(rows), "behind_by": 0, "total_commits": len(rows), "commits": rows[-250:]}
        elif path.startswith(f"/repos/{repo}/git/commits/"):
            c = by_sha.get(path.rsplit("/", 1)[1]); res = c["commit"] if c else None
        elif "activity_type=branch_creation" in path: res = cre
        elif "activity_type=pr_merge" in path: res = prm
        elif "activity_type=force_push" in path: res = fps
        elif "activity_type=push" in path:
            off = int(path.split("after=")[1].split("&")[0]) if "after=" in path else 0
            res = pushes[off:off + 100]
            if off + 100 < len(pushes):
                hdr = {"Link": f'<https://api.github.com/repos/{repo}/activity?activity_type=push&ref=main&direction=asc&per_page=100&after={off + 100}>; rel="next"'}
        elif "/activity?direction=asc&per_page=1" in path: res = cre
        return (res, hdr) if headers else res
    o = scan.api, scan._default_api, scan._arrival_graph
    try:
        scan.api = scan._default_api = fake
        scan._arrival_graph = (lambda n, t, no_data=None: graph) if graph_available else (lambda n, t, no_data=None: {})
        return scan.scan(repo, check_external=False)
    finally:
        scan.api, scan._default_api, scan._arrival_graph = o
bad = 0
for v in ("bundle", "many_pushes", "pr_merge", "force_push"):
    f, c, h = run(v, "2018-06-01T10:00:00Z"), run(v, "2018-06-01T10:00:00Z", True), run(v, "2026-11-30T10:00:00Z")
    okf = f["verdict"] != "CORROBORATED"; okh = h["verdict"] not in ("UNSUPPORTED", "CONTRADICTED")
    bad += (not okf) + (not okh)
    print(f"{v:12s} forger(no graph) {f['verdict']:26s} {'ok' if okf else 'FAIL'} | control(graph) {c['verdict']:26s} | honest(no graph) {h['verdict']:26s} {'ok' if okh else 'FAIL'}")
sys.exit(1 if bad else 0)
