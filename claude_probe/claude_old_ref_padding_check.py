"""Attack on Hermes's item-10 fix (a47e929): the replaced ref's log is read NEWEST-first (2 x 100), and the
`before` of the oldest event read is treated as "present before /activity logging began". On a pre-2023 repo,
push backdated history to `master` in 2026, bury that push under 200 fresh pushes, then create `main` from it.
Run from the project root: python -B hermes_probe/claude_old_ref_padding_check.py (Claude, 2026-12-10)."""
import datetime as dt, os, sys, urllib.parse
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
def run(backdated):
    r0 = mk("a" * 40, "2020-01-02T10:00:00Z", "Initial commit", gh=True)
    bdate = "2021-03-01T10:00:00Z" if backdated else "2026-10-30T10:00:00Z"
    b = mk("b" * 40, bdate, "the real work", [r0["sha"]])
    commits, prev, pushes = [r0, b], b, []
    pushes.append({"id": 1000, "activity_type": "push", "ref": "refs/heads/master", "before": r0["sha"], "after": b["sha"],
                   "timestamp": "2026-11-01T10:00:00Z"})
    base = dt.datetime(2026, 11, 2, 10, 0, tzinfo=dt.timezone.utc)
    for i in range(1, 201):
        d = (base + dt.timedelta(hours=3 * i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        c = mk(f"{i:040x}", d, f"tweak {i}", [prev["sha"]]); commits.append(c)
        pushes.append({"id": 1000 + i, "activity_type": "push", "ref": "refs/heads/master", "before": prev["sha"],
                       "after": c["sha"], "timestamp": d}); prev = c
    tip = prev
    cre = [{"id": 5000, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": Z, "after": tip["sha"],
            "timestamp": "2026-12-01T10:00:00Z"}]
    dels = [{"id": 5001, "activity_type": "branch_deletion", "ref": "refs/heads/master", "before": tip["sha"], "after": Z,
             "timestamp": "2026-12-01T10:00:05Z"}]
    by = {c["sha"]: c for c in commits}
    desc = sorted(commits, key=lambda c: c["commit"]["committer"]["date"], reverse=True)
    graph = {c["sha"]: (scan.ts(c["commit"]["committer"]["date"]), [p["sha"] for p in c["parents"]],
                        scan.ts(c["commit"]["author"]["date"])) for c in commits}
    def page(rows, path, hdr_base):
        q = urllib.parse.parse_qs(path.split("?", 1)[1]); off = int(q.get("after", ["0"])[0])
        per = int(q.get("per_page", ["30"])[0]); res = rows[off:off + per]; hdr = {"Link": ""}
        if off + per < len(rows):
            hdr = {"Link": f'<https://api.github.com/repos/x/r/activity?{hdr_base}&after={off + per}>; rel="next"'}
        return res, hdr
    def fake(path, headers=False, token=None):
        res, hdr = [], {"Link": ""}
        if path == "/repos/x/r":
            res = {"created_at": "2020-01-01T00:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith("/repos/x/r/commits?per_page=100"):
            pg = int(path.split("&page=")[1].split("&")[0]) if "&page=" in path else 1
            res = desc[(pg - 1) * 100: pg * 100]; last = (len(desc) + 99) // 100
            if pg == 1 and last > 1:
                hdr = {"Link": f'<https://api.github.com/repos/x/r/commits?per_page=100&page={last}>; rel="last"'}
        elif path.startswith("/repos/x/r/commits?sha="):
            res = desc[:100]
        elif path.startswith("/repos/x/r/git/commits/"):
            c = by.get(path.rsplit("/", 1)[1]); res = c["commit"] if c else None
        elif "/activity?" in path:
            q = urllib.parse.parse_qs(path.split("?", 1)[1])
            at, ref, direction = q.get("activity_type", [None])[0], q.get("ref", [None])[0], q.get("direction", ["desc"])[0]
            if at == "branch_creation": res = cre
            elif at == "branch_deletion": res = dels
            elif at in (None, "push") and ref in ("master", "refs/heads/master"):
                rows = sorted(pushes, key=lambda e: e["timestamp"], reverse=(direction == "desc"))
                res, hdr = page(rows, path, path.split("?", 1)[1].split("&after=")[0])
            elif at is None and ref is None and direction == "asc" and q.get("per_page") == ["1"]:
                res = [pushes[0]]
        return (res, hdr) if headers else res
    o = scan.api, scan._default_api, scan._arrival_graph
    try:
        scan.api = scan._default_api = fake; scan._arrival_graph = lambda n, t: graph
        return scan.scan("x/r", check_external=False)
    finally:
        scan.api, scan._default_api, scan._arrival_graph = o
f, h = run(True), run(False)
print("forger (2021-dated work pushed to master 2026-11-01, buried under 200 pushes, renamed):", f["verdict"])
print("honest twin (same shape, work dated 2026-10-30):                                    ", h["verdict"])
for n in f["notes"]:
    if "prior ref" in n or "re-delivered" in n or n.startswith("B7"): print("  forger note:", n[:180])
sys.exit(0 if f["verdict"] not in ("CORROBORATED", "CONSISTENT, NOT CONFIRMED") else 1)
