"""Honest look-alike for Hermes's E3b part B fix (a336810): a date-preserving history rewrite
(git filter-repo to drop a leaked file, mailmap fix, relicense) force-pushed today. Every rewritten
commit keeps its original author and committer dates, and the originals arrived on time in 2023.
Must NOT become UNSUPPORTED. Run from the project root: python -B hermes_probe/claude_filter_repo_rewrite_check.py (Claude, 2026-12-10)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); sys.dont_write_bytecode = True
import scan
Z = "0" * 40
def mk(sha, date, msg, parents=()):
    return {"sha": sha, "parents": [{"sha": p} for p in parents], "html_url": "",
            "commit": {"author": {"date": date, "name": "Dev", "email": "dev@example.org"},
                       "committer": {"date": date, "name": "Dev", "email": "dev@example.org"},
                       "message": msg, "tree": {"sha": "t_" + sha[:8]},
                       "verification": {"verified": False, "reason": "unsigned"}}}
dates = ["2023-06-23T19:00:00Z", "2023-07-20T12:00:00Z", "2023-08-18T17:00:00Z"]
old, new, po, pn = [], [], (), ()
for i, d in enumerate(dates):
    o = mk(f"{i+1:040x}", d, f"PR {14+i}", po); old.append(o); po = (o["sha"],)
    n = mk(f"{i+0xa1:040x}", d, f"PR {14+i}", pn); new.append(n); pn = (n["sha"],)
cre = [{"id": 1, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": Z, "after": old[0]["sha"], "timestamp": "2023-06-23T19:05:00Z"}]
pushes = [{"id": 10 + i, "activity_type": "push", "ref": "refs/heads/main", "before": old[i-1]["sha"], "after": old[i]["sha"],
           "timestamp": dates[i].replace(":00:00Z", ":05:00Z")} for i in (1, 2)]
fp = [{"id": 99, "activity_type": "force_push", "ref": "refs/heads/main", "before": old[2]["sha"], "after": new[2]["sha"], "timestamp": "2026-12-09T10:00:00Z"}]
allc = old + new
by = {c["sha"]: c for c in allc}
def anc(sha):
    out, st, seen = [], [sha], set()
    while st:
        s = st.pop()
        if s in seen or s not in by: continue
        seen.add(s); out.append(by[s]); st.extend(p["sha"] for p in by[s]["parents"])
    return sorted(out, key=lambda c: c["commit"]["committer"]["date"], reverse=True)
graph = {c["sha"]: (scan.ts(c["commit"]["committer"]["date"]), [p["sha"] for p in c["parents"]], scan.ts(c["commit"]["author"]["date"])) for c in allc}
def fake(path, headers=False, token=None):
    res = []
    if path == "/repos/h/r": res = {"created_at": "2023-06-23T18:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
    elif path.startswith("/repos/h/r/commits?per_page=100"): res = anc(new[2]["sha"])
    elif path.startswith("/repos/h/r/commits?sha="): res = anc(path.split("sha=")[1].split("&")[0])
    elif path.startswith("/repos/h/r/git/commits/"):
        c = by.get(path.rsplit("/", 1)[1]); res = c["commit"] if c else None
    elif path.startswith("/repos/h/r/commits/"):
        res = by.get(path.rsplit("/", 1)[1].split("?")[0])
    elif path.startswith("/repos/h/r/compare/"): res = {"_orphan": True}
    elif "activity_type=force_push" in path: res = fp
    elif "activity_type=branch_creation" in path: res = cre
    elif "activity_type=push" in path: res = pushes
    elif "/activity?direction=asc&per_page=1" in path: res = cre
    return (res, {"Link": ""}) if headers else res
o = scan.api, scan._default_api, scan._arrival_graph
try:
    scan.api = scan._default_api = fake; scan._arrival_graph = lambda n, t: graph
    r = scan.scan("h/r", check_external=False)
finally:
    scan.api, scan._default_api, scan._arrival_graph = o
print("honest date-preserving rewrite force-pushed today:", r["verdict"])
for n in r["notes"]:
    if "B7" in n or "withheld" in n: print("  note:", n[:200])
sys.exit(0 if r["verdict"] not in ("UNSUPPORTED", "CONTRADICTED") else 1)
