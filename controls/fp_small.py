"""Second control for B1 (re-dated twin) and B6 (stale force-pushed tip): ordinary small repos.

Takes the random-ID sample from fp_random.json plus a fresh random draw, lists each
repo's force-pushes from the activity log, and applies the same pairing as fp_forcepush.py.
Also records, per repo, how far back the activity log reaches.

Reads only public data. Usage: GH_TOKEN=... python fp_small.py <random.json> <out.json> [extra_offsets]
"""
import collections
import datetime as dt
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

TOKEN = os.environ["GH_TOKEN"]
SRC, OUT = sys.argv[1], sys.argv[2]
EXTRA = int(sys.argv[3]) if len(sys.argv) > 3 else 0
random.seed(20261210)
calls = 0
DAY = 86400


def api(path):
    global calls
    req = urllib.request.Request("https://api.github.com" + path, headers={
        "Authorization": "Bearer " + TOKEN, "Accept": "application/vnd.github+json",
        "User-Agent": "repo-date-audit", "X-GitHub-Api-Version": "2022-11-28"})
    for attempt in range(3):
        try:
            calls += 1
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                if e.headers.get("X-RateLimit-Remaining") == "0":
                    raise SystemExit("rate limit exhausted")
                time.sleep(30)
                continue
            return None
        except Exception:
            time.sleep(3)
    return None


def ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


names = [r["repo"] for r in json.load(open(SRC)) if r.get("commits_read")]
for _ in range(EXTRA):
    page = api(f"/repositories?since={random.randint(1, 1_100_000_000)}") or []
    names += [r["full_name"] for r in page if not r.get("fork")][:6]
names = list(dict.fromkeys(names))
print(f"{len(names)} repos to check", flush=True)


def scan(name):
    acts = api(f"/repos/{name}/activity?activity_type=force_push&per_page=100")
    out = {"repo": name, "log_readable": acts is not None, "force_pushes": len(acts or []), "pairs": []}
    for a in (acts or [])[:30]:
        b = api(f"/repos/{name}/git/commits/{a['before']}")
        n = api(f"/repos/{name}/git/commits/{a['after']}")
        row = {"ref": a["ref"], "time": a["timestamp"], "before_found": bool(b), "after_found": bool(n),
               "before": a["before"], "after": a["after"]}
        if b and n:
            row.update({
                "same_tree": b["tree"]["sha"] == n["tree"]["sha"],
                "same_message": b["message"] == n["message"],
                "d_author": ts(n["author"]["date"]) - ts(b["author"]["date"]),
                "d_committer": ts(n["committer"]["date"]) - ts(b["committer"]["date"]),
                "tip_age_at_push": ts(a["timestamp"]) - ts(n["committer"]["date"]),
                "after_is_parent_of_before": any(p["sha"] == a["after"] for p in b.get("parents", [])),
                "before_msg": b["message"][:70], "after_msg": n["message"][:70],
                "after_committer": n["committer"]["date"], "before_committer": b["committer"]["date"],
            })
        out["pairs"].append(row)
    return out


with ThreadPoolExecutor(8) as pool:
    res = list(pool.map(scan, names))
json.dump(res, open(OUT, "w"), indent=0)

readable = [r for r in res if r["log_readable"]]
withfp = [r for r in readable if r["force_pushes"]]
pairs = [dict(p, repo=r["repo"]) for r in res for p in r["pairs"]]
both = [p for p in pairs if p["before_found"] and p["after_found"]]
print(f"\nrepos: {len(res)}; activity log readable: {len(readable)}; repos with any force-push: {len(withfp)} ({100*len(withfp)/max(1,len(readable)):.1f}%); API calls: {calls}")
print(f"force-pushes paired: {len(pairs)}; replaced tip still served: {sum(p['before_found'] for p in pairs)}; both ends readable: {len(both)}")
same = [p for p in both if p["same_tree"]]
sm = [p for p in same if p["same_message"]]
print(f"same tree: {len(same)}; same tree + same message: {len(sm)}")
print(f"B1 (same tree, same message, committer date moved back): {sum(p['d_committer'] < 0 for p in sm)}")
print(f"   same tree + same message, author date moved back: {sum(p['d_author'] < 0 for p in sm)}")
ages = sorted(p["tip_age_at_push"] / DAY for p in both)
if ages:
    print("tip age at push (days): median %.4f  p90 %.2f  max %.1f" % (ages[len(ages)//2], ages[int(.9*len(ages))], ages[-1]))
for d in (1, 7, 30, 365):
    hits = [p for p in both if p["tip_age_at_push"] > d * DAY]
    print(f"B6 tip older than {d:3d} day(s) at push: {len(hits)} of {len(both)}; of those the new tip is the old tip's parent (a plain undo): {sum(p['after_is_parent_of_before'] for p in hits)}")
print("\n--- every pair with a tip older than 7 days at push, or B1 shape:")
for p in sorted(both, key=lambda p: -p["tip_age_at_push"]):
    b1 = p["same_tree"] and p["same_message"] and p["d_committer"] < 0
    if p["tip_age_at_push"] > 7 * DAY or b1:
        print(f"  {p['repo'][:38]:38s} push={p['time'][:10]} new tip dated={p['after_committer'][:10]} age={p['tip_age_at_push']/DAY:8.1f}d same_tree={p['same_tree']} same_msg={p['same_message']} d_committer={p['d_committer']/DAY:9.1f}d undo={p['after_is_parent_of_before']} B1={b1}")
        print(f"       before: {p['before_msg']!r}  after: {p['after_msg']!r}")
