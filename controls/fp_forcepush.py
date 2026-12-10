"""Control experiment for signal B1 (re-dated twin).

Question: on ordinary force-pushes in active public repos, how often do the
replaced tip and the new tip have the SAME tree, and when they do, which way
and how far do the author and committer dates move?

Reads only public data. Usage: GH_TOKEN=... python fp_forcepush.py <out.json>
"""
import collections
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

TOKEN = os.environ["GH_TOKEN"]
OUT = sys.argv[1]
REPOS = [
    "cli/cli", "astral-sh/uv", "astral-sh/ruff", "vercel/next.js", "microsoft/vscode",
    "pytorch/pytorch", "huggingface/transformers", "grafana/grafana", "denoland/deno",
    "withastro/astro", "hashicorp/terraform", "supabase/supabase", "home-assistant/core",
    "tailwindlabs/tailwindcss", "sveltejs/svelte",
]
PER_REPO = 60
calls = 0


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


def pair(job):
    repo, a = job
    b = api(f"/repos/{repo}/git/commits/{a['before']}")
    n = api(f"/repos/{repo}/git/commits/{a['after']}")
    row = {"repo": repo, "ref": a["ref"], "time": a["timestamp"],
           "actor": (a.get("actor") or {}).get("login"),
           "before_found": bool(b), "after_found": bool(n)}
    if b and n:
        row.update({
            "same_tree": b["tree"]["sha"] == n["tree"]["sha"],
            "same_message": b["message"] == n["message"],
            "same_author_email": b["author"]["email"] == n["author"]["email"],
            "d_author": ts(n["author"]["date"]) - ts(b["author"]["date"]),
            "d_committer": ts(n["committer"]["date"]) - ts(b["committer"]["date"]),
            "before_author_vs_committer": ts(b["committer"]["date"]) - ts(b["author"]["date"]),
            "after_committer_vs_push": ts(a["timestamp"]) - ts(n["committer"]["date"]),
            "after_author_eq_committer": n["author"]["date"] == n["committer"]["date"],
            "before": a["before"], "after": a["after"],
        })
    return row


jobs = []
for repo in REPOS:
    acts = api(f"/repos/{repo}/activity?activity_type=force_push&per_page=100") or []
    jobs += [(repo, a) for a in acts[:PER_REPO]]
    print(f"{repo}: {min(len(acts), PER_REPO)} force-pushes queued ({len(acts)} listed)", flush=True)
with ThreadPoolExecutor(8) as pool:
    rows = list(pool.map(pair, jobs))
json.dump(rows, open(OUT, "w"), indent=0)

both = [r for r in rows if r["before_found"] and r["after_found"]]
print(f"\nforce-pushes read: {len(rows)}; replaced tip still served: {sum(r['before_found'] for r in rows)}; both ends readable: {len(both)}; API calls: {calls}")
same = [r for r in both if r["same_tree"]]
print(f"same tree at both tips: {len(same)} of {len(both)} ({100*len(same)/max(1,len(both)):.0f}%)")


def bucket(d):
    a = abs(d)
    size = "0" if a == 0 else "<1h" if a < 3600 else "<1d" if a < 86400 else "<30d" if a < 30 * 86400 else ">=30d"
    return ("back " if d < 0 else "fwd " if d > 0 else "") + size


for label, group in (("SAME TREE", same), ("DIFFERENT TREE", [r for r in both if not r["same_tree"]])):
    print(f"\n--- {label}: {len(group)} pairs")
    for key in ("d_author", "d_committer"):
        c = collections.Counter(bucket(r[key]) for r in group)
        print(f"  {key:12s}", dict(sorted(c.items())))
    print("  same message:", sum(r["same_message"] for r in group), "| same author email:", sum(r["same_author_email"] for r in group))

print("\n--- same tree AND committer date moved BACK (the shape a re-dating has):")
hits = [r for r in same if r["d_committer"] < 0]
print(len(hits), "pairs")
for r in sorted(hits, key=lambda r: r["d_committer"])[:25]:
    print(f"  {r['repo']} {r['ref'].replace('refs/heads/','')[:40]} actor={r['actor']} d_committer={r['d_committer']/86400:.2f}d d_author={r['d_author']/86400:.2f}d same_msg={r['same_message']} after a==c:{r['after_author_eq_committer']} push-after_committer={r['after_committer_vs_push']/86400:.2f}d")
print("\n--- any pair (either tree) where the new tip's committer date is more than 1 day BEFORE the push that delivered it:")
old = [r for r in both if r["after_committer_vs_push"] > 86400]
print(len(old), "of", len(both))
c = collections.Counter("<7d" if r["after_committer_vs_push"] < 7 * 86400 else "<90d" if r["after_committer_vs_push"] < 90 * 86400 else "<1y" if r["after_committer_vs_push"] < 365 * 86400 else ">=1y" for r in old)
print("  ", dict(c))
