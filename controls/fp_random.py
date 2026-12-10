"""Base rates of the weak date signals on a random sample of public repos.

Sample: repos drawn uniformly by repository ID (GET /repositories?since=<random>),
forks excluded. For each repo: creation date, oldest commit, newest 100 commits,
and the creation date of the account GitHub links to the oldest commit.

Reads only public data. Usage: GH_TOKEN=... python fp_random.py <out.json> [n_offsets]
"""
import collections
import datetime as dt
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.request
import threading
from concurrent.futures import ThreadPoolExecutor

TOKEN = os.environ["GH_TOKEN"]
OUT = sys.argv[1]
N_OFFSETS = int(sys.argv[2]) if len(sys.argv) > 2 else 110
PER_OFFSET = 3
MAX_ID = 1_100_000_000
random.seed(20261209)
calls = 0


def api(path, want_headers=False):
    global calls
    req = urllib.request.Request("https://api.github.com" + path, headers={
        "Authorization": "Bearer " + TOKEN, "Accept": "application/vnd.github+json",
        "User-Agent": "repo-date-audit", "X-GitHub-Api-Version": "2022-11-28"})
    for attempt in range(3):
        try:
            calls += 1
            with urllib.request.urlopen(req, timeout=30) as r:
                data = json.load(r)
                return (data, r.headers) if want_headers else data
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                if e.headers.get("X-RateLimit-Remaining") == "0":
                    raise SystemExit("rate limit exhausted")
                time.sleep(30)
                continue
            return (None, None) if want_headers else None
        except Exception:
            time.sleep(3)
    return (None, None) if want_headers else None


def ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


users = {}


def user_created(login):
    if login not in users:
        u = api(f"/users/{login}")
        users[login] = ts(u["created_at"]) if u and u.get("created_at") else None
    return users[login]


DAY = 86400


def scan(stub):
    name = stub["full_name"]
    repo = api(f"/repos/{name}")
    if not repo:
        return None
    newest, headers = api(f"/repos/{name}/commits?per_page=100", want_headers=True)
    row = {"repo": name, "id": repo["id"], "created": repo["created_at"], "size": repo.get("size"),
           "stars": repo.get("stargazers_count"), "commits_read": 0}
    if not newest:
        row["empty"] = True
        return row
    # oldest commit: last page of a one-per-page listing
    one, h1 = api(f"/repos/{name}/commits?per_page=1", want_headers=True)
    total = 1
    m = re.search(r'[?&]page=(\d+)>; rel="last"', (h1.get("Link") or "") if h1 else "")
    if m:
        total = int(m.group(1))
    oldest = one[0] if one else newest[-1]
    if total > 1:
        last = api(f"/repos/{name}/commits?per_page=1&page={total}")
        if last:
            oldest = last[0]
    created = ts(repo["created_at"])
    oc = oldest["commit"]
    o_author, o_committer = ts(oc["author"]["date"]), ts(oc["committer"]["date"])
    row.update({"total_commits": total, "commits_read": len(newest),
                "oldest_author": oc["author"]["date"], "oldest_committer": oc["committer"]["date"],
                "oldest_before_repo_days": (created - o_committer) / DAY,
                "oldest_msg": oc["message"][:160]})
    login = (oldest.get("author") or {}).get("login")
    if login:
        uc = user_created(login)
        if uc:
            row["author_account_after_commit_days"] = (uc - o_author) / DAY
    dates = {c["sha"]: (ts(c["commit"]["author"]["date"]), ts(c["commit"]["committer"]["date"])) for c in newest}
    row["author_ne_committer"] = sum(1 for a, c in dates.values() if a != c)
    row["author_1d_before_committer"] = sum(1 for a, c in dates.values() if c - a > DAY)
    row["author_after_committer"] = sum(1 for a, c in dates.values() if a - c > 300)
    viol = 0
    for c in newest:
        for p in c["parents"]:
            if p["sha"] in dates and dates[p["sha"]][1] - dates[c["sha"]][1] > 300:
                viol += 1
    row["committer_before_parent"] = viol
    allc = [c for _, c in dates.values()] + [o_committer]
    now = time.time()
    row["future"] = sum(1 for c in allc if c > now + DAY)
    row["before_git"] = sum(1 for c in allc if c < 1112832000)       # 2005-04-07
    row["web_commits"] = sum(1 for c in newest if (c["commit"]["committer"]["name"] == "GitHub" and c["commit"]["verification"]["verified"]))
    row["signed"] = sum(1 for c in newest if c["commit"]["verification"]["verified"])
    days = collections.Counter(dt.datetime.utcfromtimestamp(c).date() for _, c in dates.values())
    row["distinct_days"] = len(days)
    row["all_one_day_20plus"] = len(newest) >= 20 and len(days) == 1
    row["jan1"] = sum(1 for d in days.elements() if d.month == 1 and d.day == 1)
    row["svn_marker"] = any("git-svn-id:" in c["commit"]["message"] for c in newest) or "git-svn-id:" in oc["message"]
    return row


stubs = []
for i in range(N_OFFSETS):
    since = random.randint(1, MAX_ID)
    page = api(f"/repositories?since={since}") or []
    stubs += [r for r in page if not r.get("fork")][:PER_OFFSET]
print(f"{len(stubs)} repos drawn from {N_OFFSETS} random ID offsets", flush=True)
with ThreadPoolExecutor(8) as pool:
    rows = [r for r in pool.map(scan, stubs) if r]
json.dump(rows, open(OUT, "w"), indent=0)

full = [r for r in rows if r.get("commits_read")]
n = len(full)
print(f"\nrepos sampled: {len(rows)}; with commits: {n}; empty: {len(rows)-n}; API calls: {calls}")


def rate(label, pred, pool=None):
    pool = full if pool is None else pool
    k = sum(1 for r in pool if pred(r))
    print(f"  {label:62s} {k:4d} / {len(pool):4d} = {100*k/max(1,len(pool)):5.1f}%")
    return k


print("\nC9  oldest commit older than the repo:")
for d in (1, 30, 365):
    rate(f"by more than {d} day(s)", lambda r, d=d: r["oldest_before_repo_days"] > d)
linked = [r for r in full if "author_account_after_commit_days" in r]
print("C3  account linked to the oldest commit was created after that commit:")
for d in (1, 30, 365):
    rate(f"by more than {d} day(s)", lambda r, d=d: r["author_account_after_commit_days"] > d, linked)
print("D1  author and committer dates (newest 100 commits per repo):")
rate("any commit where they differ", lambda r: r["author_ne_committer"] > 0)
rate("any commit authored >1 day before it was committed", lambda r: r["author_1d_before_committer"] > 0)
rate("any commit authored >5 min AFTER it was committed", lambda r: r["author_after_committer"] > 0)
print("D2  committer date more than 5 min before a parent's:")
rate("any such commit", lambda r: r["committer_before_parent"] > 0)
print("D4/D5:")
rate("20+ commits all on one calendar day", lambda r: r["all_one_day_20plus"])
rate("any commit dated in the future", lambda r: r["future"] > 0)
rate("any commit dated before Git existed", lambda r: r["before_git"] > 0)
rate("any commit on 1 January", lambda r: r["jan1"] > 0)
print("anchors and markers:")
rate("at least one commit made on github.com (signed by GitHub)", lambda r: r["web_commits"] > 0)
rate("at least one verified signature", lambda r: r["signed"] > 0)
rate("git-svn-id marker", lambda r: r["svn_marker"])
sizes = collections.Counter("1" if r["total_commits"] == 1 else "2-9" if r["total_commits"] < 10 else "10-99" if r["total_commits"] < 100 else "100+" for r in full)
print("commit counts:", dict(sizes))

print("\n--- repos whose oldest commit predates the repo by more than a year (for hand classification):")
for r in sorted([r for r in full if r["oldest_before_repo_days"] > 365], key=lambda r: -r["oldest_before_repo_days"])[:40]:
    print(f"  {r['repo'][:45]:45s} created={r['created'][:10]} oldest={r['oldest_committer'][:10]} gap={r['oldest_before_repo_days']/365:.1f}y commits={r['total_commits']} acct_gap={r.get('author_account_after_commit_days','-')} msg={r['oldest_msg'][:50]!r}")
