"""E3c: Truncated default-branch push log must not freeze B7's lower bound and grant CORROBORATED
(Hermes, 2026-12-10). Run from the project root:
    python -B claude_probe/e3c_push_log_truncation_check.py
Exits 0 when the scanner catches both the 31st-push case (now within per_page=100) and the
>MAX_ACTIVITY_PAGES truncated-window case (with `Link: <...>; rel="next"` header), while keeping
honest complete histories CORROBORATED; exits 1 while fooled.

Shape citation:
  Real GitHub `/activity` cursor pagination returns `per_page=100` arrays plus a
  `Link: <https://api.github.com/repositories/.../activity?...&after=...>; rel="next"` header
  (verified in `test_interrupted_activity_cursor_is_truncated` and `MionKit/mion` in CODEX_REVIEW.md round 9).

Cases:
  1. 31st push (forger): 30 normal pushes in 2023-04 + 1 push in 2026-12 delivering a 2023-03-20 commit.
     Previously dropped past `per_page=30, max_pages=1` -> `CORROBORATED`. Now read in page 1 -> `UNSUPPORTED`.
  2. 31st push (honest): 30 normal pushes in 2023-04 + 1 push in 2026-12 delivering a 2026-12-08 commit.
     Must stay `CORROBORATED`.
  3. Truncated push log beyond MAX_ACTIVITY_PAGES (forger): 500 normal pushes in 2023-04 (5 full pages,
     last page returns `Link: <...>; rel="next"`), plus push #501 in 2026-12 delivering a 2023-03-20 commit
     (within 30 days of push #500's 2023-04 timestamp, so push-interval lower bound alone cannot flag it).
     Must NOT earn `CORROBORATED` (capped at `CONSISTENT, NOT CONFIRMED` with truncation recorded).
  4. Truncated push log (honest trade-off): same 500 pushes + honest 2026-12 commit in unread window.
     Cannot become `UNSUPPORTED` or `CONTRADICTED` (capped at `CONSISTENT, NOT CONFIRMED`).
"""
import datetime as dt
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scan

Z = "0" * 40


def mk(sha, date, msg, parents=(), gh_signed=False):
    committer_name = "GitHub" if gh_signed else "Dev"
    committer_email = "noreply@github.com" if gh_signed else "dev@example.org"
    verif = {"verified": True, "reason": "valid"} if gh_signed else {"verified": False, "reason": "unsigned"}
    return {
        "sha": sha,
        "parents": [{"sha": p} for p in parents],
        "html_url": "",
        "commit": {
            "author": {"date": date, "name": "Dev", "email": "dev@example.org"},
            "committer": {"date": date, "name": committer_name, "email": committer_email},
            "message": msg,
            "tree": {"sha": "t_" + sha[:8]},
            "verification": verif,
        },
    }


def run_case(num_early_pushes, late_commit_date):
    repo = f"x/e3c-{num_early_pushes}"
    r0 = mk("0" * 39 + "1", "2023-03-10T10:00:00Z", "init", gh_signed=True)
    commits = [r0]
    pushes = []
    prev = r0
    # Spread early pushes across March-April 2023 (all within 29 days of 2023-03-20)
    base_t = dt.datetime(2023, 3, 10, 10, 0, tzinfo=dt.timezone.utc)
    for i in range(1, num_early_pushes + 1):
        d = (base_t + dt.timedelta(minutes=30 * i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        c = mk(f"{i + 1:040x}", d, f"early {i}", [prev["sha"]])
        commits.append(c)
        pushes.append({
            "id": 100 + i,
            "activity_type": "push",
            "ref": "refs/heads/main",
            "before": prev["sha"],
            "after": c["sha"],
            "timestamp": d,
        })
        prev = c

    tail = mk("f" * 40, late_commit_date, "late delivery", [prev["sha"]])
    commits.append(tail)
    pushes.append({
        "id": 999999,
        "activity_type": "push",
        "ref": "refs/heads/main",
        "before": prev["sha"],
        "after": tail["sha"],
        "timestamp": "2026-12-09T10:00:00Z",
    })
    cre = [{
        "id": 1,
        "activity_type": "branch_creation",
        "ref": "refs/heads/main",
        "before": Z,
        "after": r0["sha"],
        "timestamp": "2023-03-10T10:05:00Z",
    }]

    # Newest-first commit list + complete graph (as _arrival_graph provides in live scans)
    all_desc = list(reversed(commits))
    graph = {
        c["sha"]: (scan.ts(c["commit"]["committer"]["date"]), [p["sha"] for p in c["parents"]], scan.ts(c["commit"]["author"]["date"]))
        for c in commits
    }

    def fake_api(path, headers=False, token=None):
        res = []
        hdr = {"Link": ""}
        if path == f"/repos/{repo}":
            res = {"created_at": "2023-03-10T09:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"):
            if "&page=" in path:
                pg = int(path.split("&page=")[1].split("&")[0])
            else:
                pg = 1
            start = (pg - 1) * 100
            res = all_desc[start:start + 100]
            last_pg = (len(all_desc) + 99) // 100
            if pg == 1 and last_pg > 1:
                hdr = {"Link": f'<https://api.github.com/repos/{repo}/commits?per_page=100&page={last_pg}>; rel="last"'}
        elif "activity_type=branch_creation" in path:
            res = cre
        elif "activity_type=push" in path:
            # Cursor pagination with per_page=100 and genuine Link: rel="next" headers
            offset = 0
            if "after=" in path:
                offset = int(path.split("after=")[1].split("&")[0])
            res = pushes[offset:offset + 100]
            if offset + 100 < len(pushes):
                hdr = {"Link": f'<https://api.github.com/repos/{repo}/activity?activity_type=push&ref=main&direction=asc&per_page=100&after={offset + 100}>; rel="next"'}
        elif "/activity?direction=asc&per_page=1" in path:
            res = cre
        return (res, hdr) if headers else res

    orig_api, orig_def, orig_ag = scan.api, scan._default_api, scan._arrival_graph
    try:
        scan.api = fake_api
        scan._default_api = fake_api
        scan._arrival_graph = lambda name, tips: graph
        return scan.scan(repo, check_external=False)
    finally:
        scan.api, scan._default_api, scan._arrival_graph = orig_api, orig_def, orig_ag


if __name__ == "__main__":
    f30 = run_case(30, "2023-03-20T10:00:00Z")
    h30 = run_case(30, "2026-12-08T10:00:00Z")
    f500 = run_case(500, "2023-03-20T10:00:00Z")
    h500 = run_case(500, "2026-12-08T10:00:00Z")

    checks = [
        ("E3c forger (31st push, fits in per_page=100): must be UNSUPPORTED",
         f30["verdict"], f30["verdict"] == "UNSUPPORTED"),
        ("E3c honest (31st push, fresh commit): must stay CORROBORATED",
         h30["verdict"], h30["verdict"] == "CORROBORATED"),
        ("E3c forger (501st push, truncated after 5 pages): must NOT be CORROBORATED",
         f500["verdict"], f500["verdict"] == "CONSISTENT, NOT CONFIRMED"),
        ("E3c honest (501st push, truncated after 5 pages): capped, never UNSUPPORTED/CONTRADICTED",
         h500["verdict"], h500["verdict"] == "CONSISTENT, NOT CONFIRMED"),
    ]
    ok = True
    for label, verdict, good in checks:
        ok &= good
        print(f"{'ok  ' if good else 'FAIL'} {label:88s} -> {verdict}")
    sys.exit(0 if ok else 1)
