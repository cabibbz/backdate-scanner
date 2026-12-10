"""E4: Dormant pre-2023 web-flow root + merged side branch dated after root earns false CORROBORATED
(Hermes, 2026-12-10). Run from the project root:
    python -B hermes_probe/e4_dormant_side_branch_check.py
Exits 0 when the scanner resists the evasion and keeps honest controls clean; exits 1 while fooled.

Mechanism:
  - A dormant 2018 repo has a single genuine 2018-01-02 web-flow initial README commit R0.
  - In 2026-12-09, the forger merges a side branch S1->S2->S3 rooted on R0, dated 2018-02..2018-04.
  - Because every Si is dated AFTER R0, `published_floor()` excuses the entire side branch as an
    honest long-lived feature branch, `_stale_default_arrival()` returns None, and R0's 2018 web-flow
    signature grants the entire repo `CORROBORATED` even though S1..S3 arrived 8.8 years late.
  - Honest twin 1 (ordinary active repo, fresh feature branch merged after 7d): side-branch exemption
    excuses nothing -> must stay `CORROBORATED`.
  - Honest twin 2 (long-lived feature branch without web-flow anchor, like `test_long_lived_feature`):
    must stay `CONSISTENT, NOT CONFIRMED` (not `CONTRADICTED`, not `UNSUPPORTED`).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scan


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
            "tree": {"sha": "t" + sha[:6]},
            "verification": verif,
        },
    }


def run_case(root_signed, side_dates, main_prior_date=None):
    repo = "x/e4"
    r0 = mk("a" * 40, "2018-01-02T10:00:00Z", "Initial commit", gh_signed=root_signed)
    base_parent = r0
    commits = [r0]
    if main_prior_date:
        m_prev = mk("d" * 40, main_prior_date, "Regular maintenance", [r0["sha"]])
        commits.append(m_prev)
        base_parent = m_prev

    prev_s = r0["sha"]
    for i, d in enumerate(side_dates, 1):
        sc = mk(f"{i:040x}", d, f"side work {i}", [prev_s])
        commits.append(sc)
        prev_s = sc["sha"]

    merge = mk("c" * 40, "2026-12-09T10:00:00Z", "Merge feature branch", [base_parent["sha"], prev_s])
    commits.append(merge)
    by_sha = {c["sha"]: c for c in commits}

    def ancestors(sha):
        out, stack, seen = [], [sha], set()
        while stack:
            s = stack.pop()
            if s in seen or s not in by_sha:
                continue
            seen.add(s)
            out.append(by_sha[s])
            stack.extend(p["sha"] for p in by_sha[s]["parents"])
        return sorted(out, key=lambda c: c["commit"]["committer"]["date"], reverse=True)

    pushes = [{
        "id": 10,
        "activity_type": "push",
        "ref": "refs/heads/main",
        "before": base_parent["sha"],
        "after": merge["sha"],
        "timestamp": "2026-12-09T10:05:00Z",
    }]

    def fake_api(path, headers=False, token=None):
        res = []
        if path == f"/repos/{repo}":
            res = {"created_at": "2018-01-01T00:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"):
            res = ancestors(merge["sha"])
        elif path.startswith(f"/repos/{repo}/commits?sha="):
            res = ancestors(path.split("sha=")[1].split("&")[0])
        elif path.startswith(f"/repos/{repo}/git/commits/"):
            c = by_sha.get(path.rsplit("/", 1)[1])
            res = c["commit"] if c else None
        elif "activity_type=push" in path:
            res = pushes
        elif "/activity?direction=asc&per_page=1" in path:
            res = pushes[:1]
        elif "/activity?" in path:
            res = []
        return (res, {"Link": ""}) if headers else res

    orig = scan.api
    scan.api = fake_api
    try:
        return scan.scan(repo, check_external=False)
    finally:
        scan.api = orig


if __name__ == "__main__":
    forger = run_case(True, ["2018-02-01T10:00:00Z", "2018-03-01T10:00:00Z", "2018-04-01T10:00:00Z"])
    honest_fresh_branch = run_case(True, ["2026-12-02T10:00:00Z", "2026-12-05T10:00:00Z"], main_prior_date="2026-12-01T10:00:00Z")
    honest_long_unsigned = run_case(False, ["2019-05-01T10:00:00Z"], main_prior_date="2026-12-01T10:00:00Z")

    checks = [
        ("forger: 2018 side branch merged onto dormant 2018 web-flow root (must NOT be CORROBORATED)",
         forger["verdict"], forger["verdict"] != "CORROBORATED"),
        ("honest: fresh 7d feature branch merged on web-flow repo (must stay CORROBORATED)",
         honest_fresh_branch["verdict"], honest_fresh_branch["verdict"] == "CORROBORATED"),
        ("honest: long-lived feature branch on unsigned repo (must stay CONSISTENT, NOT CONFIRMED)",
         honest_long_unsigned["verdict"], honest_long_unsigned["verdict"] == "CONSISTENT, NOT CONFIRMED"),
    ]
    ok = True
    for label, verdict, good in checks:
        ok &= good
        print(f"{'ok  ' if good else 'FAIL'} {label:90s} -> {verdict}")
    sys.exit(0 if ok else 1)
