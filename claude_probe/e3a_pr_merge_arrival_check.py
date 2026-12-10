"""E3a: `pr_merge` and `merge_queue_merge` deliveries on the default ref must be visible to B7
(Hermes, 2026-12-10). Run from the project root:
    python -B claude_probe/e3a_pr_merge_arrival_check.py
Exits 0 when the scanner catches stale `pr_merge` / `merge_queue_merge` deliveries and keeps
honest controls clean; exits 1 while fooled.

Shape citation:
  Real GitHub `/activity` `pr_merge` record from `fixture_snapshot.json` (id 53930490415):
  `{"id": 53930490415, "before": "d3413a...", "after": "622e7f...", "ref": "refs/heads/main",
    "timestamp": "2026-12-09T18:39:34Z", "activity_type": "pr_merge"}` — identical fields to `push`.

Mechanism:
  - Previously `fetch_activity_prioritized()` queried only `force_push`, `branch_deletion`,
    `branch_creation`, and `push`. Delivering an independently rooted backdated branch via
    `pr_merge` (or `merge_queue_merge`) onto a dormant pre-2023 web-flow repo left B7 with
    `events = []`, earning `CORROBORATED` instead of `UNSUPPORTED`.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scan


def mk(sha, date, msg, parents=(), tree=None, gh_signed=False):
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
            "tree": {"sha": tree or ("t_" + sha[:8])},
            "verification": verif,
        },
    }


def run_case(activity_type, forger=True):
    repo = f"x/e3a-{activity_type}"
    r0 = mk("a" * 40, "2018-01-02T10:00:00Z", "Initial commit", gh_signed=True)
    if forger:
        # Independently rooted backdated branch merged via PR / merge queue in 2026
        b1 = mk("1" * 40, "2018-02-01T10:00:00Z", "backdated work")
    else:
        # Honest PR commit authored/committed the day before merge
        b1 = mk("2" * 40, "2026-12-08T10:00:00Z", "feature work", [r0["sha"]])
    m = mk("c" * 40, "2026-12-09T10:00:00Z", "Merge pull request #1", [r0["sha"], b1["sha"]], gh_signed=True)
    commits = [m, b1, r0]
    by_sha = {c["sha"]: c for c in commits}

    ev = [{
        "id": 53930490415,
        "before": r0["sha"],
        "after": m["sha"],
        "ref": "refs/heads/main",
        "timestamp": "2026-12-09T18:39:34Z",
        "activity_type": activity_type,
    }]

    def fake_api(path, headers=False, token=None):
        res = []
        if path == f"/repos/{repo}":
            res = {"created_at": "2018-01-01T00:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"):
            res = commits
        elif path.startswith(f"/repos/{repo}/git/commits/"):
            c = by_sha.get(path.rsplit("/", 1)[1])
            res = c["commit"] if c else None
        elif f"activity_type={activity_type}" in path:
            res = ev
        elif "/activity?direction=asc&per_page=1" in path:
            res = ev
        return (res, {"Link": ""}) if headers else res

    orig = scan.api
    scan.api = fake_api
    try:
        return scan.scan(repo, check_external=False)
    finally:
        scan.api = orig


if __name__ == "__main__":
    cases = [
        ("E3a forger (pr_merge): backdated root merged in 2026 -> UNSUPPORTED",
         run_case("pr_merge", True)["verdict"], "UNSUPPORTED"),
        ("E3a honest (pr_merge): fresh PR merged in 2026 -> CORROBORATED",
         run_case("pr_merge", False)["verdict"], "CORROBORATED"),
        ("E3a forger (merge_queue_merge): backdated root merged in 2026 -> UNSUPPORTED",
         run_case("merge_queue_merge", True)["verdict"], "UNSUPPORTED"),
        ("E3a honest (merge_queue_merge): fresh PR merged in 2026 -> CORROBORATED",
         run_case("merge_queue_merge", False)["verdict"], "CORROBORATED"),
    ]
    ok = True
    for label, got, want in cases:
        good = got == want
        ok &= good
        print(f"{'ok  ' if good else 'FAIL'} {label:78s} -> {got}")
    sys.exit(0 if ok else 1)
