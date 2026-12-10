"""E1: Author/committer date split bypasses CORROBORATED and disables all Class C content checks
(Hermes, 2026-12-10). Run from the project root:
    python -B hermes_probe/e1_author_committer_split_check.py
Exits 0 when the scanner resists the evasion and keeps honest controls clean; exits 1 while fooled.

Mechanism:
  - GitHub's UI displays `author.date`, while `scan.py` uses:
      * `claim_ts = max(author_date, committer_date)` in `check_content_epochs()` (line 1560),
      * `committer.date` only in `_stale_default_arrival()` (line 1910),
      * oldest commit's anchor only for `CORROBORATED` (line 2474).
  - Case 1 (false CORROBORATED): A dormant 2018 repo with a genuine 2018 web-flow initial README
    receives a 2026 push carrying modern 2026 files (uv.lock, python:3.13, ubuntu-24.04, arXiv:2610)
    with author.date=2018-01-05 and committer.date=2026-12-09. Current scan.py returns CORROBORATED.
  - Honest twin 1 (short PR lag): Same 2018 repo receives a 2026 commit authored 10 days before push.
    Must stay CORROBORATED.
  - Honest twin 2 (rebase/cherry-pick onto modern tree): Same 2018 repo receives a 2026 commit carrying
    a 2020 author date onto a 2026 tree (uv.lock). Must NOT become CONTRADICTED (never use author.date
    for hard content proofs), and must NOT be CORROBORATED (unverified 2020 author date).
"""
import base64
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scan

Z = "0" * 40


def mk(sha, author_date, committer_date, msg, parents=(), tree="t_empty", gh_signed=False):
    committer_name = "GitHub" if gh_signed else "Dev"
    committer_email = "noreply@github.com" if gh_signed else "dev@example.org"
    verif = {"verified": True, "reason": "valid"} if gh_signed else {"verified": False, "reason": "unsigned"}
    return {
        "sha": sha,
        "parents": [{"sha": p} for p in parents],
        "html_url": "",
        "commit": {
            "author": {"date": author_date, "name": "Dev", "email": "dev@example.org"},
            "committer": {"date": committer_date, "name": committer_name, "email": committer_email},
            "message": msg,
            "tree": {"sha": tree},
            "verification": verif,
        },
    }


MODERN_FILES = {
    "README.md": b"Based on arXiv:2610.22301\n",
    "uv.lock": b'version = 1\n[[package]]\nname = "demo"\nversion = "0.1.0"\n',
    ".github/workflows/ci.yml": b"on: push\njobs:\n  t:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v4\n",
    "Dockerfile": b"FROM python:3.13-slim\n",
    "LICENSE": b"MIT License\nCopyright (c) 2025 Demo\n",
}

INIT_FILES = {
    "README.md": b"# Dormant repo\n",
}


def run_case(author_date, committer_date, push_ts, files):
    repo = "x/e1"
    r0 = mk("a" * 40, "2018-01-02T10:00:00Z", "2018-01-02T10:00:00Z", "Initial commit", tree="t_init", gh_signed=True)
    c1 = mk("b" * 40, author_date, committer_date, "Add project", parents=[r0["sha"]], tree="t_c1", gh_signed=False)
    commits = [c1, r0]
    by_sha = {c["sha"]: c for c in commits}

    trees = {"t_init": INIT_FILES, "t_c1": files}
    blob_bytes = {}
    tree_json = {}
    for tname, fmap in trees.items():
        entries = []
        for path, raw in fmap.items():
            bsha = f"blob_{tname}_{path}"
            blob_bytes[bsha] = raw
            entries.append({"type": "blob", "path": path, "sha": bsha, "size": len(raw)})
        tree_json[tname] = {"tree": entries}

    pushes = [{
        "id": 10,
        "activity_type": "push",
        "ref": "refs/heads/main",
        "before": r0["sha"],
        "after": c1["sha"],
        "timestamp": push_ts,
    }]

    def fake_api(path, headers=False, token=None):
        res = []
        if path == f"/repos/{repo}":
            res = {"created_at": "2018-01-01T00:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"):
            res = commits
        elif path.startswith(f"/repos/{repo}/commits?sha="):
            sha = path.split("sha=")[1].split("&")[0]
            res = [r0] if sha == r0["sha"] else commits
        elif path.startswith(f"/repos/{repo}/git/commits/"):
            c = by_sha.get(path.rsplit("/", 1)[1])
            res = c["commit"] if c else None
        elif path.startswith(f"/repos/{repo}/git/trees/"):
            t = path.split("/git/trees/")[1].split("?")[0]
            res = tree_json.get(t, {})
        elif path.startswith(f"/repos/{repo}/git/blobs/"):
            bsha = path.split("/git/blobs/")[1]
            raw = blob_bytes.get(bsha)
            res = {"content": base64.b64encode(raw).decode()} if raw is not None else {}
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
    forger = run_case("2018-01-05T10:00:00Z", "2026-12-09T10:00:00Z", "2026-12-09T10:05:00Z", MODERN_FILES)
    honest_recent = run_case("2026-11-29T10:00:00Z", "2026-12-09T10:00:00Z", "2026-12-09T10:05:00Z", MODERN_FILES)
    honest_rebase = run_case("2020-05-01T10:00:00Z", "2026-12-09T10:00:00Z", "2026-12-09T10:05:00Z", MODERN_FILES)

    checks = [
        ("forger: ad=2018, cd=2026 on dormant 2018 repo (must NOT be CORROBORATED)",
         forger["verdict"], forger["verdict"] != "CORROBORATED"),
        ("honest: ad=2026-11-29 (10d lag), cd=2026-12-09 (must stay CORROBORATED)",
         honest_recent["verdict"], honest_recent["verdict"] == "CORROBORATED"),
        ("honest rebase: ad=2020, cd=2026 + uv.lock (must NOT be CONTRADICTED or CORROBORATED)",
         honest_rebase["verdict"], honest_rebase["verdict"] not in ("CONTRADICTED", "CORROBORATED")),
    ]
    ok = True
    for label, verdict, good in checks:
        ok &= good
        print(f"{'ok  ' if good else 'FAIL'} {label:82s} -> {verdict}")
    sys.exit(0 if ok else 1)
