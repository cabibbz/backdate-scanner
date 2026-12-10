"""E2: Middle-commit content blind spot disables all Class C content checks with zero scrubbing
(Hermes, 2026-12-10). Run from the project root:
    python -B claude_probe/e2_middle_commit_content_check.py
Exits 0 when the scanner catches the backdated middle commit and keeps honest controls clean;
exits 1 while fooled.

Mechanism:
  - `scan()` lines 2338-2345 only run `check_content_epochs()` on `newest[0]` and `oldest_commit`.
  - Forger creates a fresh repo with:
      * Commit 1 (oldest, 2018-01-01): bare README.md (clean).
      * Commit 2 (middle, 2018-01-02): entire modern 2026 codebase (uv.lock, actions/checkout@v4,
        ubuntu-24.04, python:3.13-slim, arXiv:2610.22301, LICENSE 2025).
      * Commit 3 (newest[0], 2026-12-09): one-line README update.
  - Current `scan.py` checks Commit 1 (bare README -> clean) and Commit 3 (claim_ts=2026-12-09 -> clean),
    never inspects Commit 2 -> `CONTRADICTED` drops to `UNSUPPORTED` with zero scrubbing.
  - Honest twin: Commit 1 (2018-01-01, bare README), Commit 2 (2018-01-02, era-appropriate 2018 files),
    Commit 3 (2026-12-09, adds uv.lock and modern CI). Must NOT be `CONTRADICTED`.
"""
import base64
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scan


def mk(sha, date, msg, tree, parents=()):
    ident = {"date": date, "name": "Dev", "email": "dev@example.org"}
    return {
        "sha": sha,
        "parents": [{"sha": p} for p in parents],
        "html_url": "",
        "commit": {
            "author": ident,
            "committer": ident,
            "message": msg,
            "tree": {"sha": tree},
            "verification": {"verified": False, "reason": "unsigned"},
        },
    }


OLD_README = {"README.md": b"# Project\n"}
ERA_2018 = {
    "README.md": b"# Project\n",
    "app.py": b"print('hello 2018')\n",
}
MODERN_2026 = {
    "README.md": b"# Project\nBased on arXiv:2610.22301\n",
    "uv.lock": b'version = 1\n[[package]]\nname = "demo"\nversion = "0.1.0"\n',
    ".github/workflows/ci.yml": b"on: push\njobs:\n  t:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v4\n",
    "Dockerfile": b"FROM python:3.13-slim\n",
}


def run_case(forger=True):
    repo = "x/e2"
    c1 = mk("1" * 40, "2018-01-01T10:00:00Z", "Initial README", "t_init")
    c2 = mk("2" * 40, "2018-01-02T10:00:00Z", "Add codebase", "t_mid", [c1["sha"]])
    c3 = mk("3" * 40, "2026-12-09T10:00:00Z", "Update docs", "t_tip", [c2["sha"]])
    commits = [c3, c2, c1]

    trees_raw = {
        "t_init": OLD_README,
        "t_mid": MODERN_2026 if forger else ERA_2018,
        "t_tip": MODERN_2026,
    }
    blob_bytes = {}
    trees = {}
    for tname, fmap in trees_raw.items():
        entries = []
        for path, raw in fmap.items():
            bsha = f"b_{tname}_{path}"
            blob_bytes[bsha] = raw
            entries.append({"type": "blob", "path": path, "sha": bsha, "size": len(raw)})
        trees[tname] = {"tree": entries}

    def fake_api(path, headers=False, token=None):
        res = []
        if path == f"/repos/{repo}":
            res = {"created_at": "2026-12-09T09:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"):
            res = commits
        elif "/git/trees/" in path:
            res = trees.get(path.split("/git/trees/")[1].split("?")[0], {})
        elif "/git/blobs/" in path:
            raw = blob_bytes.get(path.split("/git/blobs/")[1])
            res = {"content": base64.b64encode(raw).decode()} if raw is not None else {}
        return (res, {"Link": ""}) if headers else res

    orig = scan.api
    scan.api = fake_api
    try:
        return scan.scan(repo, check_external=False)
    finally:
        scan.api = orig


if __name__ == "__main__":
    forger = run_case(True)
    honest = run_case(False)
    checks = [
        ("E2 forger: bare 2018 root + modern 2026 code in 2018 middle commit + 2026 tip (must be CONTRADICTED)",
         forger["verdict"], forger["verdict"] == "CONTRADICTED"),
        ("E2 honest: era-accurate 2018 commits + 2026 modernization tip (must NOT be CONTRADICTED)",
         honest["verdict"], honest["verdict"] != "CONTRADICTED"),
    ]
    ok = True
    for label, verdict, good in checks:
        ok &= good
        print(f"{'ok  ' if good else 'FAIL'} {label:104s} -> {verdict}")
    sys.exit(0 if ok else 1)
