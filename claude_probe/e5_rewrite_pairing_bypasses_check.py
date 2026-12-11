"""E5: Four rewrite-pairing bypasses (pre-rewrite empty commit, git mv path shift, 100-commit tip padding,
and scratch-branch dangling-pool eviction) (Hermes, 2026-12-10).
Run from the project root:
    python -B claude_probe/e5_rewrite_pairing_bypasses_check.py
Exits 0 when the scanner catches all four evasions and keeps honest controls clean; exits 1 while fooled.

Mechanisms:
  - E5a (pre-rewrite empty commit): Forger pushes an empty tree (`git rm -rf .`) right before an
    N6 whitespace-perturbed orphan force-push. Because `pair_rewrite()` (line 1447) and
    `scan_dangling_pool()` (line 1319) only inspect `old[0]`, `old_blobs` is empty -> B1-BLOB/B1-NORM
    and B3-NORM all return 0 -> `CONTRADICTED` drops to `UNSUPPORTED`.
  - E5b (git mv path shift): Forger moves all files into a subfolder (`app.py` -> `src/app.py`)
    during an orphan backdating force-push. Every blob SHA is cryptographically identical, yet
    `_blob_set()` keys on `(path, sha)` -> 0 overlap -> `CONTRADICTED` drops to `UNSUPPORTED`.
  - E5c (100-commit tip padding): Forger force-pushes an exact-twin backdated commit and stacks
    100 trivial fresh commits on top in the same force-push. Both `pair_rewrite()` (`PAIR_DEPTH=100`)
    and `scan_dangling_pool()` (`live_commits = newest[:100]`) never see commit #101 -> exact-twin
    B1 and B3 both miss (`CONTRADICTED` -> `UNSUPPORTED`).
  - E5d (dangling-pool eviction): Forger performs N4 2-step empty-commit laundering on `main`,
    then creates and deletes 16 scratch branches. `dangling_pool = cross_ref_dels + raw_def_befores`
    is capped at `MAX_DANGLING_TIPS = 15`, so the 16 scratch deletions evict `raw_def_befores` ->
    N4 is resurrected (`CONTRADICTED` -> `UNSUPPORTED`).
"""
import base64
import datetime as dt
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scan
from test_scan import _content_note_only

Z = "0" * 40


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


def run_stub(repo, fake_api):
    orig = scan.api
    scan.api = fake_api
    try:
        return scan.scan(repo, check_external=False)
    finally:
        scan.api = orig


def case_e5a_pre_empty_commit(forger=True):
    repo = "x/e5a"
    real = mk("1" * 40, "2026-12-09T10:00:00Z", "real app", "t_real")
    empty = mk("2" * 40, "2026-12-09T10:05:00Z", "cleanup", "t_empty", [real["sha"]])
    if forger:
        fake = mk("3" * 40, "2018-05-01T10:00:00Z", "initial", "t_fake")
    else:
        # Honest: completely unrelated rewrite with different code
        fake = mk("3" * 40, "2026-12-09T10:10:00Z", "new project", "t_unrelated")
    old_hist = [empty, real]
    new_hist = [fake]
    trees = {
        "t_real": {"tree": [{"type": "blob", "path": "app.py", "sha": "b_real", "size": 30},
                            {"type": "blob", "path": "util.py", "sha": "b_u1", "size": 25}]},
        "t_empty": {"tree": []},
        "t_fake": {"tree": [{"type": "blob", "path": "app.py", "sha": "b_fake", "size": 31},
                            {"type": "blob", "path": "util.py", "sha": "b_u2", "size": 26}]},
        "t_unrelated": {"tree": [{"type": "blob", "path": "other.py", "sha": "b_other", "size": 10}]},
    }
    blobs = {
        "b_real": b"def run():\n    return 42\n",
        "b_u1": b"def helper():\n    return 7\n",
        "b_fake": b"def run():\n    return 42\n\n",
        "b_u2": b"def helper():\n    return 7\n\n",
        "b_other": b"x = 1\n",
    }
    fps = [{"id": 1, "activity_type": "force_push", "ref": "refs/heads/main",
            "before": empty["sha"], "after": fake["sha"], "timestamp": "2026-12-09T11:00:00Z"}]

    def fake_api(path, headers=False, token=None):
        res = []
        if path == f"/repos/{repo}":
            res = {"created_at": "2026-12-09T09:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"):
            res = new_hist
        elif path.startswith(f"/repos/{repo}/commits?sha={empty['sha']}"):
            res = old_hist
        elif path.startswith(f"/repos/{repo}/commits?sha={fake['sha']}"):
            res = new_hist
        elif "/git/trees/" in path:
            res = trees.get(path.split("/git/trees/")[1].split("?")[0], {})
        elif "/git/blobs/" in path:
            raw = blobs.get(path.split("/git/blobs/")[1])
            res = {"content": base64.b64encode(raw).decode()} if raw is not None else {}
        elif "/compare/" in path:
            res = {"_orphan": True}
        elif "activity_type=force_push" in path:
            res = fps
        elif "/activity?direction=asc&per_page=1" in path:
            res = fps[:1]
        return (res, {"Link": ""}) if headers else res

    return run_stub(repo, fake_api)


def case_e5b_git_mv(forger=True):
    repo = "x/e5b"
    old_c = mk("1" * 40, "2026-12-09T10:00:00Z", "init", "t_old")
    if forger:
        new_c = mk("2" * 40, "2018-05-01T10:00:00Z", "init.", "t_moved")
    else:
        # Honest: move into src/ while keeping the same 2026 date (not backdated)
        new_c = mk("2" * 40, "2026-12-09T10:05:00Z", "move to src", "t_moved")
    trees = {
        "t_old": {"tree": [
            {"type": "blob", "path": "app.py", "sha": "b_app_unique", "size": 500},
            {"type": "blob", "path": "core.py", "sha": "b_core_unique", "size": 600},
        ]},
        "t_moved": {"tree": [
            {"type": "blob", "path": "src/app.py", "sha": "b_app_unique", "size": 500},
            {"type": "blob", "path": "src/core.py", "sha": "b_core_unique", "size": 600},
        ]},
    }
    fps = [{"id": 1, "activity_type": "force_push", "ref": "refs/heads/main",
            "before": old_c["sha"], "after": new_c["sha"], "timestamp": "2026-12-09T11:00:00Z"}]

    def fake_api(path, headers=False, token=None):
        res = []
        if path == f"/repos/{repo}":
            res = {"created_at": "2026-12-09T09:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"):
            res = [new_c]
        elif path.startswith(f"/repos/{repo}/commits?sha={old_c['sha']}"):
            res = [old_c]
        elif path.startswith(f"/repos/{repo}/commits?sha={new_c['sha']}"):
            res = [new_c]
        elif "/git/trees/" in path:
            res = trees.get(path.split("/git/trees/")[1].split("?")[0], {})
        elif "/compare/" in path:
            res = {"_orphan": True}
        elif "activity_type=force_push" in path:
            res = fps
        elif "/activity?direction=asc&per_page=1" in path:
            res = fps[:1]
        return (res, {"Link": ""}) if headers else res

    return run_stub(repo, fake_api)


def case_e5c_100_commit_padding(forger=True):
    repo = "x/e5c"
    old_c = mk("a" * 40, "2026-12-09T10:00:00Z", "real work", "t_same")
    base_date = "2018-05-01T10:00:00Z" if forger else "2026-12-09T10:00:00Z"
    new_base = mk("b" * 40, base_date, "real work", "t_same")
    chain = [new_base]
    prev = new_base["sha"]
    # Stack 100 fresh commits on top so `new_base` is at index 100 (outside newest[:100] and PAIR_DEPTH=100)
    for i in range(100):
        d = (dt.datetime(2026, 12, 9, 10, 1, tzinfo=dt.timezone.utc) + dt.timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        c = mk(f"{i+1:040x}", d, f"pad {i}", f"t_pad_{i}", [prev])
        chain.append(c)
        prev = c["sha"]
    new_hist = list(reversed(chain))  # 101 commits, newest first
    tip = new_hist[0]["sha"]
    fps = [{"id": 1, "activity_type": "force_push", "ref": "refs/heads/main",
            "before": old_c["sha"], "after": tip, "timestamp": "2026-12-09T11:00:00Z"}]

    def fake_api(path, headers=False, token=None):
        res = []
        hdr = {"Link": ""}
        if path == f"/repos/{repo}":
            res = {"created_at": "2026-12-09T09:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100&page=2"):
            res = new_hist[100:]
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"):
            res = new_hist[:100]
            hdr = {"Link": f'<https://api.github.com/repos/{repo}/commits?per_page=100&page=2>; rel="last"'}
        elif path.startswith(f"/repos/{repo}/commits?sha={old_c['sha']}"):
            res = [old_c]
        elif path.startswith(f"/repos/{repo}/commits?sha={tip}"):
            res = new_hist[:100]
        elif "/compare/" in path:
            res = {"_orphan": True}
        elif "activity_type=force_push" in path:
            res = fps
        elif "/activity?direction=asc&per_page=1" in path:
            res = fps[:1]
        return (res, hdr) if headers else res

    return run_stub(repo, fake_api)


def case_e5d_dangling_eviction(forger=True):
    repo = "x/e5d"
    real26 = mk("1" * 40, "2026-12-09T10:00:00Z", "real work", "t_same")
    blank26 = mk("2" * 40, "2026-12-09T10:05:00Z", "blank", "t_blank")
    fake18 = mk("3" * 40, "2018-05-01T10:00:00Z" if forger else "2026-12-09T10:00:00Z", "real work", "t_same")
    # 2-step empty-commit laundering on main
    fps = [
        {"id": 1, "activity_type": "force_push", "ref": "refs/heads/main", "before": real26["sha"], "after": blank26["sha"], "timestamp": "2026-12-09T10:05:00Z"},
        {"id": 2, "activity_type": "force_push", "ref": "refs/heads/main", "before": blank26["sha"], "after": fake18["sha"], "timestamp": "2026-12-09T10:10:00Z"},
    ]
    # 16 scratch branch deletions to evict `raw_def_befores` past MAX_DANGLING_TIPS=15
    dels = []
    scratch_commits = {}
    for i in range(16):
        s_sha = f"d{i:039x}"
        scratch_commits[s_sha] = mk(s_sha, "2026-12-09T10:20:00Z", f"scratch {i}", f"t_scr_{i}")
        dels.append({
            "id": 100 + i,
            "activity_type": "branch_deletion",
            "ref": f"refs/heads/scratch-{i}",
            "before": s_sha,
            "after": Z,
            "timestamp": f"2026-12-09T10:20:{i:02d}Z",
        })
    by_sha = {real26["sha"]: [real26], blank26["sha"]: [blank26], fake18["sha"]: [fake18]}
    for s_sha, c in scratch_commits.items():
        by_sha[s_sha] = [c]

    def fake_api(path, headers=False, token=None):
        res = []
        if path == f"/repos/{repo}":
            res = {"created_at": "2026-12-09T09:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"):
            res = [fake18]
        elif path.startswith(f"/repos/{repo}/commits?sha="):
            sha = path.split("sha=")[1].split("&")[0]
            res = by_sha.get(sha, [])
        elif "/compare/" in path:
            res = {"_orphan": True}
        elif "activity_type=force_push" in path:
            res = fps
        elif "activity_type=branch_deletion" in path:
            res = dels
        elif "/activity?direction=asc&per_page=1" in path:
            res = fps[:1]
        return (res, {"Link": ""}) if headers else res

    return run_stub(repo, fake_api)


if __name__ == "__main__":
    e5a_f, e5a_h = case_e5a_pre_empty_commit(True), case_e5a_pre_empty_commit(False)
    e5b_f, e5b_h = case_e5b_git_mv(True), case_e5b_git_mv(False)
    e5c_f, e5c_h = case_e5c_100_commit_padding(True), case_e5c_100_commit_padding(False)
    e5d_f, e5d_h = case_e5d_dangling_eviction(True), case_e5d_dangling_eviction(False)

    checks = [
        ("E5a forger: empty commit before N6 force-push (must report B1-NORM)", e5a_f["verdict"], _content_note_only(e5a_f, "B1-NORM")),
        ("E5a honest: empty commit before unrelated new project (must NOT be CONTRADICTED)", e5a_h["verdict"], e5a_h["verdict"] != "CONTRADICTED"),
        # Codex round 15: a uniform directory move with identical blobs also fits an honest restoration of an
        # older project after a 2026 copy was published, so relocation alone is not proof. Never CORROBORATED.
        ("E5b forger: git mv to subfolder on backdated orphan force-push (must NOT be CORROBORATED)", e5b_f["verdict"], e5b_f["verdict"] not in ("CORROBORATED",)),
        ("E5b honest: git mv to subfolder with preserved 2026 date (must NOT be CONTRADICTED)", e5b_h["verdict"], e5b_h["verdict"] != "CONTRADICTED"),
        ("E5c forger: 100 fresh commits stacked on exact-twin force-push (must be CONTRADICTED)", e5c_f["verdict"], e5c_f["verdict"] == "CONTRADICTED"),
        ("E5c honest: 100 fresh commits stacked on same-date rewrite (must NOT be CONTRADICTED)", e5c_h["verdict"], e5c_h["verdict"] != "CONTRADICTED"),
        ("E5d forger: 16 scratch deletions evicting N4 default-branch before (must be CONTRADICTED)", e5d_f["verdict"], e5d_f["verdict"] == "CONTRADICTED"),
        ("E5d honest: 16 scratch deletions with same-date 2-step rewrite (must NOT be CONTRADICTED)", e5d_h["verdict"], e5d_h["verdict"] != "CONTRADICTED"),
    ]
    ok = True
    for label, verdict, good in checks:
        ok &= good
        print(f"{'ok  ' if good else 'FAIL'} {label:92s} -> {verdict}")
    sys.exit(0 if ok else 1)
