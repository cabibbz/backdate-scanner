"""N6 plus padding (Claude, 2026-12-09). Run from the project root:
    python claude_probe/n6_padding_check.py

Hermes's test_n6 forgery (orphan rewrite where every file is whitespace-perturbed, so only the normalized
B1-NORM check can see it) with K fresh commits stacked on top. pair_rewrite() feeds the normalized check from
`new[:15]`, the NEWEST 15 commits of the new history, so K >= 15 fresh commits push the backdated one out.
Prints the verdict for K = 1 and K = 15. Both should be CONTRADICTED with B1-NORM.
"""
import base64, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scan
from test_scan import _commit


def run(k):
    repo = "attacker/ws"
    old_sha, fake18 = "1" * 40, "2" * 40
    c_old = _commit(old_sha, "2026-12-09T10:00:00Z", tree="t_old", msg="init")
    c_fake = _commit(fake18, "2018-05-01T10:00:00Z", tree="t_new", msg="init.")
    fresh = [_commit(f"{i+3:040d}", f"2026-12-09T10:{2+i:02d}:00Z", tree=f"t_top{i}", msg=f"readme {i}") for i in range(k)]
    fresh.reverse()                       # newest first, as the GitHub API returns them
    new_hist = fresh + [c_fake]
    tip = new_hist[0]["sha"]

    def fake_api(path, headers=False, token=None):
        if path == f"/repos/{repo}":
            return {"created_at": "2026-12-09T09:00:00Z", "default_branch": "main", "private": False, "fork": False}
        if path.startswith(f"/repos/{repo}/commits?per_page=100"):
            return (new_hist, {"Link": ""}) if headers else new_hist
        if path.startswith(f"/repos/{repo}/activity?activity_type=force_push"):
            evs = [{"id": 1, "activity_type": "force_push", "ref": "refs/heads/main", "before": old_sha, "after": tip, "timestamp": "2026-12-09T11:00:00Z"}]
            return (evs, {}) if headers else evs
        if path.startswith(f"/repos/{repo}/commits?sha={old_sha}"):
            return [c_old]
        if path.startswith(f"/repos/{repo}/commits?sha={tip}"):
            return new_hist
        if path.startswith(f"/repos/{repo}/git/trees/t_old"):
            return {"tree": [{"type": "blob", "path": "app.py", "sha": "b_old", "size": 20}]}
        if path.startswith(f"/repos/{repo}/git/trees/t_new"):
            return {"tree": [{"type": "blob", "path": "app.py", "sha": "b_new", "size": 22}]}
        if path.startswith(f"/repos/{repo}/git/trees/t_top"):
            return {"tree": [{"type": "blob", "path": "README.md", "sha": "b_readme", "size": 5}]}
        if path == f"/repos/{repo}/git/blobs/b_old":
            return {"content": base64.b64encode(b'print("real app")\n').decode()}
        if path == f"/repos/{repo}/git/blobs/b_new":
            return {"content": base64.b64encode(b'print("real app")\n\n').decode()}
        if "/compare/" in path:
            return {"_orphan": True}
        if "/activity?" in path:
            return ([], {}) if headers else []
        return []

    orig = scan.api
    scan.api = fake_api
    try:
        return scan.scan(repo, check_external=False)
    finally:
        scan.api = orig


bad = 0
for k in (1, 15):
    r = run(k)
    norm = any("B1-NORM" in c for c in r["contradictions"])
    bad += not (r["verdict"] == "CONTRADICTED" and norm)
    print(f"{k:2d} fresh commit(s) on top -> {r['verdict']:26s} B1-NORM={norm}")
sys.exit(1 if bad else 0)
