"""False accusation (B1) in every version through dbbca6d904d0; fixed in round 21 (owner decision: exact copies only). Honest look-alike: undo a rebase. Local commits A (root), B, C were written 2024-01-01..03 (author = committer dates).
On 2024-03-01 the user ran a rebase that rewrote B and C (rebase keeps author dates, refreshes committer dates to
2024-03-01) and pushed B', C'. On 2024-03-02 they reset to the originals (never pushed before) and force-pushed.
New B, C have the SAME trees, messages and author dates as B', C', and committer dates moved back ~58 days.
Control: same, but the forger also moved the AUTHOR date back (2023-06-01).
Run from the project root: python -B claude_probe/undo_rebase_check.py (Claude, 2026-12-11)"""
import base64, os, sys
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, root); sys.dont_write_bytecode = True
import scan
def mk(sha, ad, cd, tree, msg, parents):
    return {"sha": sha, "parents": [{"sha": p} for p in parents],
            "commit": {"author": {"name": "Dev", "email": "dev@example.org", "date": ad},
                       "committer": {"name": "Dev", "email": "dev@example.org", "date": cd},
                       "tree": {"sha": tree}, "message": msg, "verification": {}}}
def run(forger):
    repo = "honest/undo"
    A = mk("a" * 40, "2024-01-01T10:00:00Z", "2024-01-01T10:00:00Z", "t_a", "init", [])
    B1 = mk("b" * 40, "2024-01-02T10:00:00Z", "2024-03-01T10:00:00Z", "t_b", "add feature", [A["sha"]])
    C1 = mk("c" * 40, "2024-01-03T10:00:00Z", "2024-03-01T10:00:01Z", "t_c", "fix feature", [B1["sha"]])
    bad = "2023-06-01T10:00:00Z"
    B = mk("d" * 40, bad if forger else "2024-01-02T10:00:00Z", bad if forger else "2024-01-02T10:00:00Z", "t_b", "add feature", [A["sha"]])
    C = mk("e" * 40, bad if forger else "2024-01-03T10:00:00Z", bad if forger else "2024-01-03T10:00:00Z", "t_c", "fix feature", [B["sha"]])
    blobs = {f"o{i}": f"def f{i}(x):\n    return x + {i}\n".encode() for i in range(6)}
    blobs["nb"] = b"def feature():\n    return 1\n"; blobs["nc"] = b"def feature():\n    return 2\n"
    base = [{"type": "blob", "path": f"m{i}.py", "sha": f"o{i}", "size": 20} for i in range(6)]
    trees = {"t_a": base, "t_b": base + [{"type": "blob", "path": "feature.py", "sha": "nb", "size": 26}],
             "t_c": base + [{"type": "blob", "path": "feature.py", "sha": "nc", "size": 26}]}
    old_hist, new_hist = [C1, B1, A], [C, B, A]
    def fake_api(path, headers=False, token=None):
        res, hdr = [], {"Link": ""}
        if path == f"/repos/{repo}":
            res = {"created_at": "2024-03-01T09:00:00Z", "default_branch": "main", "private": False, "fork": False}
        elif path.startswith(f"/repos/{repo}/commits?sha={C1['sha']}"): res = old_hist
        elif path.startswith(f"/repos/{repo}/commits?sha={C['sha']}") or path.startswith(f"/repos/{repo}/commits?per_page="): res = new_hist
        elif path.startswith(f"/repos/{repo}/activity?activity_type=force_push"):
            res = [{"id": 2, "activity_type": "force_push", "ref": "refs/heads/main", "before": C1["sha"], "after": C["sha"], "timestamp": "2024-03-02T10:00:00Z"}]
        elif path.startswith(f"/repos/{repo}/activity?activity_type=branch_creation") or "/activity?direction=asc&per_page=1" in path:
            res = [{"id": 1, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": "0" * 40, "after": C1["sha"], "timestamp": "2024-03-01T10:05:00Z"}]
        elif path.startswith(f"/repos/{repo}/git/trees/"):
            res = {"tree": trees.get(path.split("/git/trees/")[1].split("?")[0], [])}
        elif path.startswith(f"/repos/{repo}/git/blobs/"):
            res = {"content": base64.b64encode(blobs[path.rsplit("/", 1)[1]]).decode()}
        elif "/compare/" in path:
            res = {"status": "diverged", "ahead_by": 2, "behind_by": 2, "total_commits": 2, "commits": [], "merge_base_commit": {"sha": A["sha"]}}
        return (res, hdr) if headers else res
    o = scan.api; scan.api = fake_api
    try: return scan.scan(repo, check_external=False)
    finally: scan.api = o
h, c = run(False), run(True)
tag = lambda r: [x[:110] for x in r["contradictions"]][:2]
print(f"honest undo-rebase {h['verdict']} {tag(h)}\n   control (author dates moved too) {c['verdict']} {tag(c)}")
if c["verdict"] != "CONTRADICTED":
    print("SETUP FAILURE: the control is not caught"); sys.exit(2)
sys.exit(1 if h["verdict"] == "CONTRADICTED" else 0)
