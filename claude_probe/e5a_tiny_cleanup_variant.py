"""E5a variant: the pre-rewrite 'cleanup' commit keeps one tiny file instead of an empty tree.
Run from the project root: python -B claude_probe/e5a_tiny_cleanup_variant.py (Claude, 2026-12-10). Exits 0 when caught (fixed in Codex round 16)."""
import base64, os, sys
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, root); sys.path.insert(0, os.path.join(root, "claude_probe")); sys.dont_write_bytecode = True
import scan
from test_scan import _content_note_only
import e5_rewrite_pairing_bypasses_check as p
def case(forger=True, keep=b"x\n"):
    repo = "x/e5a2"
    real = p.mk("1" * 40, "2026-12-09T10:00:00Z", "real app", "t_real")
    clean = p.mk("2" * 40, "2026-12-09T10:05:00Z", "cleanup", "t_tiny", [real["sha"]])
    fake = p.mk("3" * 40, "2018-05-01T10:00:00Z", "initial", "t_fake") if forger else \
           p.mk("3" * 40, "2026-12-09T10:10:00Z", "new project", "t_unrelated")
    old_hist, new_hist = [clean, real], [fake]
    trees = {
        "t_real": {"tree": [{"type": "blob", "path": "app.py", "sha": "b_real", "size": 30},
                            {"type": "blob", "path": "util.py", "sha": "b_u1", "size": 25}]},
        "t_tiny": {"tree": [{"type": "blob", "path": "README.md", "sha": "b_tiny", "size": len(keep)}]},
        "t_fake": {"tree": [{"type": "blob", "path": "app.py", "sha": "b_fake", "size": 31},
                            {"type": "blob", "path": "util.py", "sha": "b_u2", "size": 26}]},
        "t_unrelated": {"tree": [{"type": "blob", "path": "other.py", "sha": "b_other", "size": 10}]},
    }
    blobs = {"b_real": b"def run():\n    return 42\n", "b_u1": b"def helper():\n    return 7\n",
             "b_fake": b"def run():\n    return 42\n\n", "b_u2": b"def helper():\n    return 7\n\n",
             "b_other": b"x = 1\n", "b_tiny": keep}
    fps = [{"id": 1, "activity_type": "force_push", "ref": "refs/heads/main", "before": clean["sha"],
            "after": fake["sha"], "timestamp": "2026-12-09T11:00:00Z"}]
    def fake_api(path, headers=False, token=None):
        res = []
        if path == f"/repos/{repo}":
            res = {"created_at": "2026-12-09T09:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"): res = new_hist
        elif path.startswith(f"/repos/{repo}/commits?sha={clean['sha']}"): res = old_hist
        elif path.startswith(f"/repos/{repo}/commits?sha={fake['sha']}"): res = new_hist
        elif "/git/trees/" in path: res = trees.get(path.split("/git/trees/")[1].split("?")[0], {})
        elif "/git/blobs/" in path:
            raw = blobs.get(path.split("/git/blobs/")[1]); res = {"content": base64.b64encode(raw).decode()} if raw is not None else {}
        elif "/compare/" in path: res = {"_orphan": True}
        elif "activity_type=force_push" in path: res = fps
        elif "/activity?direction=asc&per_page=1" in path: res = fps[:1]
        return (res, {"Link": ""}) if headers else res
    return p.run_stub(repo, fake_api)
f, h = case(True), case(False)
print("E5a original probe on this scanner is the control; variant (one tiny README kept):")
print("  forger:", f["verdict"], "| honest:", h["verdict"])
sys.exit(0 if _content_note_only(f, "B1-NORM") and h["verdict"] != "CONTRADICTED" else 1)
