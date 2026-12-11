"""False accusation through scan.py 7aeb0d8ff19e (Claude, 2026-12-11; fixed in Codex round 18). Must-not-fire: an honest date-preserving rewrite that edits commit MESSAGES (git filter-repo --message-callback,
e.g. scrubbing an email from messages). Dates and trees are preserved; only messages (and so every SHA) change.
Old: A (2024-01-01, 10 files, "init"), B (2024-03-01, edits m0.py, "fix bug, mail me at x"). New: A' (A's dates and
tree, "init (cleaned)"), B' (B's dates and tree, "fix bug"). Force push 2024-03-05. Nothing moved in time.
Run from the project root: python -B claude_probe/orphan_message_rewrite_check.py"""
import base64, os, sys
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, root); sys.dont_write_bytecode = True
import scan
from test_scan import _content_note_only, _commit
def run(tip_moved):
    repo = "honest/msgfix"
    A = _commit("a" * 40, "2024-01-01T10:00:00Z", tree="t_a", msg="init"); A["parents"] = []
    B = _commit("b" * 40, "2024-03-01T10:00:00Z", tree="t_b", msg="fix bug, mail me at x"); B["parents"] = [{"sha": A["sha"]}]
    A2 = _commit("c" * 40, "2024-01-01T10:00:00Z", tree="t_a", msg="init (cleaned)"); A2["parents"] = []
    B2 = _commit("d" * 40, "2024-01-20T10:00:00Z" if tip_moved else "2024-03-01T10:00:00Z", tree="t_b", msg="fix bug"); B2["parents"] = [{"sha": A2["sha"]}]
    blobs = {f"o{i}": f"def f{i}(x):\n    return x + {i}\n".encode() for i in range(10)}
    blobs["n0"] = b"def f0(x):\n    return x + 100\n"
    trees = {"t_a": [{"type": "blob", "path": f"m{i}.py", "sha": f"o{i}", "size": len(blobs[f"o{i}"])} for i in range(10)]}
    trees["t_b"] = [{"type": "blob", "path": "m0.py", "sha": "n0", "size": len(blobs["n0"])}] + trees["t_a"][1:]
    old_hist, new_hist = [B, A], [B2, A2]
    def fake_api(path, headers=False, token=None):
        res, hdr = [], {"Link": ""}
        if path == f"/repos/{repo}":
            res = {"created_at": "2024-01-01T09:00:00Z", "default_branch": "main", "private": False, "fork": False}
        elif path.startswith(f"/repos/{repo}/commits?sha={B['sha']}"): res = old_hist
        elif path.startswith(f"/repos/{repo}/commits?sha={B2['sha']}") or path.startswith(f"/repos/{repo}/commits?per_page="): res = new_hist
        elif path.startswith(f"/repos/{repo}/activity?activity_type=force_push"):
            res = [{"id": 1, "activity_type": "force_push", "ref": "refs/heads/main", "before": B["sha"], "after": B2["sha"], "timestamp": "2024-03-05T10:00:00Z"}]
        elif path.startswith(f"/repos/{repo}/git/trees/"):
            res = {"tree": trees.get(path.split("/git/trees/")[1].split("?")[0], [])}
        elif path.startswith(f"/repos/{repo}/git/blobs/"):
            res = {"content": base64.b64encode(blobs[path.rsplit("/", 1)[1]]).decode()}
        elif "/compare/" in path: res = {"_orphan": True}
        return (res, hdr) if headers else res
    o = scan.api; scan.api = fake_api
    try: return scan.scan(repo, check_external=False)
    finally: scan.api = o
h, c = run(False), run(True)
tag = lambda r: [x[:90] for x in r["contradictions"] + [n for n in r["notes"] if "not proof" in n]][:2]
print(f"honest message rewrite {h['verdict']} {tag(h)}\n   control (B's content moved to 2024-01-20) {c['verdict']} {tag(c)}")
if not _content_note_only(c):
    print("SETUP FAILURE: the control is not caught, so the stub does not reach the blob check"); sys.exit(2)
sys.exit(1 if h["verdict"] == "CONTRADICTED" else 0)
