"""False accusation (B1-BLOB) in every version through dbbca6d904d0; fixed in round 21 (content-only matches are notes). The replaced history is the single squash S (no S2). Honest look-alike: publish a squash, later publish the full history. The project was developed locally 2025-06..12
(A, B, C). On 2026-03-01 the owner published a single squashed commit S ("Initial public release", C's exact tree). On
2026-04-01 they force-pushed the full original history A-B-C instead. C's tree IS S's tree; every commit existed
locally at its date. Control (must report a content rewrite and withhold corroboration): the replaced history also has S2 (2026-03-15, edits
feature.py), and the new C carries that 2026 edit under a 2025-12 date: content changed inside the replaced history
moved back in time.
Run from the project root: python -B claude_probe/squash_then_full_history_check.py (Claude, 2026-12-11)"""
import base64, os, sys
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, root); sys.dont_write_bytecode = True
import scan
from test_scan import _content_note_only, _commit
def run(forger):
    repo = "honest/fullhistory"
    S = _commit("5" * 40, "2026-03-01T10:00:00Z", tree="t_c", msg="Initial public release"); S["parents"] = []
    S2 = _commit("6" * 40, "2026-03-15T10:00:00Z", tree="t_s2", msg="Tune feature"); S2["parents"] = [{"sha": S["sha"]}]
    A = _commit("a" * 40, "2025-06-01T10:00:00Z", tree="t_a", msg="start"); A["parents"] = []
    B = _commit("b" * 40, "2025-09-01T10:00:00Z", tree="t_b", msg="add feature"); B["parents"] = [{"sha": A["sha"]}]
    C = _commit("c" * 40, "2025-12-01T10:00:00Z", tree="t_s2" if forger else "t_c", msg="polish"); C["parents"] = [{"sha": B["sha"]}]
    blobs = {f"o{i}": f"def f{i}(x):\n    return x * {i} + 7\n".encode() for i in range(8)}
    blobs.update(fa=b"def feature():\n    return 'draft'\n", fb=b"def feature():\n    return 'final'\n", fs2=b"def feature():\n    return 'tuned in 2026'\n")
    base = [{"type": "blob", "path": f"m{i}.py", "sha": f"o{i}", "size": 24} for i in range(8)]
    ent = lambda b: {"type": "blob", "path": "feature.py", "sha": b, "size": len(blobs[b])}
    trees = {"t_a": base[:4], "t_b": base + [ent("fa")], "t_c": base + [ent("fb")], "t_s2": base + [ent("fs2")]}
    old_hist, new_hist = ([S2, S] if forger else [S]), [C, B, A]
    def fake_api(path, headers=False, token=None):
        res, hdr = [], {"Link": ""}
        if path == f"/repos/{repo}":
            res = {"created_at": "2026-03-01T09:00:00Z", "default_branch": "main", "private": False, "fork": False}
        elif path.startswith(f"/repos/{repo}/commits?sha={(S2 if forger else S)['sha']}"): res = old_hist
        elif path.startswith(f"/repos/{repo}/commits?sha={C['sha']}") or path.startswith(f"/repos/{repo}/commits?per_page="): res = new_hist
        elif path.startswith(f"/repos/{repo}/activity?activity_type=force_push"):
            res = [{"id": 3, "activity_type": "force_push", "ref": "refs/heads/main", "before": (S2 if forger else S)["sha"], "after": C["sha"], "timestamp": "2026-04-01T10:00:00Z"}]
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
tag = lambda r: [x[:110] for x in r["contradictions"] + [n for n in r["notes"] if "not proof" in n]][:2]
print(f"honest full-history restore {h['verdict']} {tag(h)}\n   control (carries the 2026-03-15 edit, dated 2025-12) {c['verdict']} {tag(c)}")
if not _content_note_only(c):
    print("SETUP FAILURE: the control is not caught"); sys.exit(2)
sys.exit(1 if h["verdict"] == "CONTRADICTED" else 0)
