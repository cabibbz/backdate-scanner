"""N6 (perturbed, not exact, twin) plus deep padding with realistic pagination. Round 16 matches EXACT twins at any
depth by tree SHA; a whitespace-perturbed twin has a different tree. Run from the project root:
    python -B claude_probe/n6_deep_padding_variant.py [K]   (default K=120; closed by Codex round 17) (Claude, 2026-12-10)"""
import base64, os, sys, urllib.parse
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); K = int(sys.argv[1]) if len(sys.argv) > 1 else 120; sys.path.insert(0, root); sys.dont_write_bytecode = True
import scan
from test_scan import _content_note_only, _commit
def run(k, forger=True):
    repo = "attacker/ws2"
    old_sha, fake18 = "1" * 40, "2" * 40
    c_old = _commit(old_sha, "2026-12-09T10:00:00Z", tree="t_old", msg="init")
    c_fake = _commit(fake18, "2018-05-01T10:00:00Z" if forger else "2026-12-09T10:00:30Z", tree="t_new", msg="init.")
    fresh = [_commit(f"{i+3:040d}", f"2026-12-09T{10 + (i // 60):02d}:{i % 60:02d}:30Z", tree=f"t_top{i}", msg=f"readme {i}") for i in range(k)]
    for i, c in enumerate(fresh):
        c["parents"] = [{"sha": (fresh[i - 1]["sha"] if i else fake18)}]
    fresh.reverse()
    new_hist = fresh + [c_fake]
    tip = new_hist[0]["sha"]
    def pg(rows, path):
        q = urllib.parse.parse_qs(path.split("?", 1)[1]); n = int(q.get("page", ["1"])[0]); per = int(q.get("per_page", ["30"])[0])
        last = (len(rows) + per - 1) // per; base = path.split("?", 1)[0] + "?" + "&".join(f"{a}={b[0]}" for a, b in q.items() if a != "page")
        hdr = {"Link": f'<https://api.github.com{base}&page={min(n + 1, last)}>; rel="next", <https://api.github.com{base}&page={last}>; rel="last"'} if last > 1 else {"Link": ""}
        return rows[(n - 1) * per: n * per], hdr
    def fake_api(path, headers=False, token=None):
        res, hdr = [], {"Link": ""}
        if path == f"/repos/{repo}":
            res = {"created_at": "2026-12-09T09:00:00Z", "default_branch": "main", "private": False, "fork": False}
        elif path.startswith(f"/repos/{repo}/commits?sha={old_sha}"): res = [c_old]
        elif path.startswith(f"/repos/{repo}/commits?sha={tip}") or path.startswith(f"/repos/{repo}/commits?per_page="): res, hdr = pg(new_hist, path)
        elif path.startswith(f"/repos/{repo}/activity?activity_type=force_push"):
            res = [{"id": 1, "activity_type": "force_push", "ref": "refs/heads/main", "before": old_sha, "after": tip, "timestamp": "2026-12-09T13:00:00Z"}]
        elif path.startswith(f"/repos/{repo}/git/trees/t_old"): res = {"tree": [{"type": "blob", "path": "app.py", "sha": "b_old", "size": 20}, {"type": "blob", "path": "lib.py", "sha": "b_lo", "size": 20}]}
        elif path.startswith(f"/repos/{repo}/git/trees/t_new"): res = {"tree": [{"type": "blob", "path": "app.py", "sha": "b_new", "size": 22}, {"type": "blob", "path": "lib.py", "sha": "b_ln", "size": 22}]}
        elif path.startswith(f"/repos/{repo}/git/trees/t_top"): res = {"tree": [{"type": "blob", "path": "README.md", "sha": "b_readme", "size": 5}]}
        elif path == f"/repos/{repo}/git/blobs/b_old": res = {"content": base64.b64encode(b'print("real app")\n').decode()}
        elif path == f"/repos/{repo}/git/blobs/b_new": res = {"content": base64.b64encode(b'print("real app")\n\n').decode()}
        elif path == f"/repos/{repo}/git/blobs/b_lo": res = {"content": base64.b64encode(b'def lib():\n    return 1\n').decode()}
        elif path == f"/repos/{repo}/git/blobs/b_ln": res = {"content": base64.b64encode(b'def lib():\n    return 1\n\n').decode()}
        elif "/compare/" in path: res = {"_orphan": True}
        return (res, hdr) if headers else res
    o = scan.api
    scan.api = fake_api
    try:
        return scan.scan(repo, check_external=False)
    finally:
        scan.api = o
f, h = run(K, True), run(K, False)
norm = [c[:80] for c in f["notes"] if c.startswith(("B1-NORM ", "B1-BLOB "))]
print(f"K={K}: forger {f['verdict']} {norm[:1]} | honest {h['verdict']}")
sys.exit(0 if _content_note_only(f, "B1-NORM") and h["verdict"] != "CONTRADICTED" else 1)
