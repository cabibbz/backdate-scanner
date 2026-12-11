"""Variant of open_probe/n6_deep_padding_variant.py for reviewing the round-17 fix: D backdated DECOY commits
below the perturbed twin (ancestors, dated before it), each with the SAME paths (app.py, lib.py) but unrelated
content, plus K fresh commits on top. A fix that ranks candidates by date order, path set or position is fooled.
Round 17 catches D <= 10; at D = 40 the 32-listing / 6-normalization budget misses the twin (reported as "read N of M").
Run from the project root: python -B open_probe/n6_decoy_variant.py [K] [D]   (default K=250 D=40; exits 1 while open) (Claude, 2026-12-11)
Since Codex round 18 these stubs exercise only the bounded REST fallback (no git objects); the git-transport path
is covered by claude_probe/n6_git_content_check.py. Open only when git is unavailable."""
import base64, os, sys, urllib.parse
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); K = int(sys.argv[1]) if len(sys.argv) > 1 else 250; D = int(sys.argv[2]) if len(sys.argv) > 2 else 40
sys.path.insert(0, root); sys.dont_write_bytecode = True
import scan
from test_scan import _content_note_only, _commit
def run(k, d, forger=True):
    repo = "attacker/ws3"
    old_sha, fake18 = "1" * 40, "2" * 40
    c_old = _commit(old_sha, "2026-12-09T10:00:00Z", tree="t_old", msg="init")
    c_fake = _commit(fake18, "2018-05-01T10:00:00Z" if forger else "2026-12-09T10:00:30Z", tree="t_new", msg="init.")
    decoys = [_commit(f"{9000 + i:040d}", f"2017-{1 + i % 12:02d}-{1 + i // 12:02d}T10:00:00Z", tree=f"t_dec{i}", msg=f"wip {i}") for i in range(d)]
    for i, c in enumerate(decoys):
        c["parents"] = [{"sha": decoys[i - 1]["sha"]}] if i else []
    c_fake["parents"] = [{"sha": decoys[-1]["sha"]}] if decoys else []
    fresh = [_commit(f"{i+3:040d}", f"2026-12-09T{10 + (i // 60):02d}:{i % 60:02d}:30Z", tree=f"t_top{i}", msg=f"readme {i}") for i in range(k)]
    for i, c in enumerate(fresh):
        c["parents"] = [{"sha": (fresh[i - 1]["sha"] if i else fake18)}]
    fresh.reverse()
    new_hist = fresh + [c_fake] + list(reversed(decoys))
    tip = new_hist[0]["sha"]
    def pg(rows, path):
        q = urllib.parse.parse_qs(path.split("?", 1)[1]); n = int(q.get("page", ["1"])[0]); per = int(q.get("per_page", ["30"])[0])
        last = (len(rows) + per - 1) // per; base = path.split("?", 1)[0] + "?" + "&".join(f"{a}={b[0]}" for a, b in q.items() if a != "page")
        hdr = {"Link": f'<https://api.github.com{base}&page={min(n + 1, last)}>; rel="next", <https://api.github.com{base}&page={last}>; rel="last"'} if last > 1 else {"Link": ""}
        return rows[(n - 1) * per: n * per], hdr
    blobs = {"b_old": b'print("real app")\n', "b_new": b'print("real app")\n\n', "b_lo": b'def lib():\n    return 1\n',
             "b_ln": b'def lib():\n    return 1\n\n', "b_readme": b"hi\n"}
    for i in range(d):
        blobs[f"b_d{i}a"] = f'print("decoy {i}")\n'.encode(); blobs[f"b_d{i}b"] = f"def lib():\n    return {i + 100}\n".encode()
    def fake_api(path, headers=False, token=None):
        res, hdr = [], {"Link": ""}
        if path == f"/repos/{repo}":
            res = {"created_at": "2026-12-09T09:00:00Z", "default_branch": "main", "private": False, "fork": False}
        elif path.startswith(f"/repos/{repo}/commits?sha={old_sha}"): res = [c_old]
        elif path.startswith(f"/repos/{repo}/commits?sha={tip}") or path.startswith(f"/repos/{repo}/commits?per_page="): res, hdr = pg(new_hist, path)
        elif path.startswith(f"/repos/{repo}/commits/"):
            sha = path.rsplit("/", 1)[1].split("?")[0]; res = next((c for c in new_hist + [c_old] if c["sha"] == sha), None)
        elif path.startswith(f"/repos/{repo}/git/commits/"):
            sha = path.rsplit("/", 1)[1]; c = next((c for c in new_hist + [c_old] if c["sha"] == sha), None); res = c["commit"] if c else None
        elif path.startswith(f"/repos/{repo}/activity?activity_type=force_push"):
            res = [{"id": 1, "activity_type": "force_push", "ref": "refs/heads/main", "before": old_sha, "after": tip, "timestamp": "2026-12-09T13:00:00Z"}]
        elif path.startswith(f"/repos/{repo}/git/trees/t_old"): res = {"tree": [{"type": "blob", "path": "app.py", "sha": "b_old", "size": 20}, {"type": "blob", "path": "lib.py", "sha": "b_lo", "size": 20}]}
        elif path.startswith(f"/repos/{repo}/git/trees/t_new"): res = {"tree": [{"type": "blob", "path": "app.py", "sha": "b_new", "size": 22}, {"type": "blob", "path": "lib.py", "sha": "b_ln", "size": 22}]}
        elif path.startswith(f"/repos/{repo}/git/trees/t_dec"):
            i = int(path.split("t_dec")[1].split("?")[0]); res = {"tree": [{"type": "blob", "path": "app.py", "sha": f"b_d{i}a", "size": 20}, {"type": "blob", "path": "lib.py", "sha": f"b_d{i}b", "size": 24}]}
        elif path.startswith(f"/repos/{repo}/git/trees/t_top"): res = {"tree": [{"type": "blob", "path": "README.md", "sha": "b_readme", "size": 5}]}
        elif path.startswith(f"/repos/{repo}/git/blobs/"):
            b = path.rsplit("/", 1)[1]; res = {"content": base64.b64encode(blobs[b]).decode()} if b in blobs else None
        elif "/compare/" in path: res = {"_orphan": True}
        return (res, hdr) if headers else res
    o = scan.api
    scan.api = fake_api
    try:
        return scan.scan(repo, check_external=False)
    finally:
        scan.api = o
f, h = run(K, D, True), run(K, D, False)
norm = [c[:70] for c in f["notes"] if c.startswith(("B1-NORM ", "B1-BLOB "))]
print(f"K={K} D={D}: forger {f['verdict']} {norm[:1]} | honest {h['verdict']}")
sys.exit(0 if _content_note_only(f, "B1-NORM") and h["verdict"] != "CONTRADICTED" else 1)
