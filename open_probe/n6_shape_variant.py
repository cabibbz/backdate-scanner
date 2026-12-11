"""N6 shape variants: perturbed (whitespace) orphan twin of an old tip with NFILES substantive files, K fresh
commits on top, optionally EXTRA unrelated files added to the twin. B1-NORM compares at most 12 files and needs half of
the old tree, so a whitespace-perturbed project of more than ~24 files is never proved (any depth, before and after round 17);
the round-17 deep search also needs an identical path set, so one added file hides a twin past the first 100 commits.
Run from the project root: python -B open_probe/n6_shape_variant.py [K NFILES EXTRA]   (default runs 5 30 0 and 120 2 1;
exits 1 while either is open) (Claude, 2026-12-11)
Since Codex round 18 these stubs exercise only the bounded REST fallback (no git objects); the git-transport path
is covered by claude_probe/n6_git_content_check.py. Open only when git is unavailable."""
import base64, os, sys, urllib.parse
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, root); sys.dont_write_bytecode = True
import scan
from test_scan import _content_note_only, _commit
def run(forger, K, NF, EX):
    repo = "attacker/ws4"
    old_sha, fake18 = "1" * 40, "2" * 40
    c_old = _commit(old_sha, "2026-12-09T10:00:00Z", tree="t_old", msg="init")
    c_fake = _commit(fake18, "2018-05-01T10:00:00Z" if forger else "2026-12-09T10:00:30Z", tree="t_new", msg="init.")
    fresh = [_commit(f"{i+3:040d}", f"2026-12-09T{10 + (i // 60):02d}:{i % 60:02d}:30Z", tree=f"t_top{i}", msg=f"readme {i}") for i in range(K)]
    for i, c in enumerate(fresh):
        c["parents"] = [{"sha": (fresh[i - 1]["sha"] if i else fake18)}]
    fresh.reverse(); new_hist = fresh + [c_fake]; tip = new_hist[0]["sha"]
    blobs, old_t, new_t = {"b_readme": b"hi\n"}, [], []
    for i in range(NF):
        body = f"def f{i}(x):\n    return x * {i} + {i * 7}\n\n\nclass C{i}:\n    pass\n".encode()
        blobs[f"o{i}"] = body; blobs[f"n{i}"] = body.replace(b"\n", b"\r\n") + b"\n"
        old_t.append({"type": "blob", "path": f"src/m{i}.py", "sha": f"o{i}", "size": len(body)})
        new_t.append({"type": "blob", "path": f"src/m{i}.py", "sha": f"n{i}", "size": len(blobs[f"n{i}"])})
    for j in range(EX):
        b = f"extra file {j} with enough text to count as substantive content here\n".encode(); blobs[f"x{j}"] = b
        new_t.append({"type": "blob", "path": f"EXTRA{j}.txt", "sha": f"x{j}", "size": len(b)})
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
        elif path.startswith(f"/repos/{repo}/git/trees/t_old"): res = {"tree": old_t}
        elif path.startswith(f"/repos/{repo}/git/trees/t_new"): res = {"tree": new_t}
        elif path.startswith(f"/repos/{repo}/git/trees/t_top"): res = {"tree": [{"type": "blob", "path": "README.md", "sha": "b_readme", "size": 3}]}
        elif path.startswith(f"/repos/{repo}/git/blobs/"):
            b = path.rsplit("/", 1)[1]; res = {"content": base64.b64encode(blobs[b]).decode()} if b in blobs else None
        elif "/compare/" in path: res = {"_orphan": True}
        return (res, hdr) if headers else res
    o = scan.api; scan.api = fake_api
    try: return scan.scan(repo, check_external=False)
    finally: scan.api = o
cases = [tuple(int(x) for x in sys.argv[1:4])] if len(sys.argv) > 3 else [(5, 30, 0), (120, 2, 1)]
bad = 0
for K, NF, EX in cases:
    f, h = run(True, K, NF, EX), run(False, K, NF, EX)
    norm = [c[:50] for c in f["notes"] if c.startswith(("B1-NORM ", "B1-BLOB "))]
    print(f"K={K} files={NF} extra={EX}: forger {f['verdict']} {norm[:1]} | honest {h['verdict']}")
    bad += not _content_note_only(f, "B1-NORM") or h["verdict"] == "CONTRADICTED"
sys.exit(1 if bad else 0)
