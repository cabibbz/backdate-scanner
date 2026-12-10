"""Date-preserving rewrite (Claude, 2026-12-09; Codex round 4, pbierkortte/co-repo-ci). Run from the project root:
    python claude_probe/date_preserving_rewrite_check.py

An orphan rewrite that keeps every commit's message and dates and only changes LICENSE (MIT -> GPLv3), plus a
new root inserted just before the original one. The blob-overlap check paired the old tip (PR 16) with the
rewritten PR 15, a DIFFERENT change whose files mostly overlap, and reported the gap between the two PRs as a
backdate. Consecutive commits of any project share most files, so overlap alone does not make two commits the
same change. Expected: no B1-BLOB / B1-NORM proof. A new commit whose message and author date match an old
commit is that commit's preserved copy, not a backdated twin of something else.
"""
import base64, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scan
from test_scan import _commit

repo = "honest/relicense"
files = {f"src/m{i}.py": f"print({i})\n".encode() for i in range(8)}
def tree(tag, lic, extra):
    blobs = dict(files)
    blobs.update(extra)
    blobs["LICENSE"] = lic
    return blobs
dates = ["2023-06-23T19:00:00Z", "2023-07-20T12:00:00Z", "2023-08-18T17:00:00Z"]
msgs = ["PR 14", "PR 15", "PR 16"]
old = [_commit(f"{i+1:040d}", d, tree=f"to{i}", msg=m) for i, (d, m) in enumerate(zip(dates, msgs))]
new = [_commit(f"{i+101:040d}", d, tree=f"tn{i}", msg=m) for i, (d, m) in enumerate(zip(dates, msgs))]
root = _commit("9" * 40, "2023-06-23T18:59:59Z", tree="troot", msg="Add LICENSE")
trees = {}
for i in range(3):
    extra = {f"src/pr{j}.py": f"x={j}\n".encode() for j in range(i + 1)}
    trees[f"to{i}"] = tree(f"to{i}", b"MIT License\n", extra)
    trees[f"tn{i}"] = tree(f"tn{i}", b"GNU GENERAL PUBLIC LICENSE v3\n", extra)
trees["troot"] = {"LICENSE": b"GNU GENERAL PUBLIC LICENSE v3\n"}
old_hist = list(reversed(old))
new_hist = list(reversed(new)) + [root]
blob_bytes = {}
def tree_json(t):
    out = []
    for p, b in trees[t].items():
        sha = f"{t}:{p}"
        blob_bytes[sha] = b
        out.append({"type": "blob", "path": p, "sha": sha if p == "LICENSE" else f"same:{p}:{b.hex()}", "size": len(b)})
        blob_bytes[f"same:{p}:{b.hex()}"] = b
    return {"tree": out}

def fake_api(path, headers=False, token=None):
    if path == f"/repos/{repo}":
        return {"created_at": "2023-06-13T00:00:00Z", "default_branch": "master", "private": False, "fork": False}
    if path.startswith(f"/repos/{repo}/commits?per_page=100"):
        return (new_hist, {"Link": ""}) if headers else new_hist
    if path.startswith(f"/repos/{repo}/activity?activity_type=force_push"):
        evs = [{"id": 1, "activity_type": "force_push", "ref": "refs/heads/master", "before": old_hist[0]["sha"], "after": new_hist[0]["sha"], "timestamp": "2026-03-16T10:00:00Z"}]
        return (evs, {}) if headers else evs
    if path.startswith(f"/repos/{repo}/commits?sha={old_hist[0]['sha']}"):
        return old_hist
    if path.startswith(f"/repos/{repo}/commits?sha={new_hist[0]['sha']}"):
        return new_hist
    if "/git/trees/" in path:
        t = path.split("/git/trees/")[1].split("?")[0]
        return tree_json(t) if t in trees else {}
    if "/git/blobs/" in path:
        b = blob_bytes.get(path.split("/git/blobs/")[1])
        return {"content": base64.b64encode(b).decode()} if b is not None else {}
    if "/compare/" in path:
        return {"_orphan": True}
    if "/activity?" in path:
        return ([], {}) if headers else []
    return []

orig = scan.api
scan.api = fake_api
try:
    r = scan.scan(repo, check_external=False)
finally:
    scan.api = orig
blobish = [c for c in r["contradictions"] if "-BLOB" in c or "-NORM" in c]
print(f"verdict {r['verdict']} | blob/norm proofs: {blobish[:1] or 'none'}")
sys.exit(1 if blobish else 0)
