"""Item 7 (PROOF_RULES): the preserved-copy exemption on the BLOB and NORMALIZED rewrite paths.
Old default-branch history: P (2024-01-01, "init"), C1 (2024-01-15, "update", tree t_c1), C2 (2024-03-15, "update",
tree t_old: app.py + lib.py, the old tip). A force push on 2024-03-20 replaces it with an orphan C2p: C2's content,
lightly perturbed (so not an exact twin), but C1's message AND both dates. `_preserved_copies` aligns C2p to C1 by
(message, author date, committer date), and the blob/normalized paths skip preserved copies, so the 60-day backward
move of C2's content is never compared.
Modes: 'norm' = every file whitespace-perturbed (only B1-NORM can see it); 'blob' = app.py perturbed, lib.py identical
(B1-BLOB). Control: the same forger with dates one day off C1's (no alignment) must yield a content note, showing the stub
reaches the check. Honest twin: C2's perturbed content keeping C2's OWN dates (a date-preserving whitespace rewrite)
must not be CONTRADICTED.
Run from the project root: python -B claude_probe/item7_borrowed_dates_perturbed_check.py (Claude, 2026-12-11)."""
import base64, os, sys
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, root); sys.dont_write_bytecode = True
import scan
from test_scan import _content_note_only, _commit
def b64(s):
    return {"content": base64.b64encode(s).decode()}
def run(mode, new_date):
    repo = "attacker/borrow"
    P = _commit("a" * 40, "2024-01-01T10:00:00Z", tree="t_p", msg="init")
    C1 = _commit("b" * 40, "2024-01-15T10:00:00Z", tree="t_c1", msg="update"); C1["parents"] = [{"sha": P["sha"]}]
    C2 = _commit("c" * 40, "2024-03-15T10:00:00Z", tree="t_old", msg="update"); C2["parents"] = [{"sha": C1["sha"]}]
    P["parents"] = []
    C2p = _commit("d" * 40, new_date, tree="t_new", msg="update"); C2p["parents"] = []
    old_hist, new_hist = [C2, C1, P], [C2p]
    app_new = (b'print("real app")\n\n', 22, "b_app_ws")
    lib_new = (b'def lib():\n    return 1\n\n', 26, "b_lib_ws") if mode == "norm" else (b'def lib():\n    return 1\n', 24, "b_lib")
    blobs = {"b_app": b'print("real app")\n', "b_lib": b'def lib():\n    return 1\n', "b_app_ws": app_new[0],
             "b_lib_ws": b'def lib():\n    return 1\n\n', "b_c1": b'print("first draft")\n', "b_p": b"# p\n"}
    trees = {"t_old": [("app.py", "b_app", 18), ("lib.py", "b_lib", 24)],
             "t_new": [("app.py", app_new[2], app_new[1]), ("lib.py", lib_new[2], lib_new[1])],
             "t_c1": [("app.py", "b_c1", 21)], "t_p": [("README.md", "b_p", 4)]}
    def fake_api(path, headers=False, token=None):
        res, hdr = [], {"Link": ""}
        if path == f"/repos/{repo}":
            res = {"created_at": "2024-01-01T09:00:00Z", "default_branch": "main", "private": False, "fork": False}
        elif path.startswith(f"/repos/{repo}/commits?sha={C2['sha']}"): res = old_hist
        elif path.startswith(f"/repos/{repo}/commits?sha={C2p['sha']}") or path.startswith(f"/repos/{repo}/commits?per_page="): res = new_hist
        elif path.startswith(f"/repos/{repo}/activity?activity_type=force_push"):
            res = [{"id": 1, "activity_type": "force_push", "ref": "refs/heads/main", "before": C2["sha"],
                    "after": C2p["sha"], "timestamp": "2024-03-20T10:00:00Z"}]
        elif path.startswith(f"/repos/{repo}/git/trees/"):
            t = path.split("/git/trees/")[1].split("?")[0]
            res = {"tree": [{"type": "blob", "path": p, "sha": s, "size": z} for p, s, z in trees.get(t, [])]}
        elif path.startswith(f"/repos/{repo}/git/blobs/"):
            res = b64(blobs[path.rsplit("/", 1)[1]])
        elif "/compare/" in path: res = {"_orphan": True}
        return (res, hdr) if headers else res
    o = scan.api
    scan.api = fake_api
    try:
        return scan.scan(repo, check_external=False)
    finally:
        scan.api = o
ok = True
for mode in ("norm", "blob"):
    f = run(mode, "2024-01-15T10:00:00Z")      # C1's exact dates: aligned to C1 as a "preserved copy"
    c = run(mode, "2024-01-16T10:00:00Z")      # one day off: no alignment (control)
    h = run(mode, "2024-03-15T10:00:00Z")      # C2's own dates: honest date-preserving rewrite
    tag = lambda r: [x[:60] for x in r["contradictions"] + [n for n in r["notes"] if "not proof" in n] if "BLOB" in x or "NORM" in x or "B1" in x][:1]
    print(f"{mode}: forger (C1's dates) {f['verdict']} {tag(f)} | control (1 day off) {c['verdict']} {tag(c)} | honest {h['verdict']}")
    rule = "B1-NORM" if mode == "norm" else "B1-BLOB"
    if not _content_note_only(c, rule):
        print(f"  SETUP FAILURE ({mode}): the control is not caught, so the stub does not reach the check"); sys.exit(2)
    ok &= _content_note_only(f, rule) and h["verdict"] != "CONTRADICTED"
sys.exit(0 if ok else 1)
