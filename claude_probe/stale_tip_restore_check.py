"""False accusation in every version through round 18 (Claude, 2026-12-11; fixed in Codex round 19). Must-not-fire: the old tip's last commit only bumped LICENSE (excluded from content proof), so
the snapshot an honest user restores already existed at P1. Old history: P1 (2020-06-01: app.py, lib.py, README.md,
LICENSE 2020), T (2026-11-01: LICENSE year bumped only). Force push 2026-12-01 to orphan N dated 2020-06-15 whose tree IS
P1's tree (mode same) or P1's files CRLF-perturbed (mode ws). Nothing in N postdates 2020-06-01, so N's claimed date
is not contradicted by anything. Control (must fire): T also changed app.py and N carries T's app.py.
The proof dates the matched content by the replaced TIP, not by the first replaced commit that already held it
(pattern 3). Run from the project root: python -B claude_probe/stale_tip_restore_check.py"""
import base64, os, sys
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, root); sys.dont_write_bytecode = True
import scan
from test_scan import _content_note_only, _commit
def run(mode, tip_changes_code):
    repo = "honest/restore"
    P1 = _commit("a" * 40, "2020-06-01T10:00:00Z", tree="t_p1", msg="work"); P1["parents"] = []
    T = _commit("c" * 40, "2026-11-01T10:00:00Z", tree="t_tip", msg="Update LICENSE year"); T["parents"] = [{"sha": P1["sha"]}]
    N = _commit("d" * 40, "2020-06-15T10:00:00Z", tree="t_p1" if (mode == "same" and not tip_changes_code) else "t_n", msg="Restore from backup"); N["parents"] = []
    B = {"app0": b'def app():\n    return "real application code"\n', "lib0": b'def lib(x):\n    return x * 2 + 1\n',
         "app1": b'def app():\n    return "rewritten in 2026 with new logic"\n', "rd0": b"# Project\nUsage notes.\n",
         "lic0": b"MIT License\nCopyright (c) 2020 Dev\n", "lic1": b"MIT License\nCopyright (c) 2020-2026 Dev\n"}
    ws = (lambda b: b.replace(b"\n", b"\r\n")) if mode == "ws" else (lambda b: b)
    for k in ("app0", "lib0", "app1", "rd0", "lic0"):
        B["w" + k] = ws(B[k])
    def e(path, b): return {"type": "blob", "path": path, "sha": b, "size": len(B[b])}
    app_tip = "app1" if tip_changes_code else "app0"
    trees = {"t_p1": [e("app.py", "app0"), e("lib.py", "lib0"), e("README.md", "rd0"), e("LICENSE", "lic0")],
             "t_tip": [e("app.py", app_tip), e("lib.py", "lib0"), e("README.md", "rd0"), e("LICENSE", "lic1")]}
    pre = "w" if mode == "ws" else ""
    trees["t_n"] = [e("app.py", pre + app_tip), e("lib.py", pre + "lib0"), e("README.md", pre + "rd0"), e("LICENSE", pre + "lic0")]
    old_hist, new_hist = [T, P1], [N]
    def fake_api(path, headers=False, token=None):
        res, hdr = [], {"Link": ""}
        if path == f"/repos/{repo}":
            res = {"created_at": "2020-06-01T09:00:00Z", "default_branch": "main", "private": False, "fork": False}
        elif path.startswith(f"/repos/{repo}/commits?sha={T['sha']}"): res = old_hist
        elif path.startswith(f"/repos/{repo}/commits?sha={N['sha']}") or path.startswith(f"/repos/{repo}/commits?per_page="): res = new_hist
        elif path.startswith(f"/repos/{repo}/activity?activity_type=force_push"):
            res = [{"id": 1, "activity_type": "force_push", "ref": "refs/heads/main", "before": T["sha"], "after": N["sha"], "timestamp": "2026-12-01T10:00:00Z"}]
        elif path.startswith(f"/repos/{repo}/git/trees/"):
            res = {"tree": trees.get(path.split("/git/trees/")[1].split("?")[0], [])}
        elif path.startswith(f"/repos/{repo}/git/blobs/"):
            res = {"content": base64.b64encode(B[path.rsplit("/", 1)[1]]).decode()}
        elif "/compare/" in path: res = {"_orphan": True}
        return (res, hdr) if headers else res
    o = scan.api; scan.api = fake_api
    try: return scan.scan(repo, check_external=False)
    finally: scan.api = o
bad = 0
for mode in ("same", "ws"):
    h, c = run(mode, False), run(mode, True)
    tag = lambda r: [x[:60] for x in r["contradictions"] + [n for n in r["notes"] if "not proof" in n]][:1]
    print(f"{mode}: honest restore of P1 {h['verdict']} {tag(h)} | control (2026 code) {c['verdict']} {tag(c)}")
    bad += h["verdict"] == "CONTRADICTED"
    if not _content_note_only(c):
        print("SETUP FAILURE: control not caught"); sys.exit(2)
sys.exit(1 if bad else 0)
