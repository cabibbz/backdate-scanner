"""E5c variant: partial rewrite (shared old base kept) + 200 padding commits, so the backdated exact twin sits on
page 3 of 4 of the new history, while the deep-twin search reads only page 2 and the last page.
Run from the project root: python -B claude_probe/e5c_middle_page_variant.py (Claude, 2026-12-10). Exits 0 when caught (fixed in Codex round 16)."""
import datetime as dt, os, sys, urllib.parse
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, root); sys.path.insert(0, os.path.join(root, "claude_probe")); sys.dont_write_bytecode = True
import scan
import e5_rewrite_pairing_bypasses_check as p
def case(forger=True):
    repo = "x/e5c2"
    base, prev = [], None
    t0 = dt.datetime(2026, 11, 2, 10, tzinfo=dt.timezone.utc)
    for i in range(150):
        c = p.mk(f"{0xb000+i:040x}", (t0 + dt.timedelta(hours=i)).strftime("%Y-%m-%dT%H:%M:%SZ"), f"base {i}", f"t_base_{i}", [prev] if prev else [])
        base.append(c); prev = c["sha"]
    o1 = p.mk("a" * 40, "2026-12-09T10:00:00Z", "real work", "t_same", [prev])
    n1 = p.mk("c" * 40, "2018-05-01T10:00:00Z" if forger else "2026-12-09T10:00:00Z", "real work", "t_same", [prev])
    chain, q = [n1], n1["sha"]
    for i in range(200):
        d = (dt.datetime(2026, 12, 9, 10, 1, tzinfo=dt.timezone.utc) + dt.timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        c = p.mk(f"{0xd000+i:040x}", d, f"pad {i}", f"t_pad_{i}", [q]); chain.append(c); q = c["sha"]
    new_hist = list(reversed(chain)) + list(reversed(base))   # 351 commits newest first
    old_hist = [o1] + list(reversed(base))
    tip = new_hist[0]["sha"]
    fps = [{"id": 1, "activity_type": "force_push", "ref": "refs/heads/main", "before": o1["sha"], "after": tip, "timestamp": "2026-12-09T11:00:00Z"}]
    def pg(rows, path):
        q = urllib.parse.parse_qs(path.split("?", 1)[1]); n = int(q.get("page", ["1"])[0]); per = int(q.get("per_page", ["30"])[0])
        last = (len(rows) + per - 1) // per; base_url = path.split("?", 1)[0] + "?" + "&".join(f"{k}={v[0]}" for k, v in q.items() if k != "page")
        hdr = {"Link": f'<https://api.github.com{base_url}&page={min(n + 1, last)}>; rel="next", <https://api.github.com{base_url}&page={last}>; rel="last"'} if last > 1 else {"Link": ""}
        return rows[(n - 1) * per: n * per], hdr
    def fake_api(path, headers=False, token=None):
        res, hdr = [], {"Link": ""}
        if path == f"/repos/{repo}":
            res = {"created_at": "2026-11-01T00:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?sha={o1['sha']}"): res, hdr = pg(old_hist, path)
        elif path.startswith(f"/repos/{repo}/commits?sha={tip}") or path.startswith(f"/repos/{repo}/commits?per_page="):
            res, hdr = pg(new_hist, path)
        elif "/compare/" in path: res = {"_orphan": True}
        elif "activity_type=force_push" in path: res = fps
        elif "/activity?direction=asc&per_page=1" in path: res = fps[:1]
        return (res, hdr) if headers else res
    return p.run_stub(repo, fake_api)
f, h = case(True), case(False)
print("E5c variant (partial rewrite, twin on page 3 of 4):  forger:", f["verdict"], "| honest:", h["verdict"])
print("  forger contradictions:", [c[:90] for c in f["contradictions"]][:2])
sys.exit(0 if f["verdict"] == "CONTRADICTED" and h["verdict"] != "CONTRADICTED" else 1)
