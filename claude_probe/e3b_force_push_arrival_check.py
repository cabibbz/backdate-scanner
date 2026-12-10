"""E3b rebuilt with delivering push logged (per CLAUDE_REVIEW.md Round 2, 2026-12-10).
Run from the project root:
    python -B hermes_probe/e3_b7_activity_gaps_check.py

Finding after rebuilding E3b faithfully (with the post-force-push delivery logged as a `push`
and a complete `_arrival_graph`, matching what GitHub actually records):
  - **Original E3b (push after force_push):** CAUGHT (`UNSUPPORTED`). When the delivering push is
    present in `/activity`, `_stale_default_arrival()` reaches line 2058 (`prior = before`) and
    inspects `tip`, catching the 2018 commit! So the original E3b claim ("a benign force-push
    breaks B7 for subsequent pushes") was an artifact of omitting the delivering push and is DROPPED.
  - **Real E3b residual (orphan force_push delivers the backdated commit directly):** STILL FOOLS
    `scan.py` (`86c6e16ec08d`). On a dormant 2018 repo, the forger creates `main` with R1 (2026-12-01,
    different tree/message) and then does a single orphan `force_push` replacing R1 with a backdated
    2018 commit (different tree/message, so B1/B3/BLOB/NORM find zero overlap), plus a fresh 2026 tip
    commit on top so `B6` sees no tip staleness... wait: `B6` only produces an informational note
    (never `UNSUPPORTED`), and B7 never sees `force_push` events, so `previous in _reachable(graph, head)`
    is False -> B7 returns `(None, None)` -> verdict is `CONSISTENT, NOT CONFIRMED` (or `CORROBORATED`
    if the dormant repo had an untouched 2018 web-flow root that the force_push keeps as ancestor, or
    if `r1` is not needed!).
    - Even stronger: dormant 2018 repo has a genuine 2018 web-flow root `R0`, followed by `C1` (2026).
      Forger force-pushes `R0 -> B_2018 -> Tip_2026` over `R0 -> C1` (different files from `C1`, so
      B1/BLOB/NORM do not fire). Because `force_push` is invisible to B7, B7 returns `(None, None)` and
      `R0`'s 2018 web-flow signature gives **`CORROBORATED`**!

Exits 0 when the scanner catches the real residual; exits 1 while fooled.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scan

Z = "0" * 40


def mk(sha, date, msg, parents=(), tree=None, gh_signed=False):
    committer_name = "GitHub" if gh_signed else "Dev"
    committer_email = "noreply@github.com" if gh_signed else "dev@example.org"
    verif = {"verified": True, "reason": "valid"} if gh_signed else {"verified": False, "reason": "unsigned"}
    return {
        "sha": sha,
        "parents": [{"sha": p} for p in parents],
        "html_url": "",
        "commit": {
            "author": {"date": date, "name": "Dev", "email": "dev@example.org"},
            "committer": {"date": date, "name": committer_name, "email": committer_email},
            "message": msg,
            "tree": {"sha": tree or ("t_" + sha[:8])},
            "verification": verif,
        },
    }


def run_graph_stub(repo, created, commits, head_sha, act_by_type, first_logged):
    by_sha = {c["sha"]: c for c in commits}

    def ancestors(sha):
        out, stack, seen = [], [sha], set()
        while stack:
            s = stack.pop()
            if s in seen or s not in by_sha:
                continue
            seen.add(s)
            out.append(by_sha[s])
            stack.extend(p["sha"] for p in by_sha[s]["parents"])
        return sorted(out, key=lambda c: c["commit"]["committer"]["date"], reverse=True)

    graph = {
        c["sha"]: (scan.ts(c["commit"]["committer"]["date"]), [p["sha"] for p in c["parents"]], scan.ts(c["commit"]["author"]["date"]))
        for c in commits
    }

    def fake_api(path, headers=False, token=None):
        res = []
        if path == f"/repos/{repo}":
            res = {"created_at": created, "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"):
            res = ancestors(head_sha)
        elif path.startswith(f"/repos/{repo}/commits?sha="):
            sha = path.split("sha=")[1].split("&")[0]
            res = ancestors(sha)
        elif path.startswith(f"/repos/{repo}/git/commits/"):
            c = by_sha.get(path.rsplit("/", 1)[1])
            res = c["commit"] if c else None
        elif path.startswith(f"/repos/{repo}/git/trees/"):
            t = path.split("/git/trees/")[1].split("?")[0]
            res = {"tree": [{"type": "blob", "path": f"{t}.txt", "sha": f"blob_{t}", "size": 20}]}
        elif path.startswith(f"/repos/{repo}/compare/"):
            b, a = path.rsplit("/", 1)[1].split("...")
            a_anc = {c["sha"] for c in ancestors(a)}
            b_anc = {c["sha"] for c in ancestors(b)}
            if b in a_anc:
                res = {"status": "ahead", "ahead_by": len(a_anc - b_anc), "total_commits": len(a_anc - b_anc), "commits": []}
            elif a_anc & b_anc:
                res = {"status": "diverged", "ahead_by": len(a_anc - b_anc), "behind_by": len(b_anc - a_anc)}
            else:
                res = {"_orphan": True}
        elif "/activity?direction=asc&per_page=1" in path:
            res = first_logged
        elif "/activity?" in path:
            for atype, evs in act_by_type.items():
                if f"activity_type={atype}" in path:
                    res = list(evs)
                    break
        return (res, {"Link": ""}) if headers else res

    orig_api, orig_def, orig_ag, orig_as = scan.api, scan._default_api, scan._arrival_graph, scan.api_status
    def fake_api_status(path, headers=False, token=None):
        res = fake_api(path, headers=False, token=token)
        if isinstance(res, dict) and res.get("_orphan"):
            return (404, None, {}) if headers else (404, None)
        return (200, res, {}) if headers else (200, res)
    try:
        scan.api = fake_api
        scan._default_api = fake_api
        scan.api_status = fake_api_status
        scan._arrival_graph = lambda name, tips: graph
        return scan.scan(repo, check_external=False)
    finally:
        scan.api, scan._default_api, scan._arrival_graph, scan.api_status = orig_api, orig_def, orig_ag, orig_as


def case_original_e3b_with_push_logged():
    # Rebuilt faithfully: force_push R1->R1', THEN delivering push R1'->tip logged in /activity.
    # B7 catches this already -> original E3b claim is dropped.
    r1 = mk("a" * 40, "2026-12-01T10:00:00Z", "init", tree="t_r1")
    r1_alt = mk("b" * 40, "2026-12-01T11:00:00Z", "clean start", tree="t_r1_alt")
    b_old = mk("1" * 40, "2018-05-01T10:00:00Z", "old history", [r1_alt["sha"]], tree="t_old")
    tip = mk("c" * 40, "2026-12-09T10:00:00Z", "bump docs", [b_old["sha"]], tree="t_tip")
    cre = [{"id": 1, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": Z, "after": r1["sha"], "timestamp": "2026-12-01T10:05:00Z"}]
    fp = [{"id": 2, "activity_type": "force_push", "ref": "refs/heads/main", "before": r1["sha"], "after": r1_alt["sha"], "timestamp": "2026-12-01T11:05:00Z"}]
    push = [{"id": 3, "activity_type": "push", "ref": "refs/heads/main", "before": r1_alt["sha"], "after": tip["sha"], "timestamp": "2026-12-09T10:05:00Z"}]
    return run_graph_stub("x/e3b-orig", "2018-01-01T00:00:00Z", [tip, b_old, r1_alt, r1], tip["sha"],
                          {"branch_creation": cre, "force_push": fp, "push": push}, cre)


def case_e3b_force_push_delivery(forger=True):
    # Real residual: dormant 2018 web-flow root R0 + one 2026 scratch push C1, then a `force_push`
    # delivers R0 -> B_2018 -> Tip_2026 (different files from C1, so B1/BLOB/NORM do not match).
    # Because B7 never sees `force_push`, `R0`'s 2018 web-flow anchor grants CORROBORATED!
    r0 = mk("a" * 40, "2018-01-02T10:00:00Z", "Initial commit", tree="t_r0", gh_signed=True)
    c1 = mk("b" * 40, "2026-12-08T10:00:00Z", "scratch", [r0["sha"]], tree="t_c1")
    mid_date = "2018-05-01T10:00:00Z" if forger else "2026-12-08T12:00:00Z"
    mid = mk("1" * 40, mid_date, "real payload", [r0["sha"]], tree="t_mid")
    tip = mk("c" * 40, "2026-12-09T10:00:00Z", "bump docs", [mid["sha"]], tree="t_tip")
    push = [{"id": 1, "activity_type": "push", "ref": "refs/heads/main", "before": r0["sha"], "after": c1["sha"], "timestamp": "2026-12-08T10:05:00Z"}]
    fp = [{"id": 2, "activity_type": "force_push", "ref": "refs/heads/main", "before": c1["sha"], "after": tip["sha"], "timestamp": "2026-12-09T10:05:00Z"}]
    return run_graph_stub("x/e3b-fp", "2018-01-01T00:00:00Z", [tip, mid, c1, r0], tip["sha"],
                          {"push": push, "force_push": fp}, push)


def case_e3b_honest_reset_to_ancestor():
    # Honest control: force_push resets `main` back to an old ancestor already in `before` (2018-01-02).
    # Must NOT trigger B7 stale arrival or UNSUPPORTED/CONTRADICTED.
    r0 = mk("a" * 40, "2018-01-02T10:00:00Z", "Initial commit", tree="t_r0", gh_signed=True)
    c1 = mk("b" * 40, "2026-12-08T10:00:00Z", "bad experiment", [r0["sha"]], tree="t_c1")
    push = [{"id": 1, "activity_type": "push", "ref": "refs/heads/main", "before": r0["sha"], "after": c1["sha"], "timestamp": "2026-12-08T10:05:00Z"}]
    fp = [{"id": 2, "activity_type": "force_push", "ref": "refs/heads/main", "before": c1["sha"], "after": r0["sha"], "timestamp": "2026-12-09T10:05:00Z"}]
    return run_graph_stub("x/e3b-reset", "2018-01-01T00:00:00Z", [c1, r0], r0["sha"],
                          {"push": push, "force_push": fp}, push)


if __name__ == "__main__":
    orig = case_original_e3b_with_push_logged()
    fp_f = case_e3b_force_push_delivery(True)
    fp_h = case_e3b_force_push_delivery(False)
    fp_reset = case_e3b_honest_reset_to_ancestor()

    checks = [
        ("E3b original (delivering push logged): already caught -> UNSUPPORTED",
         orig["verdict"], orig["verdict"] == "UNSUPPORTED"),
        ("E3b residual forger (2018 commit delivered directly by force_push on dormant 2018 web-flow repo): must be UNSUPPORTED",
         fp_f["verdict"], fp_f["verdict"] == "UNSUPPORTED"),
        ("E3b residual honest (2026 commit delivered by force_push on dormant 2018 web-flow repo): must NOT be UNSUPPORTED/CONTRADICTED",
         fp_h["verdict"], fp_h["verdict"] in ("CONSISTENT, NOT CONFIRMED", "CORROBORATED")),
        ("E3b honest reset (force_push reset back to 2018 ancestor): must NOT be UNSUPPORTED/CONTRADICTED",
         fp_reset["verdict"], fp_reset["verdict"] in ("CONSISTENT, NOT CONFIRMED", "CORROBORATED")),
    ]
    ok = True
    for label, verdict, good in checks:
        ok &= good
        print(f"{'ok  ' if good else 'FAIL'} {label:120s} -> {verdict}")
    sys.exit(0 if ok else 1)
