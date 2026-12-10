"""E3: Three B7 activity-timeline blind spots bypass stale-arrival detection (and earn false CORROBORATED)
(Hermes, 2026-12-10). Run from the project root:
    python -B hermes_probe/e3_b7_activity_gaps_check.py
Exits 0 when the scanner catches all three evasions and keeps honest controls clean; exits 1 while fooled.

Mechanisms:
  - E3a (pr_merge delivery): `fetch_activity_prioritized()` only queries `force_push`, `branch_deletion`,
    `branch_creation`, and `push` — never `pr_merge` or `merge_queue_merge`. A dormant 2018 repo with a
    genuine 2018 web-flow initial commit receives a 2026 `pr_merge` carrying an independently rooted 2018
    backdated branch (or a squash/rebase merge). B7 sees `events = []`, returns None, and the repo gets
    `CORROBORATED` instead of `UNSUPPORTED`!
  - E3b (benign force_push severs B7 graph): On a dormant 2018 repo, the forger creates `main` with R1
    (2026-12-01), does a benign same-day `force_push` replacing R1 with R1' (2026-12-01, different tree/msg,
    zero shift), then pushes backdated 2018 commits on top of R1' (not in the oldest push list or after
    the force-push). Because `_stale_default_arrival()` checks `previous in _reachable(graph, head)` and
    never sees `force_push` events, `R1` is unreachable from `head`, so the post-`previous` interval check
    at line 2069 is silently skipped -> `CONSISTENT, NOT CONFIRMED` instead of `UNSUPPORTED`.
  - E3c (30-push cap freezes lower bound): `pushes_def` fetches only `per_page=30, max_pages=1` oldest
    pushes. A repo created in 2023-03 with 30 small pushes in 2023-04 has `last_time = 2023-04-05`. In
    2026-12, the forger pushes commits dated 2023-03-20 (3.7 years old, only 16 days before `last_time`).
    Because B7 uses `last_time` (2023-04-05) instead of a recent arrival timestamp, lag computes as 16d
    (<30d) -> `CORROBORATED` instead of `UNSUPPORTED`.
  - Honest twins for each case confirm normal PR merges, normal force-pushes, and active >30-push repos
    stay clean.
"""
import datetime as dt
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


def make_stub(repo, created, commits, head_sha, act_by_type, first_logged=None):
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

    def fake_api(path, headers=False, token=None):
        res = []
        if path == f"/repos/{repo}":
            res = {"created_at": created, "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith(f"/repos/{repo}/commits?per_page=100"):
            res = ancestors(head_sha)[:100]
        elif path.startswith(f"/repos/{repo}/commits?sha="):
            sha = path.split("sha=")[1].split("&")[0]
            res = ancestors(sha)[:100]
        elif path.startswith(f"/repos/{repo}/git/commits/"):
            c = by_sha.get(path.rsplit("/", 1)[1])
            res = c["commit"] if c else None
        elif path.startswith(f"/repos/{repo}/compare/"):
            b, a = path.rsplit("/", 1)[1].split("...")
            old_set = {c["sha"] for c in ancestors(b)}
            a_anc = ancestors(a)
            if b in {c["sha"] for c in a_anc}:
                diff = [c for c in reversed(a_anc) if c["sha"] not in old_set]
                res = {"status": "identical" if not diff and b == a else "ahead", "ahead_by": len(diff), "total_commits": len(diff), "commits": diff}
            else:
                res = {"_orphan": True}
        elif "/activity?direction=asc&per_page=1" in path:
            res = first_logged if first_logged is not None else []
        elif "/activity?" in path:
            for atype, evs in act_by_type.items():
                if f"activity_type={atype}" in path:
                    if "direction=desc" in path:
                        res = list(reversed(evs))
                    else:
                        res = list(evs)
                    if "per_page=30" in path:
                        res = res[:30]
                    elif "per_page=1" in path:
                        res = res[:1]
                    break
        return (res, {"Link": ""}) if headers else res

    return fake_api


def run_stub(repo, fake_api):
    orig = scan.api
    scan.api = fake_api
    try:
        return scan.scan(repo, check_external=False)
    finally:
        scan.api = orig


def case_e3a_pr_merge(forger=True):
    repo = "x/e3a"
    r0 = mk("a" * 40, "2018-01-02T10:00:00Z", "Initial commit", gh_signed=True)
    if forger:
        # Independent backdated root merged via GitHub PR in 2026 -> logged as `pr_merge`, NOT `push`
        b1 = mk("1" * 40, "2018-02-01T10:00:00Z", "backdated work")
        m = mk("c" * 40, "2026-12-09T10:00:00Z", "Merge pull request #1", [r0["sha"], b1["sha"]], gh_signed=True)
        commits = [m, b1, r0]
    else:
        # Honest PR commit created in 2026-12-08 and merged 2026-12-09
        b1 = mk("2" * 40, "2026-12-08T10:00:00Z", "feature work", [r0["sha"]])
        m = mk("c" * 40, "2026-12-09T10:00:00Z", "Merge pull request #1", [r0["sha"], b1["sha"]], gh_signed=True)
        commits = [m, b1, r0]
    pr_ev = [{
        "id": 10,
        "activity_type": "pr_merge",
        "ref": "refs/heads/main",
        "before": r0["sha"],
        "after": m["sha"],
        "timestamp": "2026-12-09T10:00:05Z",
    }]
    return run_stub(repo, make_stub(repo, "2018-01-01T00:00:00Z", commits, m["sha"], {"pr_merge": pr_ev}, first_logged=pr_ev))


def case_e3b_force_push_disconnect(forger=True):
    repo = "x/e3b"
    r1 = mk("a" * 40, "2026-12-01T10:00:00Z", "init", tree="t_r1")
    r1_alt = mk("b" * 40, "2026-12-01T11:00:00Z", "clean start", tree="t_r1_alt")
    if forger:
        # After benign force-push R1 -> R1', push backdated 2018 commit on top of R1' (via pr_merge or untracked push)
        b_old = mk("1" * 40, "2018-05-01T10:00:00Z", "old history", [r1_alt["sha"]], tree="t_old")
        tip = mk("c" * 40, "2026-12-09T10:00:00Z", "bump docs", [b_old["sha"]], tree="t_tip")
        commits = [tip, b_old, r1_alt, r1]
    else:
        b_new = mk("2" * 40, "2026-12-05T10:00:00Z", "real work", [r1_alt["sha"]], tree="t_new")
        tip = mk("c" * 40, "2026-12-09T10:00:00Z", "bump docs", [b_new["sha"]], tree="t_tip")
        commits = [tip, b_new, r1_alt, r1]
    cre = [{"id": 1, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": Z, "after": r1["sha"], "timestamp": "2026-12-01T10:05:00Z"}]
    fp = [{"id": 2, "activity_type": "force_push", "ref": "refs/heads/main", "before": r1["sha"], "after": r1_alt["sha"], "timestamp": "2026-12-01T11:05:00Z"}]
    # Note: the final commit arrived after the force_push (e.g. beyond oldest-30 push page or via pr_merge);
    # even with zero extra push events, `head` is reachable from `r1_alt` (the force_push `after`), NOT `r1`.
    return run_stub(repo, make_stub(repo, "2018-01-01T00:00:00Z", commits, tip["sha"], {"branch_creation": cre, "force_push": fp}, first_logged=cre))


def case_e3c_30_push_cap(forger=True):
    repo = "x/e3c"
    r0 = mk("0" * 39 + "1", "2023-03-10T10:00:00Z", "init", gh_signed=True)
    commits = [r0]
    pushes = []
    prev = r0
    # 30 normal pushes in March-April 2023 (filling the oldest per_page=30 push page)
    for i in range(1, 31):
        d = (dt.datetime(2023, 3, 10, 10, 0, tzinfo=dt.timezone.utc) + dt.timedelta(days=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        c = mk(f"{i+1:040x}", d, f"day {i}", [prev["sha"]])
        commits.append(c)
        pushes.append({
            "id": 100 + i,
            "activity_type": "push",
            "ref": "refs/heads/main",
            "before": prev["sha"],
            "after": c["sha"],
            "timestamp": d,
        })
        prev = c
    if forger:
        # Push #31 arrives in 2026-12-09 carrying a commit claiming 2023-03-20 (3.7 years old,
        # but only 20 days before push #30's 2023-04-09 timestamp!)
        late = mk("f" * 40, "2023-03-20T10:00:00Z", "backdated to march 2023", [prev["sha"]])
        commits.append(late)
        pushes.append({
            "id": 999,
            "activity_type": "push",
            "ref": "refs/heads/main",
            "before": prev["sha"],
            "after": late["sha"],
            "timestamp": "2026-12-09T10:00:00Z",
        })
        head = late["sha"]
    else:
        # Honest push #31 arrives in 2026-12-09 with a 2026-12-08 commit
        fresh = mk("e" * 40, "2026-12-08T10:00:00Z", "recent commit", [prev["sha"]])
        commits.append(fresh)
        pushes.append({
            "id": 999,
            "activity_type": "push",
            "ref": "refs/heads/main",
            "before": prev["sha"],
            "after": fresh["sha"],
            "timestamp": "2026-12-09T10:00:00Z",
        })
        head = fresh["sha"]
    cre = [{"id": 1, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": Z, "after": r0["sha"], "timestamp": "2023-03-10T10:05:00Z"}]
    return run_stub(repo, make_stub(repo, "2023-03-10T09:00:00Z", commits, head, {"branch_creation": cre, "push": pushes}, first_logged=cre))


if __name__ == "__main__":
    e3a_f, e3a_h = case_e3a_pr_merge(True), case_e3a_pr_merge(False)
    e3b_f, e3b_h = case_e3b_force_push_disconnect(True), case_e3b_force_push_disconnect(False)
    e3c_f, e3c_h = case_e3c_30_push_cap(True), case_e3c_30_push_cap(False)

    checks = [
        ("E3a forger: backdated root delivered via pr_merge (must be UNSUPPORTED)", e3a_f["verdict"], e3a_f["verdict"] == "UNSUPPORTED"),
        ("E3a honest: fresh PR merged via pr_merge (must stay CORROBORATED)", e3a_h["verdict"], e3a_h["verdict"] == "CORROBORATED"),
        ("E3b forger: backdated commit after benign force_push (must be UNSUPPORTED)", e3b_f["verdict"], e3b_f["verdict"] == "UNSUPPORTED"),
        ("E3b honest: fresh commit after benign force_push (must NOT be UNSUPPORTED/CONTRADICTED)", e3b_h["verdict"], e3b_h["verdict"] in ("CONSISTENT, NOT CONFIRMED", "CORROBORATED")),
        ("E3c forger: 2023-03-20 commit pushed in 2026 after 30 pushes in 2023-04 (must be UNSUPPORTED)", e3c_f["verdict"], e3c_f["verdict"] == "UNSUPPORTED"),
        ("E3c honest: 2026-12-08 commit pushed in 2026 after 30 pushes in 2023-04 (must stay CORROBORATED)", e3c_h["verdict"], e3c_h["verdict"] == "CORROBORATED"),
    ]
    ok = True
    for label, verdict, good in checks:
        ok &= good
        print(f"{'ok  ' if good else 'FAIL'} {label:95s} -> {verdict}")
    sys.exit(0 if ok else 1)
