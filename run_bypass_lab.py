"""Adversarial bypass test harness for backdate-scanner.

Exercises specific evasions against scan.py and GitHub's /activity, /commits,
and /git/commits endpoints using a disposable private repository on cabibbz.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

TOK = subprocess.check_output(["gh", "auth", "token"], text=True).strip()
REPO = "cabibbz/backdate-scanner-lab-20261209"
REMOTE = f"https://x-access-token:{TOK}@github.com/{REPO}.git"


def api(path, method="GET", body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        "https://api.github.com" + path,
        data=data,
        method=method,
        headers={
            "Authorization": "Bearer " + TOK,
            "Accept": "application/vnd.github+json",
            "User-Agent": "repo-date-audit",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            txt = r.read().decode("utf-8")
            return r.status, (json.loads(txt) if txt else None)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def git(cwd, *args, env=None):
    e = os.environ.copy()
    if env:
        e.update(env)
    return subprocess.run(
        ["git", *args], cwd=cwd, env=e, check=True, capture_output=True, text=True
    ).stdout.strip()


def run_scan(repo=REPO):
    env = os.environ.copy()
    env["GH_TOKEN"] = TOK
    return subprocess.run(
        [sys.executable, r"C:\Users\me\Desktop\backdate-scanner\scan.py", repo],
        env=env,
        capture_output=True,
        text=True,
    ).stdout.strip()


def dump_activity(repo=REPO, limit=12):
    st, acts = api(f"/repos/{repo}/activity?per_page=100")
    print(f"  /activity ({len(acts or [])} entries):")
    for a in (acts or [])[:limit]:
        print(
            f"    {a['timestamp']} {a['activity_type']:16s} {a['ref']:25s} {a['before'][:8]}->{a['after'][:8]}"
        )
    return acts or []


def create_repo(name):
    st, res = api(
        "/user/repos",
        method="POST",
        body={
            "name": name,
            "private": True,
            "auto_init": False,
            "description": "Disposable adversarial test lab for backdate-scanner",
        },
    )
    if st not in (201, 422):
        raise RuntimeError(f"create_repo {name} failed: {st} {res}")
    return f"cabibbz/{name}"


def delete_repo(full_name):
    st, res = api(f"/repos/{full_name}", method="DELETE")
    print(f"  cleanup DELETE {full_name}: status={st}")


def main():
    tmp = tempfile.mkdtemp(prefix="bdlab_")
    results = {}
    try:
        # =====================================================================
        # LAB A: Clean repo -> Bypass 1 (Branch-swap: 0 force_push)
        # =====================================================================
        git(tmp, "init", "-b", "main")
        git(tmp, "config", "user.name", "Test Dev")
        git(tmp, "config", "user.email", "testdev@example.com")
        git(tmp, "remote", "add", "origin", REMOTE)

        with open(os.path.join(tmp, "app.py"), "w") as f:
            f.write('print("hello v1")\n')
        git(tmp, "add", "app.py")
        git(tmp, "commit", "-m", "initial commit")
        orig_c1 = git(tmp, "rev-parse", "HEAD")

        with open(os.path.join(tmp, "app.py"), "w") as f:
            f.write('print("hello v2")\n')
        git(tmp, "add", "app.py")
        git(tmp, "commit", "-m", "add v2")
        orig_c2 = git(tmp, "rev-parse", "HEAD")

        git(tmp, "push", "-u", "origin", "main")
        time.sleep(2)

        print("=== BASELINE (clean 2026 repo) ===")
        base_out = run_scan()
        print(base_out)
        dump_activity()

        # BYPASS 1: Branch-swap + default-branch switch + delete old main + recreate main
        git(tmp, "checkout", "--orphan", "clean_main")
        git(tmp, "rm", "-rf", ".")
        with open(os.path.join(tmp, "app.py"), "w") as f:
            f.write('print("hello v1")\n')
        git(tmp, "add", "app.py")
        git(
            tmp,
            "commit",
            "-m",
            "initial commit",
            env={
                "GIT_AUTHOR_DATE": "2018-05-01T12:00:00Z",
                "GIT_COMMITTER_DATE": "2018-05-01T12:00:00Z",
            },
        )
        with open(os.path.join(tmp, "app.py"), "w") as f:
            f.write('print("hello v2")\n')
        git(tmp, "add", "app.py")
        git(
            tmp,
            "commit",
            "-m",
            "add v2",
            env={
                "GIT_AUTHOR_DATE": "2018-05-02T12:00:00Z",
                "GIT_COMMITTER_DATE": "2018-05-02T12:00:00Z",
            },
        )
        git(tmp, "push", "-u", "origin", "clean_main")
        st1, _ = api(f"/repos/{REPO}", method="PATCH", body={"default_branch": "clean_main"})
        git(tmp, "push", "origin", "--delete", "main")
        git(tmp, "branch", "-f", "main", "clean_main")
        git(tmp, "push", "origin", "main")
        st2, _ = api(f"/repos/{REPO}", method="PATCH", body={"default_branch": "main"})
        git(tmp, "push", "origin", "--delete", "clean_main")
        time.sleep(2)

        print("\n=== BYPASS 1: Branch-swap (delete + recreate main, 0 force_push) ===")
        b1_out = run_scan()
        print(b1_out)
        acts1 = dump_activity()
        st_old, old_c = api(f"/repos/{REPO}/git/commits/{orig_c2}")
        print(
            f"  old deleted tip {orig_c2[:10]} still served? status={st_old} "
            f"committer_date={old_c['committer']['date'] if isinstance(old_c, dict) else None}"
        )
        results["bypass1_branch_swap"] = {
            "scan": b1_out,
            "force_pushes_logged": sum(1 for a in acts1 if a["activity_type"] == "force_push"),
            "branch_deletions_logged": sum(1 for a in acts1 if a["activity_type"] == "branch_deletion"),
            "old_deleted_tip_served": st_old == 200,
        }

        # =====================================================================
        # BYPASS 2: Author-date-only backdating (committer date = today!)
        # GitHub commit history UI shows author date; scan.py only checks committer date!
        # =====================================================================
        repo2 = create_repo("backdate-lab-b2-author-only")
        try:
            t2 = os.path.join(tmp, "r2")
            os.makedirs(t2)
            git(t2, "init", "-b", "main")
            git(t2, "config", "user.name", "Test Dev")
            git(t2, "config", "user.email", "testdev@example.com")
            git(t2, "remote", "add", "origin", f"https://x-access-token:{TOK}@github.com/{repo2}.git")

            with open(os.path.join(t2, "app.py"), "w") as f:
                f.write('print("v1")\n')
            git(t2, "add", "app.py")
            git(t2, "commit", "-m", "initial commit")
            git(t2, "push", "-u", "origin", "main")
            time.sleep(1)

            # Force-push rewrite changing ONLY GIT_AUTHOR_DATE to 2018-05-01
            git(
                t2,
                "commit",
                "--amend",
                "--no-edit",
                "--date=2018-05-01T12:00:00Z",
            )
            git(t2, "push", "--force", "origin", "main")
            time.sleep(2)

            print("\n=== BYPASS 2: Author-date-only rewrite (GIT_COMMITTER_DATE left at 2026) ===")
            b2_out = run_scan(repo2)
            print(b2_out)
            dump_activity(repo2)
            _, c_head = api(f"/repos/{repo2}/commits?per_page=1")
            c0 = c_head[0]["commit"]
            print(
                f"  HEAD author.date={c0['author']['date']} vs committer.date={c0['committer']['date']}"
            )
            results["bypass2_author_only"] = {
                "scan": b2_out,
                "author_date": c0["author"]["date"],
                "committer_date": c0["committer"]["date"],
            }
        finally:
            delete_repo(repo2)

        # =====================================================================
        # BYPASS 3: Tree+message perturbation + 1 fresh tip commit (defeating B1 + B6)
        # =====================================================================
        repo3 = create_repo("backdate-lab-b3-perturb")
        try:
            t3 = os.path.join(tmp, "r3")
            os.makedirs(t3)
            git(t3, "init", "-b", "main")
            git(t3, "config", "user.name", "Test Dev")
            git(t3, "config", "user.email", "testdev@example.com")
            git(t3, "remote", "add", "origin", f"https://x-access-token:{TOK}@github.com/{repo3}.git")

            with open(os.path.join(t3, "app.py"), "w") as f:
                f.write('print("v1")\n')
            git(t3, "add", "app.py")
            git(t3, "commit", "-m", "initial commit")
            with open(os.path.join(t3, "app.py"), "w") as f:
                f.write('print("v2")\n')
            git(t3, "add", "app.py")
            git(t3, "commit", "-m", "add v2")
            git(t3, "push", "-u", "origin", "main")
            time.sleep(1)

            # Rewrite with 1-byte file tweak (.gitkeep) + trailing period on msg + 1 fresh tip commit
            git(t3, "checkout", "--orphan", "rewritten")
            git(t3, "rm", "-rf", ".")
            with open(os.path.join(t3, "app.py"), "w") as f:
                f.write('print("v1")\n')
            with open(os.path.join(t3, ".gitkeep"), "w") as f:
                f.write("")
            git(t3, "add", ".")
            git(
                t3,
                "commit",
                "-m",
                "initial commit.",
                env={
                    "GIT_AUTHOR_DATE": "2018-05-01T12:00:00Z",
                    "GIT_COMMITTER_DATE": "2018-05-01T12:00:00Z",
                },
            )
            with open(os.path.join(t3, "app.py"), "w") as f:
                f.write('print("v2")\n')
            git(t3, "add", ".")
            git(
                t3,
                "commit",
                "-m",
                "add v2.",
                env={
                    "GIT_AUTHOR_DATE": "2018-05-02T12:00:00Z",
                    "GIT_COMMITTER_DATE": "2018-05-02T12:00:00Z",
                },
            )
            with open(os.path.join(t3, "README.md"), "w") as f:
                f.write("# readme\n")
            git(t3, "add", "README.md")
            git(t3, "commit", "-m", "add readme")
            git(t3, "branch", "-f", "main", "rewritten")
            git(t3, "push", "--force", "origin", "main")
            time.sleep(2)

            print("\n=== BYPASS 3: Tree+message perturbation + 1 fresh tip commit ===")
            b3_out = run_scan(repo3)
            print(b3_out)
            dump_activity(repo3)
            results["bypass3_perturb_plus_fresh_tip"] = {"scan": b3_out}
        finally:
            delete_repo(repo3)

        # =====================================================================
        # BYPASS 4: Force-push flooding (> MAX_FORCE_PUSHES = 25)
        # =====================================================================
        repo4 = create_repo("backdate-lab-b4-flood")
        try:
            t4 = os.path.join(tmp, "r4")
            os.makedirs(t4)
            git(t4, "init", "-b", "main")
            git(t4, "config", "user.name", "Test Dev")
            git(t4, "config", "user.email", "testdev@example.com")
            git(t4, "remote", "add", "origin", f"https://x-access-token:{TOK}@github.com/{repo4}.git")

            with open(os.path.join(t4, "app.py"), "w") as f:
                f.write('print("v1")\n')
            git(t4, "add", "app.py")
            git(t4, "commit", "-m", "initial commit")
            git(t4, "push", "-u", "origin", "main")

            # Do the guilty B1 backdate force-push on main
            git(
                t4,
                "commit",
                "--amend",
                "--no-edit",
                env={
                    "GIT_AUTHOR_DATE": "2018-05-01T12:00:00Z",
                    "GIT_COMMITTER_DATE": "2018-05-01T12:00:00Z",
                },
            )
            git(t4, "push", "--force", "origin", "main")

            # Now bury it under 26 innocent force-pushes on a scratch branch (then delete scratch branch)
            git(t4, "checkout", "-b", "noise")
            for i in range(26):
                with open(os.path.join(t4, "noise.txt"), "w") as f:
                    f.write(f"n={i}\n")
                git(t4, "add", "noise.txt")
                if i == 0:
                    git(t4, "commit", "-m", f"noise {i}")
                    git(t4, "push", "-u", "origin", "noise")
                else:
                    git(t4, "commit", "--amend", "-m", f"noise {i}")
                    git(t4, "push", "--force", "origin", "noise")
            # One extra force push so total force_pushes on noise = 26
            with open(os.path.join(t4, "noise.txt"), "w") as f:
                f.write("n=26\n")
            git(t4, "add", "noise.txt")
            git(t4, "commit", "--amend", "-m", "noise 26")
            git(t4, "push", "--force", "origin", "noise")
            git(t4, "push", "origin", "--delete", "noise")
            time.sleep(2)

            print("\n=== BYPASS 4: Force-push flooding (26 scratch force-pushes bury the guilty one) ===")
            b4_out = run_scan(repo4)
            print(b4_out)
            results["bypass4_fp_flood"] = {"scan": b4_out}
        finally:
            delete_repo(repo4)

        # =====================================================================
        # BYPASS 5: Web-commit "CORROBORATED" spoof test (does a web edit on top of
        # backdated history fool the anchor check? What about within 30d?)
        # Plus TAG push visibility in /activity!
        # =====================================================================
        repo5 = create_repo("backdate-lab-b5-anchor-and-tags")
        try:
            t5 = os.path.join(tmp, "r5")
            os.makedirs(t5)
            git(t5, "init", "-b", "main")
            git(t5, "config", "user.name", "Test Dev")
            git(t5, "config", "user.email", "testdev@example.com")
            git(t5, "remote", "add", "origin", f"https://x-access-token:{TOK}@github.com/{repo5}.git")

            # Push a commit backdated 29 days ago (just inside scan.py's 30-day placeholder window!)
            with open(os.path.join(t5, "app.py"), "w") as f:
                f.write('print("claimed 29 days ago")\n')
            git(t5, "add", "app.py")
            git(
                t5,
                "commit",
                "-m",
                "initial work",
                env={
                    "GIT_AUTHOR_DATE": "2026-11-10T12:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-11-10T12:00:00Z",
                },
            )
            git(t5, "push", "-u", "origin", "main")

            # Create an annotated tag backdated to 2018 and push it
            git(
                t5,
                "tag",
                "-a",
                "v0.1.0",
                "-m",
                "old release tag",
                env={"GIT_COMMITTER_DATE": "2018-05-01T12:00:00Z"},
            )
            git(t5, "push", "origin", "v0.1.0")

            # Now make 1 GitHub API web commit (signed by GitHub web-flow TODAY, 2026-12-09!)
            import base64
            st_put, _ = api(
                f"/repos/{repo5}/contents/README.md",
                method="PUT",
                body={
                    "message": "Create README.md",
                    "content": base64.b64encode(b"# hello\n").decode(),
                },
            )
            time.sleep(2)

            print("\n=== BYPASS 5: 29-day backdate + GitHub web-flow commit => CORROBORATED! + Tag test ===")
            print("  web commit PUT status:", st_put)
            b5_out = run_scan(repo5)
            print(b5_out)
            acts5 = dump_activity(repo5)
            tag_acts = [a for a in acts5 if "tags" in a["ref"]]
            print("  tag push entries in /activity:", len(tag_acts))
            results["bypass5_corroborated_spoof_and_tags"] = {
                "scan": b5_out,
                "tag_entries_in_activity": len(tag_acts),
            }
        finally:
            delete_repo(repo5)

        # =====================================================================
        # BYPASS 6: Middle-of-history injection (>100 commits on each side -> invisible to sample!)
        # =====================================================================
        repo6 = create_repo("backdate-lab-b6-middle-blindspot")
        try:
            t6 = os.path.join(tmp, "r6")
            os.makedirs(t6)
            git(t6, "init", "-b", "main")
            git(t6, "config", "user.name", "Test Dev")
            git(t6, "config", "user.email", "testdev@example.com")
            git(t6, "remote", "add", "origin", f"https://x-access-token:{TOK}@github.com/{repo6}.git")

            # 105 oldest commits with clean email dated 2026-12-01
            # 1 middle commit (#106) with blatant C1 violation (noreply ID dated 2015-01-01) + C6 bot violation
            # 105 newest commits dated 2026-12-09
            for i in range(105):
                git(
                    t6,
                    "commit",
                    "--allow-empty",
                    "-m",
                    f"early {i}",
                    env={
                        "GIT_AUTHOR_DATE": f"2026-12-01T00:{i//60:02d}:{i%60:02d}Z",
                        "GIT_COMMITTER_DATE": f"2026-12-01T00:{i//60:02d}:{i%60:02d}Z",
                    },
                )
            git(
                t6,
                "commit",
                "--allow-empty",
                "-m",
                "hidden backdated commit with C1+C6",
                env={
                    "GIT_AUTHOR_NAME": "dependabot[bot]",
                    "GIT_AUTHOR_EMAIL": "123456+fake@users.noreply.github.com",
                    "GIT_COMMITTER_NAME": "dependabot[bot]",
                    "GIT_COMMITTER_EMAIL": "123456+fake@users.noreply.github.com",
                    "GIT_AUTHOR_DATE": "2015-01-01T00:00:00Z",
                    "GIT_COMMITTER_DATE": "2015-01-01T00:00:00Z",
                },
            )
            for i in range(105):
                git(
                    t6,
                    "commit",
                    "--allow-empty",
                    "-m",
                    f"recent {i}",
                    env={
                        "GIT_AUTHOR_DATE": f"2026-12-09T00:{i//60:02d}:{i%60:02d}Z",
                        "GIT_COMMITTER_DATE": f"2026-12-09T00:{i//60:02d}:{i%60:02d}Z",
                    },
                )
            git(t6, "push", "-u", "origin", "main")
            time.sleep(2)

            print("\n=== BYPASS 6: Middle-of-history blind spot (211 commits; blatant 2015 C1+C6 at #106) ===")
            b6_out = run_scan(repo6)
            print(b6_out)
            results["bypass6_middle_blindspot"] = {"scan": b6_out}
        finally:
            delete_repo(repo6)

        with open(r"C:\Users\me\Desktop\backdate-scanner\bypass_lab_results.json", "w") as f:
            json.dump(results, f, indent=2)
        print("\nSaved results to bypass_lab_results.json")

    finally:
        delete_repo(REPO)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
