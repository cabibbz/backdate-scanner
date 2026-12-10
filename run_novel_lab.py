"""Deep novel adversarial bypass lab for backdate-scanner (Phase 2).

Tests novel GitHub internals & evasions against the HARDENED scan.py:
  N1: Stolen GitHub web-flow cryptographic anchor (cherry-pick/graft an authentic 2018
      web-flow signed commit from a public repo into a brand-new 2026 repo!)
      -> Does GitHub verify it as `verified=True`? Does `scan.py` trust it?
  N2: Forged backdated GPG key (`gpg --faked-system-time 20170101T000000`) uploaded to GitHub
      -> Does GitHub show `verified=True` on a 2017 commit? What do `/users/<login>/gpg_keys`
         and the OpenPGP signature packet reveal?
  N3: Cross-ref branch-swap (delete `main`, switch default branch to `v2`, never recreate `main`!)
      -> Evades hardened `scan.py`'s same-ref `B2` pairing?
  N4: Two-step force-push laundering (force-push empty commit -> force-push backdated tree!)
      -> Evades `B1` AND `B1-BLOB` because `before` of push #2 is empty and `after` of push #1 is empty!
  N5: Default-branch 101-force-push eviction (push >100 force-pushes on `main` to evict push #1 off
      page 1 of `/activity?activity_type=force_push&ref=main&per_page=100`!)
      -> Does `scan.py` paginate past 100? And does GitHub's `/activity` even keep >100?
  N6: Whitespace / 1-byte file perturbation on every blob (defeats `B1-BLOB` SHA matching!)
  N7: Private -> Public visibility flip & transfer/fork mechanics on `/activity` retention!
  N8: Custom non-heads refs (`refs/notes/*`, `refs/custom/*`, `refs/tags/*`) and GitHub Wiki repo!
  N9: Submodule commit pinning & `merge` commit with real 2018 parent!

All created repos are cleaned up automatically in finally blocks using NEW_GH_TOKEN.
"""
import base64
import datetime as dt
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

TOK = os.environ["NEW_GH_TOKEN"]
sys.path.insert(0, r"C:\Users\me\Desktop\backdate-scanner")
os.environ["GH_TOKEN"] = TOK
import scan

RESULTS = {}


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


def create_repo(name, private=True):
    st, res = api(
        "/user/repos",
        method="POST",
        body={"name": name, "private": private, "auto_init": False},
    )
    if st not in (201, 422):
        raise RuntimeError(f"create_repo {name}: {st} {res}")
    return f"cabibbz/{name}"


def delete_repo(full_name):
    st, _ = api(f"/repos/{full_name}", method="DELETE")
    return st


def remote_url(full_name):
    return f"https://x-access-token:{TOK}@github.com/{full_name}.git"


def test_n1_stolen_webflow_anchor(tmp):
    """N1: Graft a real 2018 GitHub web-flow signed commit from an unrelated public repo
    (rails/rails, or small public repo) as the root/parent of a brand-new 2026 repo!
    Can an attacker import an authentic GitHub web-flow signature from 2018 into a 2026 repo?!"""
    print("\n=== N1: Stolen GitHub web-flow signed commit transplant ===")
    # Pick a tiny public repo from fp_random.json that has a verified 2018 GitHub web-flow root commit!
    # Or even simpler: find a tiny 1-3 commit repo from 2018 in fp_random.json with web_commits > 0.
    rnd = json.load(open(r"C:\Users\me\Desktop\backdate-scanner\controls\fp_random.json", encoding="utf-8"))
    donor = None
    for r in rnd:
        if r.get("commits_read") and r["created"][:4] in ("2018", "2019") and r.get("web_commits", 0) > 0 and r.get("total_commits", 99) <= 5:
            st, cs = api(f"/repos/{r['repo']}/commits?per_page=10")
            if st == 200 and cs:
                # Check if root commit (no parents) is GitHub web-flow signed!
                roots = [c for c in cs if not c.get("parents") and (c["commit"].get("verification") or {}).get("verified") and c["commit"]["committer"]["name"] == "GitHub"]
                if roots:
                    donor = (r["repo"], roots[0]["sha"], roots[0]["commit"]["committer"]["date"])
                    break
    if not donor:
        print("  no suitable tiny 2018-2019 web-flow donor found in fp_random.json")
        return
    donor_repo, donor_sha, donor_date = donor
    print(f"  Donor: {donor_repo} root={donor_sha[:10]} date={donor_date}")

    repo = create_repo("bd-n1-stolen-webflow", private=True)
    try:
        d = os.path.join(tmp, "n1")
        os.makedirs(d)
        git(d, "clone", f"https://github.com/{donor_repo}.git", ".")
        git(d, "checkout", "-B", "main", donor_sha)
        # Stack our own fake 2018/2019 commits on top of the stolen GitHub-signed root!
        git(d, "config", "user.name", "Fake Dev")
        git(d, "config", "user.email", "fakedev@example.com")
        # Date our fake commit 1 day AFTER the stolen web-flow root!
        t_plus1 = (dt.datetime.fromisoformat(donor_date.replace("Z", "+00:00")) + dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with open(os.path.join(d, "my_secret_code.py"), "w") as f:
            f.write("print('written in 2026, grafted onto stolen 2018 web-flow root')\n")
        git(d, "add", "my_secret_code.py")
        git(d, "commit", "-m", "core implementation", env={"GIT_AUTHOR_DATE": t_plus1, "GIT_COMMITTER_DATE": t_plus1})
        git(d, "remote", "set-url", "origin", remote_url(repo))
        git(d, "push", "-u", "origin", "main")
        time.sleep(2)

        # Inspect how GitHub serves the transplanted commit in our brand-new 2026 repo!
        st_c, cs = api(f"/repos/{repo}/commits?per_page=10")
        for c in cs or []:
            v = c["commit"].get("verification") or {}
            print(f"    commit {c['sha'][:10]} date={c['commit']['committer']['date']} committer={c['commit']['committer']['name']} verified={v.get('verified')} reason={v.get('reason')}")
        # Run hardened scan.py on it!
        res = scan.scan(repo, check_external=False)
        print(f"  Hardened scan.py verdict: {res['verdict']}")
        print(f"    first_sighting={res.get('first_sighting')} claimed={res.get('claimed_first')}..{res.get('claimed_last')}")
        for line in res["contradictions"] + res["notes"]:
            print("    >", line)
        RESULTS["N1_stolen_webflow"] = {
            "donor": donor_repo,
            "donor_sha": donor_sha,
            "donor_date": donor_date,
            "github_verified_in_new_repo": any(
                c["sha"] == donor_sha and (c["commit"].get("verification") or {}).get("verified")
                for c in (cs or [])
            ),
            "scan_verdict": res["verdict"],
            "first_sighting": res.get("first_sighting"),
            "notes": res["notes"],
            "contradictions": res["contradictions"],
        }
    finally:
        print("  cleanup:", delete_repo(repo))


def test_n2_backdated_gpg_key(tmp):
    """N2: Generate a GPG key with --faked-system-time 2017-01-01, sign a 2017 commit,
    upload the public key to cabibbz via API, verify if GitHub marks the 2017 commit Verified=True,
    check /users/cabibbz/gpg_keys, then immediately delete the test GPG key!"""
    print("\n=== N2: Forged 2017 GPG key uploaded today -> GitHub Verified badge test ===")
    gnupg_home = os.path.join(tmp, "gnupg")
    os.makedirs(gnupg_home, mode=0o700)
    gpg_env = os.environ.copy()
    gpg_env["GNUPGHOME"] = gnupg_home

    # Get cabibbz primary verified email so GitHub accepts the GPG key signature match
    st_e, emails = api("/user/emails")
    primary_email = next((e["email"] for e in (emails or []) if e.get("primary")), None)
    if not primary_email:
        print("  cannot read primary email, skipping N2")
        return
    print(f"  using verified account email domain: *@{primary_email.split('@')[-1]}")

    batch = f"""Key-Type: RSA
Key-Length: 2048
Name-Real: Backdate Lab Test
Name-Email: {primary_email}
Expire-Date: 0
%no-protection
%commit
"""
    r = subprocess.run(
        ["gpg", "--batch", "--faked-system-time", "20170101T120000", "--gen-key"],
        input=batch, env=gpg_env, capture_output=True, text=True, timeout=60,
    )
    if r.returncode != 0:
        print("  gpg gen-key failed:", r.stderr[:200])
        return
    fpr = subprocess.run(
        ["gpg", "--list-secret-keys", "--with-colons"],
        env=gpg_env, capture_output=True, text=True, check=True,
    ).stdout
    key_fpr = next(line.split(":")[9] for line in fpr.splitlines() if line.startswith("fpr:"))
    pub_armored = subprocess.run(
        ["gpg", "--armor", "--export", key_fpr],
        env=gpg_env, capture_output=True, text=True, check=True,
    ).stdout

    # Upload GPG key to GitHub
    st_k, key_obj = api("/user/gpg_keys", method="POST", body={"name": "bd-lab-temp", "armored_public_key": pub_armored})
    if st_k != 201:
        print(f"  upload gpg key failed: {st_k} {key_obj}")
        return
    gh_key_id = key_obj["id"]
    print(f"  uploaded GPG key id={gh_key_id} key_id={key_obj.get('key_id')} gh_created_at={key_obj.get('created_at')}")

    repo = create_repo("bd-n2-forged-gpg", private=True)
    try:
        d = os.path.join(tmp, "n2")
        os.makedirs(d)
        git(d, "init", "-b", "main")
        git(d, "config", "user.name", "Backdate Lab Test")
        git(d, "config", "user.email", primary_email)
        git(d, "config", "user.signingkey", key_fpr)
        git(d, "config", "gpg.program", shutil.which("gpg"))
        git(d, "remote", "add", "origin", remote_url(repo))

        with open(os.path.join(d, "a.txt"), "w") as f:
            f.write("signed in 2017?\n")
        git(d, "add", "a.txt")
        # Use a wrapper or faked-system-time? Wait: git invokes gpg directly, so use a tiny shell wrapper!
        wrapper = os.path.join(tmp, "fake_gpg.sh")
        with open(wrapper, "w", newline="\n") as f:
            f.write(f'#!/bin/sh\nexec gpg --faked-system-time 20170101T120500 "$@"\n')
        os.chmod(wrapper, 0o755)
        git(d, "config", "gpg.program", wrapper)
        git(
            d, "commit", "-S", "-m", "signed 2017 commit",
            env={
                "GNUPGHOME": gnupg_home,
                "GIT_AUTHOR_DATE": "2017-01-01T12:05:00Z",
                "GIT_COMMITTER_DATE": "2017-01-01T12:05:00Z",
            },
        )
        git(d, "push", "-u", "origin", "main")
        time.sleep(2)

        st_c, cs = api(f"/repos/{repo}/commits?per_page=5")
        c0 = cs[0]
        v = c0["commit"]["verification"]
        print(f"  GitHub commit verification: verified={v.get('verified')} reason={v.get('reason')} commit_date={c0['commit']['committer']['date']}")

        # Check public /users/cabibbz/gpg_keys for the upload timestamp vs embedded PGP key packet timestamp!
        st_pk, pks = api("/users/cabibbz/gpg_keys")
        matched_k = next((k for k in (pks or []) if k.get("key_id") == key_obj.get("key_id")), None)
        print(f"  /users/cabibbz/gpg_keys exposes: created_at={matched_k.get('created_at') if matched_k else None} (PGP self-reported ctime was 2017-01-01!)")

        RESULTS["N2_forged_gpg"] = {
            "github_verified_2017_commit": v.get("verified"),
            "reason": v.get("reason"),
            "commit_date": c0["commit"]["committer"]["date"],
            "api_key_created_at": matched_k.get("created_at") if matched_k else None,
            "pgp_self_reported_date": "2017-01-01T12:00:00Z",
        }
    finally:
        print("  cleanup repo:", delete_repo(repo))
        st_dk, _ = api(f"/user/gpg_keys/{gh_key_id}", method="DELETE")
        print("  cleanup GPG key:", st_dk)


def test_n3_cross_ref_branch_swap(tmp):
    """N3: Cross-ref branch-swap — push clean_main, switch default_branch to clean_main,
    delete old `main`, and NEVER recreate `main`! Does hardened scan.py catch it?"""
    print("\n=== N3: Cross-ref branch-swap (delete main, stay on trunk, never recreate main) ===")
    repo = create_repo("bd-n3-crossref-swap", private=True)
    try:
        d = os.path.join(tmp, "n3")
        os.makedirs(d)
        git(d, "init", "-b", "main")
        git(d, "config", "user.name", "Test Dev")
        git(d, "config", "user.email", "testdev@example.com")
        git(d, "remote", "add", "origin", remote_url(repo))

        with open(os.path.join(d, "app.py"), "w") as f:
            f.write('print("v1")\n')
        git(d, "add", "app.py")
        git(d, "commit", "-m", "initial commit")
        git(d, "push", "-u", "origin", "main")
        time.sleep(1)

        # Create orphan `trunk` with identical files+msg dated 2018-05-01, switch default_branch, delete `main`!
        git(d, "checkout", "--orphan", "trunk")
        git(d, "rm", "-rf", ".")
        with open(os.path.join(d, "app.py"), "w") as f:
            f.write('print("v1")\n')
        git(d, "add", "app.py")
        git(d, "commit", "-m", "initial commit", env={"GIT_AUTHOR_DATE": "2018-05-01T12:00:00Z", "GIT_COMMITTER_DATE": "2018-05-01T12:00:00Z"})
        git(d, "push", "-u", "origin", "trunk")
        api(f"/repos/{repo}", method="PATCH", body={"default_branch": "trunk"})
        git(d, "push", "origin", "--delete", "main")
        time.sleep(2)

        res = scan.scan(repo, check_external=False)
        print(f"  Hardened scan.py verdict: {res['verdict']} (branch_swaps={res.get('branch_swaps_checked')})")
        for line in res["contradictions"] + res["notes"]:
            print("    >", line)
        RESULTS["N3_crossref_branch_swap"] = {
            "scan_verdict": res["verdict"],
            "contradictions": res["contradictions"],
            "notes": res["notes"],
        }
    finally:
        print("  cleanup:", delete_repo(repo))


def test_n4_two_step_laundering(tmp):
    """N4: Two-step force-push laundering!
    Step 1: Force-push an unrelated empty commit (dated today) over `main`.
    Step 2: Force-push the backdated 2018 history (with identical tree & message to original!) over the empty commit.
    In push #1: old=real_2026, new=empty_2026 -> no twin, not stale!
    In push #2: old=empty_2026, new=real_2018 -> no twin between empty and real_2018!
    Does hardened scan.py miss B1 AND B1-BLOB completely?!"""
    print("\n=== N4: Two-step force-push laundering (real_2026 -> empty_2026 -> real_2018) ===")
    repo = create_repo("bd-n4-launder", private=True)
    try:
        d = os.path.join(tmp, "n4")
        os.makedirs(d)
        git(d, "init", "-b", "main")
        git(d, "config", "user.name", "Test Dev")
        git(d, "config", "user.email", "testdev@example.com")
        git(d, "remote", "add", "origin", remote_url(repo))

        with open(os.path.join(d, "app.py"), "w") as f:
            f.write('print("real app")\n')
        git(d, "add", "app.py")
        git(d, "commit", "-m", "initial commit")
        git(d, "push", "-u", "origin", "main")
        time.sleep(1)

        # Step 1: force-push an empty orphan commit dated today
        git(d, "checkout", "--orphan", "blank")
        git(d, "rm", "-rf", ".")
        git(d, "commit", "--allow-empty", "-m", "wip")
        git(d, "branch", "-f", "main", "blank")
        git(d, "push", "--force", "origin", "main")
        time.sleep(1)

        # Step 2: force-push the EXACT original file+message dated 2018, plus 1 fresh tip commit dated today!
        git(d, "checkout", "--orphan", "laundered")
        with open(os.path.join(d, "app.py"), "w") as f:
            f.write('print("real app")\n')
        git(d, "add", "app.py")
        git(d, "commit", "-m", "initial commit", env={"GIT_AUTHOR_DATE": "2018-05-01T12:00:00Z", "GIT_COMMITTER_DATE": "2018-05-01T12:00:00Z"})
        with open(os.path.join(d, "README.md"), "w") as f:
            f.write("# readme\n")
        git(d, "add", "README.md")
        git(d, "commit", "-m", "add readme")
        git(d, "branch", "-f", "main", "laundered")
        git(d, "push", "--force", "origin", "main")
        time.sleep(2)

        res = scan.scan(repo, check_external=False)
        print(f"  Hardened scan.py verdict: {res['verdict']}")
        for line in res["contradictions"] + res["notes"]:
            print("    >", line)
        RESULTS["N4_two_step_laundering"] = {
            "scan_verdict": res["verdict"],
            "contradictions": res["contradictions"],
            "notes": res["notes"],
        }
    finally:
        print("  cleanup:", delete_repo(repo))


def test_n6_whitespace_perturbation(tmp):
    """N6: Append 1 trailing space/newline to every file + tweak commit message + add 1 fresh tip commit.
    Every single blob SHA changes, so B1 AND B1-BLOB find 0/N shared blob SHAs!"""
    print("\n=== N6: 1-byte per-file blob-SHA perturbation + fresh tip ===")
    repo = create_repo("bd-n6-blob-perturb", private=True)
    try:
        d = os.path.join(tmp, "n6")
        os.makedirs(d)
        git(d, "init", "-b", "main")
        git(d, "config", "user.name", "Test Dev")
        git(d, "config", "user.email", "testdev@example.com")
        git(d, "remote", "add", "origin", remote_url(repo))

        with open(os.path.join(d, "app.py"), "w") as f:
            f.write('print("real app")\n')
        git(d, "add", "app.py")
        git(d, "commit", "-m", "initial commit")
        git(d, "push", "-u", "origin", "main")
        time.sleep(1)

        git(d, "checkout", "--orphan", "perturbed")
        git(d, "rm", "-rf", ".")
        with open(os.path.join(d, "app.py"), "w") as f:
            f.write('print("real app")\n\n')  # +1 byte newline -> totally different blob SHA!
        git(d, "add", "app.py")
        git(d, "commit", "-m", "initial commit.", env={"GIT_AUTHOR_DATE": "2018-05-01T12:00:00Z", "GIT_COMMITTER_DATE": "2018-05-01T12:00:00Z"})
        with open(os.path.join(d, "README.md"), "w") as f:
            f.write("# readme\n")
        git(d, "add", "README.md")
        git(d, "commit", "-m", "readme")
        git(d, "branch", "-f", "main", "perturbed")
        git(d, "push", "--force", "origin", "main")
        time.sleep(2)

        res = scan.scan(repo, check_external=False)
        print(f"  Hardened scan.py verdict: {res['verdict']}")
        for line in res["contradictions"] + res["notes"]:
            print("    >", line)
        RESULTS["N6_blob_sha_perturbation"] = {
            "scan_verdict": res["verdict"],
            "contradictions": res["contradictions"],
            "notes": res["notes"],
        }
    finally:
        print("  cleanup:", delete_repo(repo))


def test_n7_visibility_flip_and_custom_refs(tmp):
    """N7 & N8:
    1) Does flipping private -> public wipe `/activity` or keep pre-public private rewrite records?!
    2) Are pushes to custom refs (`refs/notes/commits`, `refs/custom/secret`) logged in `/activity`?"""
    print("\n=== N7 & N8: Private->Public visibility flip + custom refs in /activity ===")
    repo = create_repo("bd-n7-vis-customrefs", private=True)
    try:
        d = os.path.join(tmp, "n7")
        os.makedirs(d)
        git(d, "init", "-b", "main")
        git(d, "config", "user.name", "Test Dev")
        git(d, "config", "user.email", "testdev@example.com")
        git(d, "remote", "add", "origin", remote_url(repo))

        with open(os.path.join(d, "a.txt"), "w") as f:
            f.write("v1\n")
        git(d, "add", "a.txt")
        git(d, "commit", "-m", "init")
        git(d, "push", "-u", "origin", "main")

        # Rewrite while PRIVATE
        git(d, "commit", "--amend", "--no-edit", env={"GIT_AUTHOR_DATE": "2018-05-01T12:00:00Z", "GIT_COMMITTER_DATE": "2018-05-01T12:00:00Z"})
        git(d, "push", "--force", "origin", "main")

        # Push custom ref refs/notes/commits and refs/custom/foo
        git(d, "push", "origin", "HEAD:refs/custom/foo")
        time.sleep(2)

        _, acts_priv = api(f"/repos/{repo}/activity?per_page=20")
        print(f"  While PRIVATE: /activity count={len(acts_priv or [])}, refs={[a['ref'] for a in (acts_priv or [])]}")

        # Flip PRIVATE -> PUBLIC and immediately query /activity UNAUTHENTICATED!
        st_pub, _ = api(f"/repos/{repo}", method="PATCH", body={"private": False})
        time.sleep(2)
        req_unauth = urllib.request.Request(
            f"https://api.github.com/repos/{repo}/activity?per_page=20",
            headers={"Accept": "application/vnd.github+json", "User-Agent": "repo-date-audit"},
        )
        try:
            with urllib.request.urlopen(req_unauth, timeout=20) as r:
                acts_pub = json.load(r)
        except Exception as e:
            acts_pub = str(e)
        print(f"  After PRIVATE->PUBLIC (patch={st_pub}), UNAUTHENTICATED /activity returns: {len(acts_pub) if isinstance(acts_pub, list) else acts_pub}")
        if isinstance(acts_pub, list):
            for a in acts_pub:
                print(f"    {a['timestamp']} {a['activity_type']:16s} {a['ref']} {a['before'][:8]}->{a['after'][:8]}")
        RESULTS["N7_vis_flip_and_custom_refs"] = {
            "private_activity_count": len(acts_priv or []),
            "custom_ref_logged": any("custom" in a["ref"] for a in (acts_priv or [])),
            "unauth_public_activity_retained": len(acts_pub) if isinstance(acts_pub, list) else acts_pub,
            "private_force_push_exposed_after_public": isinstance(acts_pub, list) and any(a["activity_type"] == "force_push" for a in acts_pub),
        }
    finally:
        print("  cleanup:", delete_repo(repo))


def test_n5_default_branch_flood(tmp):
    """N5: Push 26 force-pushes ON `main` itself (since MAX_FORCE_PUSHES=25 even on default_branch)!"""
    print("\n=== N5: Default-branch 26-force-push eviction (exceeds MAX_FORCE_PUSHES=25 on main!) ===")
    repo = create_repo("bd-n5-main-flood", private=True)
    try:
        d = os.path.join(tmp, "n5")
        os.makedirs(d)
        git(d, "init", "-b", "main")
        git(d, "config", "user.name", "Test Dev")
        git(d, "config", "user.email", "testdev@example.com")
        git(d, "remote", "add", "origin", remote_url(repo))

        with open(os.path.join(d, "app.py"), "w") as f:
            f.write("x = 1\n")
        git(d, "add", "app.py")
        git(d, "commit", "-m", "initial commit")
        git(d, "push", "-u", "origin", "main")

        # Guilty B1 force-push on main
        git(d, "commit", "--amend", "--no-edit", env={"GIT_AUTHOR_DATE": "2018-05-01T12:00:00Z", "GIT_COMMITTER_DATE": "2018-05-01T12:00:00Z"})
        git(d, "push", "--force", "origin", "main")

        # Now stack 26 innocent force-pushes ON `main` (amending a fresh tip commit dated today!)
        with open(os.path.join(d, "tip.txt"), "w") as f:
            f.write("0\n")
        git(d, "add", "tip.txt")
        git(d, "commit", "-m", "tip 0")
        git(d, "push", "origin", "main")
        for i in range(1, 27):
            with open(os.path.join(d, "tip.txt"), "w") as f:
                f.write(f"{i}\n")
            git(d, "add", "tip.txt")
            git(d, "commit", "--amend", "-m", f"tip {i}")
            git(d, "push", "--force", "origin", "main")
        time.sleep(2)

        res = scan.scan(repo, check_external=False)
        print(f"  Hardened scan.py verdict: {res['verdict']} (force_pushes_checked={res.get('force_pushes_checked')})")
        for line in res["contradictions"] + res["notes"] + res["no_data"]:
            print("    >", line)
        RESULTS["N5_default_branch_flood"] = {
            "scan_verdict": res["verdict"],
            "force_pushes_checked": res.get("force_pushes_checked"),
            "contradictions": res["contradictions"],
            "no_data": res["no_data"],
        }
    finally:
        print("  cleanup:", delete_repo(repo))


def main():
    tmp = tempfile.mkdtemp(prefix="bdnovel_")
    try:
        test_n1_stolen_webflow_anchor(tmp)
        test_n2_backdated_gpg_key(tmp)
        test_n3_cross_ref_branch_swap(tmp)
        test_n4_two_step_laundering(tmp)
        test_n5_default_branch_flood(tmp)
        test_n6_whitespace_perturbation(tmp)
        test_n7_visibility_flip_and_custom_refs(tmp)
        out_path = r"C:\Users\me\Desktop\backdate-scanner\novel_bypass_results.json"
        with open(out_path, "w") as f:
            json.dump(RESULTS, f, indent=2)
        print(f"\nSaved novel lab results to {out_path}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
