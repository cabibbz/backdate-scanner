"""Phase 2b novel lab:
  - N1b: Stolen 2024+ GitHub web-flow commit (active key B5690EEEBB952194)
  - N2b: Forged 2017 GPG key uploaded today -> GitHub Verified badge test
  - N10: Forged 2017 SSH-signed commit uploaded today -> GitHub Verified badge test
"""
import datetime as dt
import json
import os
import shutil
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


def create_repo(name):
    st, res = api("/user/repos", method="POST", body={"name": name, "private": True, "auto_init": False})
    assert st in (201, 422), (st, res)
    return f"cabibbz/{name}"


def delete_repo(full):
    return api(f"/repos/{full}", method="DELETE")[0]


def to_posix(win_path):
    p = win_path.replace("\\", "/")
    if len(p) > 2 and p[1] == ":":
        return "/" + p[0].lower() + p[2:]
    return p


def main():
    tmp = tempfile.mkdtemp(prefix="bdn2b_")
    out = {}
    try:
        # N1b: Stolen 2024+ web-flow commit (active key B5690EEEBB952194)
        print("=== N1b: Stolen 2024+ web-flow commit (active key B5690EEEBB952194) ===")
        rnd = json.load(open(r"C:\Users\me\Desktop\backdate-scanner\controls\fp_random.json", encoding="utf-8"))
        donor = None
        for r in rnd:
            if r.get("commits_read") and r["created"][:4] == "2024" and r.get("web_commits", 0) > 0 and r.get("total_commits", 99) <= 5:
                st, cs = api(f"/repos/{r['repo']}/commits?per_page=10")
                if st == 200 and cs:
                    roots = [
                        c for c in cs
                        if not c.get("parents")
                        and (c["commit"].get("verification") or {}).get("verified")
                        and c["commit"]["committer"]["name"] == "GitHub"
                    ]
                    if roots:
                        donor = (r["repo"], roots[0]["sha"], roots[0]["commit"]["committer"]["date"])
                        break
        print("  Donor:", donor)
        if donor:
            donor_repo, donor_sha, donor_date = donor
            repo = create_repo("bd-n1b-webflow-2024")
            try:
                d = os.path.join(tmp, "n1b")
                os.makedirs(d)
                git(d, "clone", "--bare", f"https://github.com/{donor_repo}.git", os.path.join(tmp, "donor.git"))
                git(d, "init", "-b", "main")
                git(d, "fetch", os.path.join(tmp, "donor.git"), donor_sha)
                git(d, "reset", "--soft", "FETCH_HEAD")
                # Actually checkout a clean worktree on top of FETCH_HEAD without Windows-illegal filenames!
                # Even simpler: create a new commit whose parent IS donor_sha via git commit-tree!
                empty_tree = git(d, "hash-object", "-t", "tree", "/dev/null") if os.path.exists("/dev/null") else "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
                blob_sha = subprocess.run(
                    ["git", "hash-object", "-w", "--stdin"],
                    cwd=d, input='print("written in 2026, grafted onto stolen 2024 web-flow root!")\n',
                    text=True, check=True, capture_output=True
                ).stdout.strip()
                tree_sha = subprocess.run(
                    ["git", "mktree"], cwd=d, input=f"100644 blob {blob_sha}\tpayload.py\n",
                    text=True, check=True, capture_output=True
                ).stdout.strip()
                t1 = (dt.datetime.fromisoformat(donor_date.replace("Z", "+00:00")) + dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
                new_commit = subprocess.run(
                    ["git", "commit-tree", tree_sha, "-p", donor_sha, "-m", "add payload"],
                    cwd=d, text=True, check=True, capture_output=True,
                    env={**os.environ, "GIT_AUTHOR_NAME": "Fake Dev", "GIT_AUTHOR_EMAIL": "fakedev@example.com",
                         "GIT_COMMITTER_NAME": "Fake Dev", "GIT_COMMITTER_EMAIL": "fakedev@example.com",
                         "GIT_AUTHOR_DATE": t1, "GIT_COMMITTER_DATE": t1}
                ).stdout.strip()
                git(d, "update-ref", "refs/heads/main", new_commit)
                git(d, "remote", "add", "origin", f"https://x-access-token:{TOK}@github.com/{repo}.git")
                git(d, "push", "-u", "origin", "main")
                time.sleep(2)

                _, cs = api(f"/repos/{repo}/commits?per_page=10")
                for c in cs or []:
                    v = c["commit"].get("verification") or {}
                    print(
                        f"    commit {c['sha'][:10]} date={c['commit']['committer']['date']} "
                        f"committer={c['commit']['committer']['name']} verified={v.get('verified')} reason={v.get('reason')}"
                    )
                res = scan.scan(repo, check_external=False)
                print("  Hardened scan.py verdict:", res["verdict"], "| first_sighting:", res.get("first_sighting"))
                for x in res["contradictions"] + res["notes"]:
                    print("    >", x)
                out["N1b_stolen_active_webflow"] = {
                    "donor": donor_repo,
                    "donor_sha": donor_sha,
                    "donor_date": donor_date,
                    "verified_in_new_2026_repo": any(
                        c["sha"] == donor_sha and (c["commit"].get("verification") or {}).get("verified")
                        for c in (cs or [])
                    ),
                    "first_sighting_in_scan": res.get("first_sighting"),
                    "scan_verdict": res["verdict"],
                    "notes": res["notes"],
                }
            finally:
                print("  cleanup:", delete_repo(repo))

        # N2b: Forged 2017 GPG key uploaded today
        print("\n=== N2b: Forged 2017 GPG key uploaded today -> GitHub Verified badge test ===")
        gnupg_win = os.path.join(tmp, "gnupg")
        os.makedirs(gnupg_win, mode=0o700)
        gnupg_posix = to_posix(gnupg_win)
        gpg_env = os.environ.copy()
        gpg_env["GNUPGHOME"] = gnupg_posix

        _, emails = api("/user/emails")
        primary_email = next(e["email"] for e in emails if e.get("primary"))
        batch = (
            "Key-Type: RSA\n"
            "Key-Length: 2048\n"
            "Name-Real: Backdate Lab Test\n"
            f"Name-Email: {primary_email}\n"
            "Expire-Date: 0\n"
            "%no-protection\n"
            "%commit\n"
        )
        r = subprocess.run(
            ["gpg", "--batch", "--faked-system-time", "20170101T120000", "--gen-key"],
            input=batch, env=gpg_env, capture_output=True, text=True, timeout=60,
        )
        assert r.returncode == 0, r.stderr
        fpr_out = subprocess.run(
            ["gpg", "--list-secret-keys", "--with-colons"],
            env=gpg_env, capture_output=True, text=True, check=True,
        ).stdout
        key_fpr = next(l.split(":")[9] for l in fpr_out.splitlines() if l.startswith("fpr:"))
        pub_armored = subprocess.run(
            ["gpg", "--armor", "--export", key_fpr],
            env=gpg_env, capture_output=True, text=True, check=True,
        ).stdout

        st_k, key_obj = api("/user/gpg_keys", method="POST", body={"name": "bd-lab-temp", "armored_public_key": pub_armored})
        assert st_k == 201, (st_k, key_obj)
        gh_key_id = key_obj["id"]
        print(f"  uploaded GPG key id={gh_key_id} key_id={key_obj.get('key_id')} gh_created_at={key_obj.get('created_at')}")

        repo2 = create_repo("bd-n2b-forged-gpg")
        try:
            d2 = os.path.join(tmp, "n2b")
            os.makedirs(d2)
            git(d2, "init", "-b", "main")
            git(d2, "config", "user.name", "Backdate Lab Test")
            git(d2, "config", "user.email", primary_email)
            git(d2, "config", "user.signingkey", key_fpr)
            wrapper = os.path.join(tmp, "fake_gpg.sh")
            with open(wrapper, "w", newline="\n") as f:
                f.write('#!/bin/sh\nexec gpg --faked-system-time 20170101T120500 "$@"\n')
            os.chmod(wrapper, 0o755)
            git(d2, "config", "gpg.program", to_posix(wrapper))
            git(d2, "remote", "add", "origin", f"https://x-access-token:{TOK}@github.com/{repo2}.git")
            with open(os.path.join(d2, "a.txt"), "w") as f:
                f.write("signed 2017?\n")
            git(d2, "add", "a.txt")
            git(
                d2, "commit", "-S", "-m", "signed 2017 commit",
                env={
                    "GNUPGHOME": gnupg_posix,
                    "GIT_AUTHOR_DATE": "2017-01-01T12:05:00Z",
                    "GIT_COMMITTER_DATE": "2017-01-01T12:05:00Z",
                },
            )
            git(d2, "push", "-u", "origin", "main")
            time.sleep(2)
            _, cs = api(f"/repos/{repo2}/commits?per_page=5")
            c0 = cs[0]
            v = c0["commit"]["verification"]
            print(f"  GitHub verification on forged 2017 GPG commit: verified={v.get('verified')} reason={v.get('reason')} commit_date={c0['commit']['committer']['date']}")
            _, pks = api("/users/cabibbz/gpg_keys")
            mk = next((k for k in (pks or []) if k.get("key_id") == key_obj.get("key_id")), None)
            print(f"  /users/cabibbz/gpg_keys public API: key_id={mk.get('key_id')} created_at={mk.get('created_at')}")
            out["N2b_forged_gpg"] = {
                "github_verified_2017_commit": v.get("verified"),
                "reason": v.get("reason"),
                "commit_date": c0["commit"]["committer"]["date"],
                "api_key_created_at": mk.get("created_at") if mk else None,
            }
        finally:
            print("  cleanup repo2:", delete_repo(repo2))
            print("  cleanup gpg key:", api(f"/user/gpg_keys/{gh_key_id}", method="DELETE")[0])

        # N10: Forged SSH-signed 2017 commit uploaded today
        print("\n=== N10: Forged SSH-signed 2017 commit uploaded today -> GitHub Verified badge test ===")
        ssh_key_path = os.path.join(tmp, "id_ed25519_test")
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", ssh_key_path, "-C", primary_email], check=True, capture_output=True)
        pub_ssh = open(ssh_key_path + ".pub").read().strip()
        st_sk, sk_obj = api("/user/ssh_signing_keys", method="POST", body={"title": "bd-lab-ssh-temp", "key": pub_ssh})
        assert st_sk == 201, (st_sk, sk_obj)
        gh_sk_id = sk_obj["id"]
        print(f"  uploaded SSH signing key id={gh_sk_id} created_at={sk_obj.get('created_at')}")
        repo3 = create_repo("bd-n10-forged-ssh")
        try:
            d3 = os.path.join(tmp, "n10")
            os.makedirs(d3)
            git(d3, "init", "-b", "main")
            git(d3, "config", "user.name", "Backdate Lab Test")
            git(d3, "config", "user.email", primary_email)
            git(d3, "config", "gpg.format", "ssh")
            git(d3, "config", "user.signingkey", ssh_key_path)
            git(d3, "remote", "add", "origin", f"https://x-access-token:{TOK}@github.com/{repo3}.git")
            with open(os.path.join(d3, "b.txt"), "w") as f:
                f.write("ssh signed 2017?\n")
            git(d3, "add", "b.txt")
            git(
                d3, "commit", "-S", "-m", "ssh signed 2017 commit",
                env={
                    "GIT_AUTHOR_DATE": "2017-01-01T12:05:00Z",
                    "GIT_COMMITTER_DATE": "2017-01-01T12:05:00Z",
                },
            )
            git(d3, "push", "-u", "origin", "main")
            time.sleep(2)
            _, cs3 = api(f"/repos/{repo3}/commits?per_page=5")
            v3 = cs3[0]["commit"]["verification"]
            print(f"  GitHub verification on forged 2017 SSH commit: verified={v3.get('verified')} reason={v3.get('reason')}")
            res3 = scan.scan(repo3, check_external=False)
            print(f"  Hardened scan.py verdict on forged 2017 SSH commit: {res3['verdict']} | proofs={res3['contradictions']}")
            out["N10_forged_ssh"] = {
                "github_verified_2017_ssh_commit": v3.get("verified"),
                "reason": v3.get("reason"),
                "scan_verdict": res3["verdict"],
                "contradictions": res3["contradictions"],
            }
        finally:
            print("  cleanup repo3:", delete_repo(repo3))
            print("  cleanup ssh signing key:", api(f"/user/ssh_signing_keys/{gh_sk_id}", method="DELETE")[0])

        # Merge into novel_bypass_results.json
        p = r"C:\Users\me\Desktop\backdate-scanner\novel_bypass_results.json"
        prev = json.load(open(p, encoding="utf-8")) if os.path.exists(p) else {}
        prev.update(out)
        with open(p, "w") as f:
            json.dump(prev, f, indent=2)
        print("\nUpdated novel_bypass_results.json")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
