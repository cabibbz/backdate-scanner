"""Phase 2c novel lab:
  - N2c: Forged 2017 GPG key + commit signed via raw git commit-tree + gpg --detach-sign
  - N10: Forged 2017 SSH-signed commit uploaded today -> GitHub Verified badge test
  - N11: Stolen 2024 web-flow commit + fresh 2026 tip commit -> first_sighting anchor poisoning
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


def to_posix(p):
    p = p.replace("\\", "/")
    return "/" + p[0].lower() + p[2:] if len(p) > 2 and p[1] == ":" else p


def main():
    tmp = tempfile.mkdtemp(prefix="bdn2c_")
    out = {}
    try:
        _, emails = api("/user/emails")
        primary_email = next(e["email"] for e in emails if e.get("primary"))

        # ---- N2c: Forged 2017 GPG commit signed via raw commit-tree + gpg -bsa ----
        print("=== N2c: Forged 2017 GPG key + commit uploaded today ===")
        gnupg_win = os.path.join(tmp, "gnupg")
        os.makedirs(gnupg_win, mode=0o700)
        gnupg_posix = to_posix(gnupg_win)
        gpg_env = {**os.environ, "GNUPGHOME": gnupg_posix}
        batch = (
            "Key-Type: RSA\n"
            "Key-Length: 2048\n"
            "Name-Real: Backdate Lab Test\n"
            f"Name-Email: {primary_email}\n"
            "Expire-Date: 0\n"
            "%no-protection\n"
            "%commit\n"
        )
        subprocess.run(
            ["gpg", "--batch", "--faked-system-time", "20170101T120000", "--gen-key"],
            input=batch, env=gpg_env, check=True, capture_output=True, text=True,
        )
        fpr_out = subprocess.run(
            ["gpg", "--list-secret-keys", "--with-colons"],
            env=gpg_env, check=True, capture_output=True, text=True,
        ).stdout
        key_fpr = next(l.split(":")[9] for l in fpr_out.splitlines() if l.startswith("fpr:"))
        pub_armored = subprocess.run(
            ["gpg", "--armor", "--export", key_fpr],
            env=gpg_env, check=True, capture_output=True, text=True,
        ).stdout

        st_k, key_obj = api("/user/gpg_keys", method="POST", body={"name": "bd-lab-temp", "armored_public_key": pub_armored})
        assert st_k == 201, (st_k, key_obj)
        gh_key_id = key_obj["id"]

        st_r, _ = api("/user/repos", method="POST", body={"name": "bd-n2c-forged-gpg", "private": True, "auto_init": False})
        assert st_r in (201, 422)
        repo2 = "cabibbz/bd-n2c-forged-gpg"
        try:
            d2 = os.path.join(tmp, "n2c")
            os.makedirs(d2)
            subprocess.run(["git", "init", "-b", "main"], cwd=d2, check=True, capture_output=True)
            blob = subprocess.run(
                ["git", "hash-object", "-w", "--stdin"],
                cwd=d2, input="signed 2017?\n", text=True, check=True, capture_output=True,
            ).stdout.strip()
            tree = subprocess.run(
                ["git", "mktree"], cwd=d2, input=f"100644 blob {blob}\ta.txt\n", text=True, check=True, capture_output=True
            ).stdout.strip()
            payload = (
                f"tree {tree}\n"
                f"author Backdate Lab Test <{primary_email}> 1483272300 +0000\n"
                f"committer Backdate Lab Test <{primary_email}> 1483272300 +0000\n"
                "\n"
                "signed 2017 commit\n"
            )
            sig = subprocess.run(
                ["gpg", "--batch", "--faked-system-time", "20170101T120500", "-bsa", "-u", key_fpr],
                input=payload, env=gpg_env, check=True, capture_output=True, text=True,
            ).stdout.strip()
            sig_lines = sig.replace("\r\n", "\n").splitlines()
            indented_sig = "\n ".join(sig_lines)
            signed_commit_raw = (
                f"tree {tree}\n"
                f"author Backdate Lab Test <{primary_email}> 1483272300 +0000\n"
                f"committer Backdate Lab Test <{primary_email}> 1483272300 +0000\n"
                f"gpgsig {indented_sig}\n"
                "\n"
                "signed 2017 commit\n"
            ).encode("utf-8")
            csha = subprocess.run(
                ["git", "hash-object", "-t", "commit", "-w", "--stdin"],
                cwd=d2, input=signed_commit_raw, check=True, capture_output=True,
            ).stdout.decode("utf-8").strip()
            subprocess.run(["git", "update-ref", "refs/heads/main", csha], cwd=d2, check=True)
            subprocess.run(["git", "remote", "add", "origin", f"https://x-access-token:{TOK}@github.com/{repo2}.git"], cwd=d2, check=True)
            subprocess.run(["git", "push", "-u", "origin", "main"], cwd=d2, check=True, capture_output=True)
            time.sleep(2)
            _, cs = api(f"/repos/{repo2}/commits?per_page=5")
            v = cs[0]["commit"]["verification"]
            print(f"  GitHub verification on forged 2017 GPG commit: verified={v.get('verified')} reason={v.get('reason')} date={cs[0]['commit']['committer']['date']}")
            _, pks = api("/users/cabibbz/gpg_keys")
            mk = next((k for k in (pks or []) if k.get("key_id") == key_obj.get("key_id")), None)
            print(f"  /users/cabibbz/gpg_keys: key_id={mk.get('key_id')} gh_upload_created_at={mk.get('created_at')}")
            out["N2c_forged_gpg"] = {
                "github_verified_2017_commit": v.get("verified"),
                "reason": v.get("reason"),
                "commit_date": cs[0]["commit"]["committer"]["date"],
                "api_key_upload_created_at": mk.get("created_at") if mk else None,
                "pgp_forged_ctime": "2017-01-01T12:00:00Z",
            }
        finally:
            print("  cleanup repo2:", api(f"/repos/{repo2}", method="DELETE")[0])
            print("  cleanup gpg key:", api(f"/user/gpg_keys/{gh_key_id}", method="DELETE")[0])

        # ---- N10: Forged SSH-signed 2017 commit ----
        print("\n=== N10: Forged SSH-signed 2017 commit uploaded today ===")
        ssh_key_path = os.path.join(tmp, "id_ed25519_test")
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", ssh_key_path, "-C", primary_email], check=True, capture_output=True)
        pub_ssh = open(ssh_key_path + ".pub").read().strip()
        st_sk, sk_obj = api("/user/ssh_signing_keys", method="POST", body={"title": "bd-lab-ssh-temp", "key": pub_ssh})
        assert st_sk == 201, (st_sk, sk_obj)
        gh_sk_id = sk_obj["id"]
        st_r3, _ = api("/user/repos", method="POST", body={"name": "bd-n10-forged-ssh", "private": True, "auto_init": False})
        assert st_r3 in (201, 422)
        repo3 = "cabibbz/bd-n10-forged-ssh"
        try:
            d3 = os.path.join(tmp, "n10")
            os.makedirs(d3)
            subprocess.run(["git", "init", "-b", "main"], cwd=d3, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Backdate Lab Test"], cwd=d3, check=True)
            subprocess.run(["git", "config", "user.email", primary_email], cwd=d3, check=True)
            subprocess.run(["git", "config", "gpg.format", "ssh"], cwd=d3, check=True)
            subprocess.run(["git", "config", "user.signingkey", ssh_key_path], cwd=d3, check=True)
            subprocess.run(["git", "remote", "add", "origin", f"https://x-access-token:{TOK}@github.com/{repo3}.git"], cwd=d3, check=True)
            with open(os.path.join(d3, "b.txt"), "w") as f:
                f.write("ssh signed 2017?\n")
            subprocess.run(["git", "add", "b.txt"], cwd=d3, check=True)
            subprocess.run(
                ["git", "commit", "-S", "-m", "ssh signed 2017 commit"],
                cwd=d3, check=True, capture_output=True,
                env={**os.environ, "GIT_AUTHOR_DATE": "2017-01-01T12:05:00Z", "GIT_COMMITTER_DATE": "2017-01-01T12:05:00Z"},
            )
            subprocess.run(["git", "push", "-u", "origin", "main"], cwd=d3, check=True, capture_output=True)
            time.sleep(2)
            _, cs3 = api(f"/repos/{repo3}/commits?per_page=5")
            v3 = cs3[0]["commit"]["verification"]
            print(f"  GitHub verification on forged 2017 SSH commit: verified={v3.get('verified')} reason={v3.get('reason')}")
            res3 = scan.scan(repo3, check_external=False)
            print(f"  Hardened scan.py verdict: {res3['verdict']} | proofs={res3['contradictions']}")
            out["N10_forged_ssh"] = {
                "github_verified_2017_ssh_commit": v3.get("verified"),
                "reason": v3.get("reason"),
                "scan_verdict": res3["verdict"],
                "contradictions": res3["contradictions"],
            }
        finally:
            print("  cleanup repo3:", api(f"/repos/{repo3}", method="DELETE")[0])
            print("  cleanup ssh signing key:", api(f"/user/ssh_signing_keys/{gh_sk_id}", method="DELETE")[0])

        # ---- N11: Stolen 2024 web-flow commit + fresh 2026 tip commit -> first_sighting anchor poisoning! ----
        print("\n=== N11: Stolen 2024 web-flow commit + fresh 2026 tip commit ===")
        donor_repo, donor_sha = "Jugnu000/worldwide2-", "6538d73289d38eb8835c7bd9d5bcc0a4ec26c631"
        st_r4, _ = api("/user/repos", method="POST", body={"name": "bd-n11-poison-anchor", "private": True, "auto_init": False})
        assert st_r4 in (201, 422)
        repo4 = "cabibbz/bd-n11-poison-anchor"
        try:
            d4 = os.path.join(tmp, "n11")
            os.makedirs(d4)
            subprocess.run(["git", "clone", "--bare", f"https://github.com/{donor_repo}.git", os.path.join(tmp, "donor11.git")], check=True, capture_output=True)
            subprocess.run(["git", "init", "-b", "main"], cwd=d4, check=True, capture_output=True)
            subprocess.run(["git", "fetch", os.path.join(tmp, "donor11.git"), donor_sha], cwd=d4, check=True, capture_output=True)
            blob1 = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=d4, input="fake 2024 code\n", text=True, check=True, capture_output=True).stdout.strip()
            tree1 = subprocess.run(["git", "mktree"], cwd=d4, input=f"100644 blob {blob1}\tapp.py\n", text=True, check=True, capture_output=True).stdout.strip()
            c_fake = subprocess.run(
                ["git", "commit-tree", tree1, "-p", donor_sha, "-m", "fake 2024 work"],
                cwd=d4, text=True, check=True, capture_output=True,
                env={**os.environ, "GIT_AUTHOR_NAME": "Fake", "GIT_AUTHOR_EMAIL": "fake@example.com",
                     "GIT_COMMITTER_NAME": "Fake", "GIT_COMMITTER_EMAIL": "fake@example.com",
                     "GIT_AUTHOR_DATE": "2024-05-23T12:00:00Z", "GIT_COMMITTER_DATE": "2024-05-23T12:00:00Z"},
            ).stdout.strip()
            c_fresh = subprocess.run(
                ["git", "commit-tree", tree1, "-p", c_fake, "-m", "minor readme tweak"],
                cwd=d4, text=True, check=True, capture_output=True,
                env={**os.environ, "GIT_AUTHOR_NAME": "Fake", "GIT_AUTHOR_EMAIL": "fake@example.com",
                     "GIT_COMMITTER_NAME": "Fake", "GIT_COMMITTER_EMAIL": "fake@example.com"},
            ).stdout.strip()
            subprocess.run(["git", "update-ref", "refs/heads/main", c_fresh], cwd=d4, check=True)
            subprocess.run(["git", "remote", "add", "origin", f"https://x-access-token:{TOK}@github.com/{repo4}.git"], cwd=d4, check=True)
            subprocess.run(["git", "push", "-u", "origin", "main"], cwd=d4, check=True, capture_output=True)
            time.sleep(2)
            res4 = scan.scan(repo4, check_external=False)
            print(f"  Hardened scan.py verdict on N11: {res4['verdict']} | first_sighting={res4.get('first_sighting')}")
            for x in res4["contradictions"] + res4["notes"]:
                print("    >", x)
            out["N11_poison_anchor_plus_fresh_tip"] = {
                "donor": donor_repo,
                "donor_sha": donor_sha,
                "scan_verdict": res4["verdict"],
                "first_sighting": res4.get("first_sighting"),
                "notes": res4["notes"],
            }
        finally:
            print("  cleanup repo4:", api(f"/repos/{repo4}", method="DELETE")[0])

        p = r"C:\Users\me\Desktop\backdate-scanner\novel_bypass_results.json"
        prev = json.load(open(p, encoding="utf-8")) if os.path.exists(p) else {}
        prev.update(out)
        with open(p, "w") as f:
            json.dump(prev, f, indent=2)
        print("\nSaved N2c / N10 / N11 results to novel_bypass_results.json")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
