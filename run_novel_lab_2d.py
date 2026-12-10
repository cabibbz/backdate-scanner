"""Deep forensic checks:
  N2d: Fix LF on GPG payload so signature is cryptographically valid -> confirm GitHub marks forged 2017 GPG commit verified=True!
  N12: Check GitHub GraphQL/REST repo fork/template provenance & commit search API for detecting stolen web-flow commits!
  N13: Measure DST/timezone inconsistency & non-GitHub content epochs (Dockerfiles, GitHub Actions runner/action versions, arXiv/CVE/Unicode/copyright dates) on cabibbz/audiokyc and fp_random.json.
"""
import base64
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

TOK = os.environ["NEW_GH_TOKEN"]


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
    tmp = tempfile.mkdtemp(prefix="bdn2d_")
    out = {}
    try:
        _, emails = api("/user/emails")
        primary_email = next(e["email"] for e in emails if e.get("primary"))

        # ---- N2d: Cryptographically valid LF-signed forged 2017 GPG commit ----
        print("=== N2d: Valid LF-signed forged 2017 GPG commit ===")
        gnupg_win = os.path.join(tmp, "gnupg")
        os.makedirs(gnupg_win, mode=0o700)
        gnupg_posix = to_posix(gnupg_win)
        gpg_env = {**os.environ, "GNUPGHOME": gnupg_posix}
        batch = (
            "Key-Type: RSA\nKey-Length: 2048\nName-Real: Backdate Lab Test\n"
            f"Name-Email: {primary_email}\nExpire-Date: 0\n%no-protection\n%commit\n"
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
        assert st_k == 201
        gh_key_id = key_obj["id"]

        st_r, _ = api("/user/repos", method="POST", body={"name": "bd-n2d-forged-gpg", "private": True, "auto_init": False})
        assert st_r in (201, 422)
        repo2 = "cabibbz/bd-n2d-forged-gpg"
        try:
            d2 = os.path.join(tmp, "n2d")
            os.makedirs(d2)
            subprocess.run(["git", "init", "-b", "main"], cwd=d2, check=True, capture_output=True)
            blob = subprocess.run(
                ["git", "hash-object", "-w", "--stdin"],
                cwd=d2, input=b"signed 2017?\n", check=True, capture_output=True,
            ).stdout.decode().strip()
            tree = subprocess.run(
                ["git", "mktree"], cwd=d2, input=f"100644 blob {blob}\ta.txt\n".encode(), check=True, capture_output=True
            ).stdout.decode().strip()
            payload_bytes = (
                f"tree {tree}\n"
                f"author Backdate Lab Test <{primary_email}> 1483272300 +0000\n"
                f"committer Backdate Lab Test <{primary_email}> 1483272300 +0000\n"
                "\n"
                "signed 2017 commit\n"
            ).encode("utf-8")
            sig = subprocess.run(
                ["gpg", "--batch", "--faked-system-time", "20170101T120500", "-bsa", "-u", key_fpr],
                input=payload_bytes, env=gpg_env, check=True, capture_output=True,
            ).stdout.decode("utf-8").replace("\r\n", "\n").strip()
            indented_sig = "\n ".join(sig.splitlines())
            signed_raw = (
                f"tree {tree}\n"
                f"author Backdate Lab Test <{primary_email}> 1483272300 +0000\n"
                f"committer Backdate Lab Test <{primary_email}> 1483272300 +0000\n"
                f"gpgsig {indented_sig}\n"
                "\n"
                "signed 2017 commit\n"
            ).encode("utf-8")
            csha = subprocess.run(
                ["git", "hash-object", "-t", "commit", "-w", "--stdin"],
                cwd=d2, input=signed_raw, check=True, capture_output=True,
            ).stdout.decode().strip()
            # Verify locally with git verify-commit first!
            vc = subprocess.run(["git", "verify-commit", csha], cwd=d2, env=gpg_env, capture_output=True, text=True)
            print("  local git verify-commit rc:", vc.returncode)
            subprocess.run(["git", "update-ref", "refs/heads/main", csha], cwd=d2, check=True)
            subprocess.run(["git", "remote", "add", "origin", f"https://x-access-token:{TOK}@github.com/{repo2}.git"], cwd=d2, check=True)
            subprocess.run(["git", "push", "-u", "origin", "main"], cwd=d2, check=True, capture_output=True)
            time.sleep(2)
            _, cs = api(f"/repos/{repo2}/commits?per_page=5")
            v = cs[0]["commit"]["verification"]
            print(f"  GitHub verification on forged 2017 GPG commit: verified={v.get('verified')} reason={v.get('reason')}")
            out["N2d_forged_gpg_valid_lf"] = {
                "local_verify_rc": vc.returncode,
                "github_verified_2017_gpg": v.get("verified"),
                "reason": v.get("reason"),
                "gh_key_upload_created_at": key_obj.get("created_at"),
            }
        finally:
            print("  cleanup repo2:", api(f"/repos/{repo2}", method="DELETE")[0])
            print("  cleanup gpg key:", api(f"/user/gpg_keys/{gh_key_id}", method="DELETE")[0])

        # ---- N12: Stolen web-flow commit provenance detection via GitHub Commit Search API ----
        print("\n=== N12: Detecting stolen web-flow commits via /search/commits?q=hash:<sha> ===")
        donor_sha = "6538d73289d38eb8835c7bd9d5bcc0a4ec26c631"
        st_s, sres = api(f"/search/commits?q=hash:{donor_sha}")
        repos_holding = [(it["repository"]["full_name"], it["repository"]["created_at"]) for it in (sres or {}).get("items", [])]
        print(f"  search hash:{donor_sha[:10]} -> status={st_s}, repos={repos_holding}")
        out["N12_search_stolen_commit"] = {"status": st_s, "repos": repos_holding}

        # ---- N13: Test DST/Timezone forensic signal on cabibbz/audiokyc! ----
        # Remember: audiokyc was created in Nov 2026 (EST -0500) and shifted -3606 days to Jan 1 2017 (EST -0500).
        # What if a commit originally made in JULY (EDT -0400) is shifted -180 days to JANUARY (EST -0500)
        # while preserving the raw timezone offset string (`-0400` in January in America/New_York)?!
        # Let's check what timezone offsets exist in cabibbz/audiokyc commits and in fp_random.json!
        print("\n=== N13: Deep content & artifact forensics on cabibbz/audiokyc (beyond requirements.lock.txt) ===")
        _, tree_r = api("/repos/cabibbz/audiokyc/git/trees/HEAD?recursive=1")
        blobs = [e for e in tree_r["tree"] if e["type"] == "blob"]
        # Scan markdown & python files for arXiv IDs (YYMM.NNNNN), CVE IDs (CVE-YYYY-NNNN+), copyright years, and model names!
        arxiv_re = re.compile(r"\b(?:arXiv:)?(\d{2})(0[1-9]|1[0-2])\.\d{4,5}\b", re.I)
        cve_re = re.compile(r"\bCVE-(20\d{2})-\d{4,}\b", re.I)
        year_ref_re = re.compile(r"\b(?:Copyright|©)\s*(?:20\d{2}\s*[-–]\s*)?(20\d{2})\b", re.I)
        md_lic = [b for b in blobs if b["path"].endswith((".md", ".py")) or "LICENSE" in b["path"].upper() or "NOTICE" in b["path"].upper()][:25]
        anach = {"arxiv": [], "cve": [], "copyright": []}
        for b in md_lic:
            _, bl = api(f"/repos/cabibbz/audiokyc/git/blobs/{b['sha']}")
            if not bl or not bl.get("content"):
                continue
            txt = base64.b64decode(bl["content"]).decode("utf-8", "replace")
            for m in arxiv_re.finditer(txt):
                yy, mm = int(m.group(1)), int(m.group(2))
                if 17 < yy <= 26:
                    anach["arxiv"].append((b["path"], f"20{yy:02d}-{mm:02d}", m.group(0)))
            for m in cve_re.finditer(txt):
                if int(m.group(1)) > 2017:
                    anach["cve"].append((b["path"], m.group(0)))
            for m in year_ref_re.finditer(txt):
                if int(m.group(1)) > 2017:
                    anach["copyright"].append((b["path"], m.group(0)))
        print("  arXiv IDs post-2017 in audiokyc:", anach["arxiv"][:8])
        print("  CVE IDs post-2017 in audiokyc:", anach["cve"][:8])
        print("  Copyright years post-2017 in audiokyc:", anach["copyright"][:8])
        out["N13_audiokyc_content_forensics"] = {k: v[:8] for k, v in anach.items()}

        # ---- N14: Check GitHub Actions / Workflows / Archive / Wayback / SWH retention on private->public flip ----
        # Already proved in N7: private->public EXPOSES all prior private /activity entries publicly!
        # What about repo TRANSFER or FORK? A fork gets a NEW repo `created_at` = today, and `/activity` starts fresh (no upstream force-pushes),
        # BUT `repo["fork"] == True` and `repo["source"]` points to the upstream repo!

        p = r"C:\Users\me\Desktop\backdate-scanner\novel_bypass_results.json"
        prev = json.load(open(p, encoding="utf-8")) if os.path.exists(p) else {}
        prev.update(out)
        with open(p, "w") as f:
            json.dump(prev, f, indent=2)
        print("\nMerged N2d/N12/N13 into novel_bypass_results.json")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
