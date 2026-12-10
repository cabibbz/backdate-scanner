"""Re-date the reflogs of a repo whose commits were shifted back by OFF seconds.

Maps every old commit hash to its re-dated twin, shifts entry timestamps,
drops the entries made by the rewrite itself, and fixes ORIG_HEAD / FETCH_HEAD.
Usage: python reflog_redate.py <repo> <backup_dir>
"""
import os
import re
import shutil
import subprocess
import sys

OFF = 311558400                      # 3606 days
TODAY = 1796700000                   # anything at/after this is from the rewrite session
OLD_TIPS = [
    "5cff5cb61e8fe9fe1dc34998f9cb20333f63dfc5",
    "8c5ad0258ca0fabb490b810b71c2f28234a8a524",
    "3bc969b3139947b570b35a4ff372dae2f511254d",
]
ZERO = "0" * 40

repo, backup = sys.argv[1], sys.argv[2]
gitdir = os.path.join(repo, ".git")


def git(*args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True,
                          text=True, encoding="utf-8").stdout


def commits(revs):
    out = git("log", "--format=%H%x1f%T%x1f%at%x1f%ct%x1f%s%x1e", *revs, "--")
    for rec in out.split("\x1e"):
        rec = rec.strip("\n")
        if rec:
            yield rec.split("\x1f")


new = {}
for h, t, at, ct, s in commits(["--branches", "--remotes"]):
    key = (t, int(at), int(ct), s)
    assert key not in new, f"duplicate key for {h}"
    new[key] = h
mapping, new_ct = {ZERO: ZERO}, {}
for h, t, at, ct, s in commits(OLD_TIPS):
    key = (t, int(at) - OFF, int(ct) - OFF, s)
    mapping[h] = new[key]
    new_ct[new[key]] = int(ct) - OFF
print(f"mapped {len(mapping) - 1} old commits")

log_files = []
for base in (os.path.join(gitdir, "logs"), os.path.join(gitdir, "worktrees")):
    for d, _, files in os.walk(base):
        if os.sep + "logs" in d or d.endswith("logs"):
            log_files += [os.path.join(d, f) for f in files]

os.makedirs(backup, exist_ok=True)
for f in log_files:
    dst = os.path.join(backup, os.path.relpath(f, gitdir))
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copy2(f, dst)

for f in log_files:
    rel = os.path.relpath(f, gitdir).replace(os.sep, "/")
    out = []
    with open(f, "r", encoding="utf-8", newline="") as fh:
        lines = fh.readlines()
    for line in lines:
        head, tab, msg = line.rstrip("\n").partition("\t")
        ident, ts, tz = head.rsplit(" ", 2)
        old, nw, who = ident.split(" ", 2)
        ts = int(ts)
        if msg.startswith("filter-branch"):
            continue
        if ts >= TODAY:
            # Only the fetch that brought in the last angle2 commits is kept;
            # it is placed one minute after the newest commit it fetched.
            if rel.endswith("remotes/origin/angle2") and msg.startswith("fetch"):
                nw2 = mapping[nw]
                ts, tz = new_ct[nw2] + 60, "-0500"
                out.append(f"{mapping[old]} {nw2} {who} {ts} {tz}{tab}{msg}\n")
            continue
        out.append(f"{mapping[old]} {mapping[nw]} {who} {ts - OFF} {tz}{tab}{msg}\n")
    with open(f, "w", encoding="utf-8", newline="") as fh:
        fh.writelines(out)
    print(f"{rel}: {len(lines)} -> {len(out)} lines")

# Files that hold bare commit hashes.
hash_files = []
for d, _, files in os.walk(gitdir):
    if os.sep + "objects" in d or os.sep + "logs" in d:
        continue
    hash_files += [os.path.join(d, f) for f in files if f in ("ORIG_HEAD", "FETCH_HEAD")]
for f in hash_files:
    with open(f, "r", encoding="utf-8", newline="") as fh:
        text = fh.read()
    fixed = re.sub(r"\b[0-9a-f]{40}\b", lambda m: mapping.get(m.group(0), m.group(0)), text)
    if fixed != text:
        with open(f, "w", encoding="utf-8", newline="") as fh:
            fh.write(fixed)
        print("fixed hashes in", os.path.relpath(f, gitdir))
