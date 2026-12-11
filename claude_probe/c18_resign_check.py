"""C18 on a retroactively re-signed commit (Claude, 2026-12-09). Run from the project root:
    python claude_probe/c18_resign_check.py

`git rebase --committer-date-is-author-date --gpg-sign` (the standard "sign my old commits" recipe) keeps the
old committer date but creates the signature now. resign_signature.asc is a real OpenPGP signature created
2026-12-09 by a throwaway key (deleted), paired here with a 2024-03-02 committer date: exactly what such a
commit looks like to the scanner. A signature made after the commit date is not proof of backdating, so the
"signature created > 2 days after committer date" rule belongs in notes, not contradictions. The separate
PGP epoch rule checks the first public Git signing patch, dated 2011-10-06 UTC, with a one-day margin.
"""
import os, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(here))
import scan
sig = open(os.path.join(here, "resign_signature.asc"), encoding="utf-8").read().replace("\r", "")
c = {"sha": "6ad8ab3" + "0" * 33, "commit": {
    "author": {"name": "Dev", "email": "dev@example.org", "date": "2024-03-02T12:00:00Z"},
    "committer": {"name": "Dev", "email": "dev@example.org", "date": "2024-03-02T12:00:00Z"},
    "message": "more work", "verification": {"verified": True, "reason": "valid", "signature": sig}}}
hits = [h for h in scan.check_commit_metadata(c) if h.startswith("C18")]
print("signature created:", scan.day(scan.parse_pgp_sig_ctime(sig)), "| committer date 2024-03-02")
print("C18 as proof:", hits[:1] or "none")
sys.exit(1 if hits else 0)
