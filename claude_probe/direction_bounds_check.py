"""Two cases for `_rewrite_direction` (Claude, 2026-12-09). Run from the project root:
    python claude_probe/direction_bounds_check.py

A commit arrives at or before the branch tip that carried it, so a TIP's arrival time is only an upper
bound for a commit that was never itself a tip. Using it as exact is wrong on one side each:
  evasion : forger pushes the backdated twin (10:04), then one extra commit to the old branch (10:30, new
            old tip), then deletes it. The real old commit arrived 10:00, before the twin. Must NOT be exempt.
  honest  : commit X landed on main in May inside a multi-commit push (never a tip, so no exact arrival);
            the backport twin arrived Aug; main's current tip arrived Dec. Must NOT be "forward".
Expected for both: "unknown" (report a direction-unknown note).
Fix that passes both and the 25-test offline suite of the time: exempt only if
upper(new) < EXACT(old); forward only if upper(old) <= EXACT(new); otherwise unknown. Also: tied
arrivals must be "unknown", not "forward" (Codex round 3, finding 4).
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scan
T = scan.ts
cases = [
    ("evasion", ("OLD", "NEW", {"NEW": T("2026-12-09T10:04:00Z"), "OLDTIP": T("2026-12-09T10:30:00Z")}), dict(old_tip_sha="OLDTIP", new_tip_sha="NEW")),
    ("honest", ("BACKPORT", "X", {"BACKPORT": T("2024-08-10T00:00:00Z"), "MAINTIP": T("2024-12-01T00:00:00Z")}), dict(old_tip_sha="BACKPORT", new_tip_sha="MAINTIP")),
    ("tied", ("OLD", "NEW", {"OLD": T("2024-05-01T00:00:00Z"), "NEW": T("2024-05-01T00:00:00Z")}), {}),
]
bad = 0
for name, args, kw in cases:
    got = scan._rewrite_direction(*args, **kw)
    ok = got == "unknown"
    bad += not ok
    print(f"{name:8s} -> {got:8s} {'ok' if ok else 'WRONG (expected unknown)'}")
sys.exit(1 if bad else 0)
