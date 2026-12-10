# Fork Provenance: an Untested False-Positive Class (audit, 2026-12-09)

Owned by the Claude supervision pass. Kept out of `DETECTION_LIMITS.md` and `BYPASS_ANALYSIS.md`
on purpose: those two are rewritten wholesale by the Hermes session, and this section was lost once
in the 16:24 rewrite. `README.md` points here.

## The gap

Every `controls/` experiment excludes forks (`controls/fp_random.py`: `[r for r in page if not r.get("fork")]`),
and the hardened `scan.py` had no fork awareness. So the class went unmeasured while the docs
reported "0 FPs". A fork's commits always predate its `created_at` (the fork date), which is exactly
the shape the gap check punishes.

Measured live before the fix:

- `ellipszist/is-online`, an untouched fork of `sindresorhus/is-online` (forked 2025-12-02), returned
  **`UNSUPPORTED`**: "89 of 133 sampled commits claim dates before any outside record, the oldest by
  4.7 years. Imports and copied history look the same." Nothing is wrong with that repo.
- For scale: 11 of the 330 non-fork repos in `fp_random.json` (3.3%) legitimately have commits more
  than 30 days older than their repo, which matches the 2 to 4% `UNSUPPORTED` pool in
  `DETECTION_LIMITS.md`. Forks would have inflated that pool without limit.

## The fix (in `scan()`, fork provenance block)

Compare `/repos/{parent}/compare/{parent_default}...{owner}:{default}` to list the commits unique to
the fork. Object storage is shared across a fork network, so resolving a commit against the parent
proves nothing; ancestry is what counts.

- No fork-unique sampled commit predating the fork date: upstream's `created_at` becomes a sighting
  and the pre-repo floor (`pre_repo_floor`), because the old dates are upstream's history.
- A fork-unique commit that does predate the fork date: the floor stays at the fork date and a note
  names that commit. Otherwise forking any old repo would be a free backdating license.
- Fork provenance stops at the immediate parent, and the compare call caps at 250 commits, so a fork
  with more than 250 commits of its own is reported as not checked rather than trusted.

## Verification

- `ellipszist/is-online` and `lcfr-dev/is-online` (0 own commits), `esm2cjs/is-online` (4 own),
  `KarolisSimkus/cli` (1 own): all now `CONSISTENT, NOT CONFIRMED` with the upstream note.
- The abusive case has no live fixture, because building one means pushing a backdated commit to a
  real account, so it is covered offline by `ForkLogicTests` in `test_scan.py` with a stubbed `api`.
- `python test_scan.py`: 18 / 18 OK (10 offline + 8 live), run at 15:40 and again after the change.

## Still open

The anchor fix for N1b/N11 (a stolen `web-flow` commit must not pull `first_sighting` before
`repo.created_at`) interacts with this: a verified fork may legitimately anchor to the upstream
repo's creation, so the filter belongs on `anchors` with a fork exemption, not a blanket rule.

## Correction (2026-12-09, evening): judge fork-only commits by committer date

Codex round 3, finding 8 (`CODEX_REVIEW.md`): the rule above used `min(author, committer)`, so a patch
*authored* before forking and *committed* after it, which is the normal fork workflow, disqualified the whole
fork. Live case: `puzzlet/flask` was `UNSUPPORTED` with 168 commits counted against it, 167 of them
inherited from `pallets/flask`; the one fork-only patch was authored 2012-08-27, forked 2012-08-29, committed
2012-08-30. Same lesson as round 2's C7 finding.

Fixed: fork-only commits are judged by committer date. `puzzlet/flask` is now `CONSISTENT, NOT CONFIRMED`,
anchored to upstream. New test `test_patch_authored_before_fork_committed_after_keeps_upstream_clock` fails on
the old rule and passes on the new one. Still open (Codex's fuller fix): provenance per SHA, so one early
fork-only commit costs only itself rather than the whole fork's upstream anchor.
