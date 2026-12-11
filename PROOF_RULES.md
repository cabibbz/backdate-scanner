# Proof rules ledger

Every rule in `scan.py` that can produce `CONTRADICTED`: what it detects, which clock it trusts, what it can
actually disprove, and which honest workflows produce the same evidence. Written 2026-12-09 against
`scan.py` sha256 prefix `9049b56c5cf1` (34/34 offline, 42/42 live), by the Claude supervision pass while the
Hermes session was out of OpenRouter credits. Classification was read from the code, not from the docs.
Updated for `859834fa4c8e` (B1/B3 blob pairing, below).

**Measured false-accusation rate** (Codex round 4, `CODEX_REVIEW.md`, snapshot `c3228eed2507`): **0 of 20**
random public non-forks (95% interval 0 to 16.1%), **1 of 15** content-rich repos (a mixed case, now fixed),
**0 of 10** structural cases (forks, mirrors, force-pushes, monorepos). All five `UNSUPPORTED` verdicts in the
sweep were independently confirmed as honest imports. Twenty random repos bound the rate; they do not establish
that it is low.

## What a proof can disprove

The scanner's single word "contradicted" covers three different claims, and the rules disprove different ones:

| | Claim | Rules that can disprove it |
|---|---|---|
| **A** | The *work* existed at the claimed date | Content rules: C8, C10, C12, C13, C14, C15, C19 |
| **B** | This *commit object* existed at the claimed date | Object rules: C1, C6, C7, C17, C18 (rule 1) |
| **C** | The history was *published* on GitHub as claimed | Rewrite rules: B1, B1-AUTH, B2, B3, B3-AUTH, B1/B3-NORM, B1-BLOB |

Only **A** is evidence of backdating in the everyday sense. An honest metadata rewrite that keeps the
original dates disproves **B** while **A** stays true: replacing author emails for privacy
(`git filter-repo --mailmap`, as GitHub's own email-privacy guidance suggests), signing old commits
retroactively, or migrating history from another VCS. For object rules the verdict "dates contradicted by
outside records" is literally correct; describing it as forgery is not. Reports should say which claim fell.

## The ledger

Clock: **S** GitHub server, **T** third party (registry, archive, release record), **M** commit metadata,
**W** controlled by the signer, author or workflow.

| Rule | Detects | Clock | Disproves | Honest look-alikes | Status |
|---|---|---|---|---|---|
| C1 | ID-based noreply address on an identity dated before 2017-07-18 (author and committer checked separately) | S (address scheme start) vs M | B (identity written later) | Privacy email rewrite with dates kept (`wh0am3y3/hashify`: work archived in April 2016, identity rewritten later) | **Note** since 2026-12-11 (owner decision after Codex round 22). Withholds `CORROBORATED` |
| C6 | `github-actions[bot]` / `dependabot[bot]` / `dependabot-preview[bot]` before the account existed | S (account creation time from GitHub's user records: 2018-07-30, 2019-04-16, 2017-04-21) | B, usually A | Identity rewrite only | Proof. Cutoffs corrected to the exact creation instants in round 23 |
| C7 | SSH signature with committer date before 2021-07-04 (first public Git SSH-signing patch 2021-07-05, one-day margin) | T vs M (committer) | B | Re-signing pre-2021 history with dates kept (rare); pre-release use of the patch before the floor | Proof. Floor moved from the Git 2.34 release (2021-11-15) in round 23: `FStelzer/signingtest` signed with the patch in August 2021 |
| C18 rule 1 | PGP signature with committer date before 2011-10-05 (first public `commit --gpg-sign` patch 2011-10-06, one-day margin) | T vs M | B | Re-signing pre-2011 history (rare) | Proof. Floor moved from the Git 1.7.9 release (2012-01-27) in round 23 |
| C18 rule 2 | Signature created more than 2 days after the committer date | **W** (signer's clock) | none | `git rebase --committer-date-is-author-date --gpg-sign` | **Note** (demoted 2026-12-09, `claude_probe/c18_resign_check.py`) |
| C17 | Committer date more than a day after GitHub already held the commit, or in the future | S | B | A machine clock set wrong (forward-dating, not backdating) | Proof. 0/297 random controls; real case `nilo06/ito` |
| C8 | Paths and formats before they existed: `.github/workflows/*.yml`, `uv.lock`, `Cargo.lock` v3/v4, `package-lock.json` v2/v3 | T | A | Date taken from an announcement rather than first availability | Proof. `uv.lock` moved to uv's first release (2024-02-15). **Other dates not yet checked against first availability** |
| C10 | Pinned dependency version published after the claimed date | T (registry publish time) | A | Workspace or local packages; unrelated package with the same name | Proof. Workspace entries skipped for Cargo, npm, uv. Go proxy `.info.Time` is commit time, not publish time |
| C12 | arXiv identifier minted after the claimed date (7-day tolerance) | T | A | Example IDs in tests or docs | Proof |
| C13 | CVE year after the claimed date (60-day tolerance) | T | A | Test fixtures, placeholder IDs (excluded) | **Note** everywhere (the code already sent every C13 match to notes; ledger corrected 2026-12-11) |
| C14 | Copyright year in a license file after the claimed date (60-day tolerance) | **W** (author-written text) | A | A license added or updated across history; reconstructed historical repos (`dspinellis/unix-history-repo`: a 1975 snapshot carries a 2014 FreeBSD notice) | **Note** since 2026-12-11 (owner decision). Withholds `CORROBORATED` |
| C15 | Docker base-image tag before it existed (180-day tolerance) | T | A | Distro codename tags exist during the development series | Proof. Debian and Ubuntu dated from series opening since 2026-12-09 (`mdoerges/debian-bookworm-php81`) |
| C19 | GitHub Actions action version tags (`uses: owner/action@vN`) before release; runner labels | T | A | Runner labels: a self-hosted runner can carry any label (Firezone named its own M1 runner `macos-14` in October 2023) | Action tags: proof. **Runner labels: note, no cap** since 2026-12-11 (owner decision) |
| B1 / B2 | After a logged force-push or branch swap, a commit with the same tree and message reappears with its author date moved back, or its committer date moved to more than a day before its own author date (shift from the first replaced commit with that tree) | S (event) + content identity | C | Restoring never-pushed originals after a rewrite that reset author dates (rare). A committer-only shift landing at or after the author date (undoing a rebase, `--committer-date-is-author-date`) is a note | Proof, narrowed 2026-12-11 (owner decision). **0 of 58** same-tree-same-message pairs in 1,161 real force-pushes moved a date back |
| B1-AUTH | Same, author date moved back | S + content | C | None known (`--reset-author` moves dates later) | Proof |
| B3 / B3-AUTH | Same, via the pool of deleted or replaced tips | S + content | C | Backports, resets to a parent, ties; the B1 look-alikes | Proof, same narrowing as B1. Direction from GitHub arrival records only; tip arrival treated as an upper bound; ties and already-present commits excluded (2026-12-09) |
| B1/B3-NORM, B1-BLOB | A rewrite whose files match the replaced history (by blob, or after whitespace normalization), dated more than 30 days before their first appearance there | S + content | C | Publishing a squash, then the full original history; copied or vendored files older than the repo; restoring never-pushed work | **Note** since 2026-12-11 (owner decision, Codex round 21): a replaced history shows when content was pushed, never that it did not exist earlier. Withholds `CORROBORATED` |

Notes only, never proof: C1 and C14 (withhold `CORROBORATED`), C19 runner labels, C13, B6, B7, B8, B9, every `-DIR` variant, B1-BLOB, B1-NORM, B3-NORM and the deep and relocation
content matches (withhold `CORROBORATED`), committer-only restorations, C11 (Python syntax), C16 (key upload), C18 rule 2,
and C13 in test files.

## The five patterns behind today's false accusations and evasions

Every bug found on 2026-12-09 fits one of these. Check new rules against all five before they ship.

1. **A timestamp the forger, signer or workflow controls, used as proof or as an exemption.** C7 author date
   (fixed, Codex round 2); B3 exemption from the deleted commit's own date (fixed, C17 added); C18 rule 2
   (note); C16 (note); fork rule using `min(author, committer)` (fixed, Codex round 3 #8).
2. **Newest-N truncation on a list the forger can pad.** Force-pushes `[:25]` and arrivals (now read
   oldest-first); GraphQL signer check of the newest 25 (fixed, oldest-first batches); and, found with this
   ledger, `pair_rewrite` `new[:15]` and `new[:20]` and the dangling pool `live_commits[:20]`: 15 fresh
   commits on top of a whitespace-perturbed forgery took it from `CONTRADICTED` to `UNSUPPORTED` (fixed,
   `claude_probe/n6_padding_check.py`). Rule for new code: **filter to the suspicious commits first, then take
   the oldest.**
3. **A release or announcement date used as the earliest moment something existed.** C11 (now PEP-draft dates
   and note-only), `uv.lock` (fixed), Docker distro tags (fixed). C19 checked.
4. **A sample that cannot contain the thing being measured.** Forks excluded from every control sample
   (`FORK_PROVENANCE.md`); arrival logic and test stubs that only ever used branch-tip commits (fixed, tests
   added); a five-repo false-positive sweep standing in for a precision measurement.
5. **Treating similarity as identity.** File overlap between two commits was read as "the same commit,
   redated", but consecutive commits of any project share most of their files. The blob path paired an old tip
   with a *different*, earlier change and reported the gap between two PRs as a 56-day backdate (Codex round 4,
   the only false accusation in the sweep). Before computing a shift, establish that the two commits are the same
   change; a commit whose message and author date match an old one is its preserved copy.

## Still open, ranked

0. **History rewrites prove only exact copies (owner decision 2026-12-11, Codex rounds 20-21).** A replaced history
   shows when content was *pushed*, an upper bound on when it existed, never a lower bound (pattern 3). Content-only
   matches therefore accused honest workflows in every version through `dbbca6d904d0`: publishing a squash and later the
   full original history (`open_probe/squash_then_full_history_check.py`), and a vendored library stored outside
   `vendor/` (Codex: lodash 4.17.15 bytes verified against npm, published 2019, restored under a 2020 date, first pushed
   to the repo in 2026). Undoing a rebase, or `git rebase --committer-date-is-author-date`, was `CONTRADICTED` by exact
   B1 because only committer dates moved back (`open_probe/undo_rebase_check.py`). Now:
   - **Proof (B1/B2/B3 exact, B1-AUTH):** an exact copy (same tree AND message) whose author date moved back, or whose
     committer date moved to more than a day before its own unchanged author date (no honest workflow commits long
     before authoring; `backdate-lab-b4-flood`). Shifts are measured from the first replaced commit holding that tree.
   - **Note, withholds `CORROBORATED`:** a committer-only shift that lands at or after the author date (restoring
     pre-rebase originals), and every content-only match (B1-BLOB, B1-NORM, deep, dangling B3-NORM, relocation), with
     the matched count, first matching snapshot and shift. `backdate-lab-b3-perturb` is now `UNSUPPORTED` (via B7) with
     the B1-BLOB note.
   - **Residual honest look-alike:** restoring never-pushed originals after a rewrite that reset author dates
     (`--reset-author`, `rebase --ignore-date`) still yields an exact copy with an author shift. Not separable from a
     forger with GitHub data; rare.
   Earlier fixes in this line: content dated by the replaced tip (`claude_probe/stale_tip_restore_check.py`) and
   orphan message-only rewrites (`claude_probe/orphan_message_rewrite_check.py`).

1. **The false-accusation rate is only bounded, not established**: 0 of 20 random repos (round 4), then
   **0 of 118** in Codex round 10 (2026-12-10, `564ede070a61`): 0/40 on a fresh uniform repository-ID control
   (0 to 8.81% at 95%; 0/60 with round 4, 0 to 5.96%) and 0 on six deliberately hard strata (renamed `main`,
   content features, frequent force-pushes, signed histories, mirrors, forks). Enriched strata carry no population
   weights, so there is no pooled GitHub-wide rate. Data: `codex_probe/round10/REPORT.md`.
2. ~~C8 format dates~~ **Done in Codex round 6** (`76d63ea22bed`): 8 of 11 floors were too late (they accused
   GitHub's own July 2019 workflow and Poetry's own 2.0 lockfiles). Floors now use earliest verified
   availability including pre-releases, and a format is proof only when the claim precedes it by more than
   365 days; closer is a note. See `CODEX_REVIEW.md` round 5 for the date table and sources.
3. ~~Fixed caps on attacker-controlled file lists~~ **mostly fixed (Codex round 14, `5ad99a8d309c`):** content checks
   no longer take the head of tree order. Distinct blobs are deduplicated, empty and trivially small files skipped, and
   each class has a budget (24 manifests, 12 workflows, 20 Python, 32 text) filled across file families and size bands
   by a keyed hash with a per-run secret key, so a forger cannot rank decoys ahead of evidence. Over budget, `no_data`
   says `read N of M` and gives `BDSCAN_SAMPLE_KEY` to reproduce. **Residual:** many distinct decoys in one family and
   size band still dilute coverage (e.g. 24 distinct workflows: each read with probability 12/24). Measured on the
   118-repo sample: manifests read 109/199 -> 155/199, workflows 104/178 -> 155/178; no verdict changed; content blob
   reads 1,574 -> 1,750. Repro: `claude_probe/decoy_cap_check.py`.
4. ~~Existed-by bounds from a recorded descendant~~ and ~~per-SHA fork provenance~~: done in round 6.
5. Codex round 3 #12: C16 should compare the committer date against the matching signer's key.
6. ~~Object rules should report what they disprove~~ **done in Codex round 24**: every proof line ends with its claim
   type, `[A: the work]` (C8, C10, C12, C15, C19 action tags), `[B: the commit object]` (C6, C7, C17, C18 rule 1) or
   `[C: the history GitHub served]` (B1, B2, B3 and their -AUTH forms); the result gains `claims` and a `proof_summary`
   naming the strongest claim. C17 says it shows a forward clock, not backdating.

7. ~~Preserved-copy exemption on the blob/normalized paths~~ **fixed in Codex round 18** (`8d3920868760`; was: a
   perturbed twin borrowing an earlier commit's message and both dates was skipped as that commit's "preserved copy").
   Matching metadata now only names a possible original; the copy is exempt only if its content is closer to that original
   than to the reference (identical tree, retained paths, normalized content; a tie withholds proof). Repro:
   `claude_probe/item7_borrowed_dates_perturbed_check.py`.

8. ~~N17 arrival-check padding~~ **fixed in round 8** (`b22bbb232191`; was: five fresh pushes
   on a dormant repo keep a backdated import out of B7's five-arrival window: `UNSUPPORTED` becomes
   `CONSISTENT, NOT CONFIRMED`). B7 reads the full graph with one git fetch; `claude_probe/arrival_padding_check.py`.
10. **Branch renames read as stale arrivals (partly fixed 2026-12-10, `09e8232d6b8c`):** when the default branch is
   created, B7 now reads the replaced ref's log oldest-first (candidates ranked: exact deletion-before = creation-after,
   then time distance; at most two refs) and judges its deliveries at their own times. Commits observed there within
   30 days of their date, or present before logging on a pre-2023 repo (from the ref's genuinely first logged event
   only), count as already delivered; an unread middle gets no coverage. Measured (Codex rounds 12-13): renamed-`main`
   `UNSUPPORTED` 26 -> 17 of 28, `pypsexec` and `EdgeGPT` now `CORROBORATED`, no regression. **Still open:** old refs
   with more than 500 logged events (Compze), and records GitHub no longer serves.
12. ~~Mutable release tags as anchors (N18)~~ **fixed** (`564ede070a61`): only immutable releases anchor a
   re-delivery. Cost: renames anchored only by mutable releases fall back to PR anchors or `UNSUPPORTED`.
11. ~~B7 falls back to REST when the git fetch fails~~ **fixed in Codex round 17** (`7aeb0d8ff19e`; was: a fetch timeout,
   which a large enough history forces, left B7 checking only the first delivery, so a later backdated delivery kept
   `CORROBORATED`). The fallback now reads every logged delivery's own range through REST and judges it at its own time;
   any range it cannot read withholds `CORROBORATED` and is named in `no_data`. Repros: `claude_probe/item11_graph_unavailable_check.py`,
   `claude_probe/item11_variants_check.py`. Residual: when one range is unreadable the fallback stops at the cap, so a
   forger who forces it gets `CONSISTENT, NOT CONFIRMED` rather than `UNSUPPORTED`.
9. ~~Archive sightings bound to the wrong repo~~ **fixed in round 8** (Codex round 7 finding): a Software Heritage visit of an earlier repo
   at the same URL counts as today's first sighting (72 to 1,186 days early in four public repos). Bind
   sightings to the numeric repo ID or to a matched revision.

**Pattern 6 (round 6 review): an exemption keyed on metadata alone.** Message and dates are written by the
author, so "this new commit matches some old commit's metadata" says nothing about which old commit its content
came from. Exemptions must be tied to the specific pair being compared (same commit, or content shown to match).

### Hermes branch, merged 2026-12-10 (`09e8232d6b8c`)

New caps (they only withhold `CORROBORATED`, never accuse): a commit whose **author** date is more than 30 days before
its logged delivery (E1); a side-branch commit excused by the long-lived-branch exemption (E4); deliveries in an unread
window of a truncated activity log, including truncation in the middle of the timeline (E3c); a date-preserving
force-push copy matched by dates and message only (pattern 6). New B7 inputs: `pr_merge`, `merge_queue_merge` (E3a) and
`force_push` (E3b) deliveries on the default ref; push log read up to 5 pages. Cost on 118 real repos (Codex round 11):
3 of 43 `CORROBORATED` verdicts became `CONSISTENT, NOT CONFIRMED`, each verified to have the targeted shape.
**Lesson, pattern 7: never parse forger-written text with a delimiter it can contain.** A review caught a commit that
put `%B` (the commit message) into the ``/``-delimited rev-list stream, letting a side-branch message rewrite
another commit's graph entry (`claude_probe/claude_graph_injection_check.py`).

### Rewrite-pairing reach (Codex round 15, `8049e0b7f622`)

New proof paths, each with must-fire and must-not-fire tests and no new proof on 551 replayed force pushes plus 32
control pairs: interior content snapshots (E2), a deletion snapshot's parent (E5a), exact twins on page 2 and the last
page of the new history (E5c), and interleaved dangling-pool tips (E5d). Both E5a and E5c first read a fixed position in a list the forger shapes (pattern 2); Codex round 16 replaced them with
a bounded walk to the last substantive replaced snapshot and depth-independent exact-twin matching from the full git graph
(`%T` tree SHAs, hex only). Perturbed (normalized-match) twins were then compared only within the first 100 new commits;
round 17 below closed that.
Codex round 17 (`7aeb0d8ff19e`) searches perturbed twins across the whole new history, closing padding depth
(`claude_probe/n6_deep_padding_variant.py`). **Still open, all from reading content through REST at 2 requests a file:**
the normalized match reads at most 12 files and needs half of the old tree, so a whitespace-perturbed project of more
than ~24 files is never proved; the deep search needs an identical path set (one added file hides a deep twin); and
40 same-path decoys exhaust its 32-listing, 6-normalization budget (`open_probe/n6_shape_variant.py`,
`open_probe/n6_decoy_variant.py`). Reading blobs over git transport would remove all three limits.
Codex round 18 (`8d3920868760`) reads rewrite content over git transport (pinned `blob:none` fetch, then the needed
blobs by object ID, `ls-tree -z`, hex-only arguments, no checkout, hooks or lazy fetch; 32 MiB and 90 s per comparison,
128 MiB and 120 s per repository). On that path the 12-file ceiling, the identical-path-set rule and the 32/6 budget are
gone: every date-qualified candidate is compared, extra files are allowed, and **every** original project file must match
(zero missing files, so a twin with one file deleted or really edited is not proved; a partial match can also describe an
honest derivative). Git-backed checks: `claude_probe/n6_git_content_check.py`. Without git, the REST fallback keeps the
old limits (`open_probe/n6_shape_variant.py`, `open_probe/n6_decoy_variant.py` run that path).

### First confirmed catch in the wild (Codex round 24)

`dev-sas002/cedx-agent` (created 2026-11) is `CONTRADICTED` with claim A: a commit dated 2023-03-09 pins `pypdf==7.0.0`
(published 2026-11-06) and uses `python:3.12-slim` (first pullable digest 2023-10-03); its tests use GPT-4o mini (July
2024). `remotecraftr/TradeGPT` is backdated the same way (its 2020-10 snapshot holds `python:3.10-slim`, first pullable
2021-10, and a README matching a 2025 fork), and since Codex round 25 it is `CONTRADICTED` with claim A too: content checks now also read up to eight snapshots of
commits B7 found delivered late (or, without a graph, commits older than the first outside record), chosen by oldest
claim, largest lag and keyed draws across one-year bands, so a forger cannot steer which are read; `no_data` reports
`read N of M`. Residual: one inconsistent snapshot among many distinct late trees can go unread. No verdict changed on
the 118-repo replay or the 91 controls (the new targets ran on 25 of the 32 `UNSUPPORTED` repos). Evidence:
`codex_probe/round24/REPORT.md`, `codex_probe/round25/REPORT.md`.

### Precision where backdating lives (Codex round 26, measurement only)

Uniform random sample (exact repository IDs, 12,527 drawn) of public non-fork repos created 2026-09-01 to 2026-11-30 whose
default-branch history claims a date at least 365 days before creation: 25 repos, 4 `CONTRADICTED`, 21 `UNSUPPORTED`. All 4
contradictions hold at the scope claimed: three C10 (claim A: lockfiles holding npm or PyPI artifacts published after the
commit dates, `rezakl/serverless-speech-to-text-ts`, `akshatgcodes/Sniplink`, `ivyroseruh1-eng/shipnest-cz`) and one B1 (claim
C: a GitHub-verified root replaced by an unsigned exact copy moved back 696 days). Precision 4/4 (exact 95% interval
39.8% to 100%). `shipnest-cz` inherited an upstream template that was already misdated, so a contradiction must never be
read as attributing the backdate to the repo owner. Most `UNSUPPORTED` repos were imports or mirrors of older upstream work
(GH Archive and release tags confirm the upstream dates). Declined: a proposed proof for commits dated before Git existed
(one generator reuses an empty root dated 2000-01-01), because CVS/SVN conversions honestly carry pre-2005 dates into Git
objects. Evidence: `codex_probe/round26/REPORT.md` (local).
