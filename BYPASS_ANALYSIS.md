# Adversarial Bypass Analysis & Live Lab Results (Phases 1 & 2)

Empirical red-team evaluation of `scan.py` (both original prototype and hardened v2) and GitHub's internal APIs conducted on **2026-12-09** using disposable private repositories, GPG keys, and SSH signing keys under `cabibbz`.

Raw machine outputs are preserved in:
- `bypass_lab_results.json` (Phase 1: 10 evasions against original prototype `scan.py`)
- `novel_bypass_results.json` (Phase 2: 12 novel GitHub-internal & second-order evasions against hardened `scan.py`)

---

## Part 1: Phase 1 Bypasses (Original Prototype -> Now Fixed in `scan.py`)

All 8 live-tested bypasses defeated the original prototype `scan.py` (`100%` miss rate) and were verified fixed in `test_scan.py` (originally 16 tests, expanded to 19 with `ForkLogicTests` in `FORK_PROVENANCE.md`, and now **27 tests** including Phase 2 hardening: 19 offline + 8 live; `0 / 28` false positives across controls):

| # | Bypass Technique | Pre-Hardening Result | Post-Hardening Result (`test_scan.py`) | Fix Implemented |
|---|---|---|---|---|
| **1** | **Same-ref branch-swap** (push `clean_main`, switch default, delete `main`, recreate `main`, 0 `force_push`) | `UNSUPPORTED` (0 proofs) | **`CONTRADICTED` (`B2`)** + `B7` note | Pair `branch_deletion.before` with subsequent `branch_creation.after` on same ref (`old` tip still served `200 OK`). |
| **2** | **Author-date-only backdating** (`--date=2018-05-01`, committer date left at 2026) | `CONSISTENT, NOT CONFIRMED` (0 proofs) | **`CONTRADICTED` (`B1-AUTH`)** | Pair `author.date` alongside `committer.date` in `B1`/`B2` (verified `0/1,161` FP across `fp_forcepush` + `fp_small`). |
| **3** | **Tree + message perturbation + 1 fresh tip commit** (`.gitkeep`, trailing `.`, fresh README commit) | `UNSUPPORTED` (0 proofs, 0 notes) | **`CONTRADICTED` (`B1-BLOB`)** | Blob-set overlap (`(path, sha)`) restricted strictly to orphan rewrites (`compare` 404 + `committer.date` shift >30d) + check all newly introduced commits, not just tip. |
| **4** | **Scratch-branch force-push flood** (26 force-pushes on throwaway `noise` branch) | `UNSUPPORTED` (guilty push evicted past cap 25) | **`CONTRADICTED` (`B1 main`)** | Query `/activity?activity_type=force_push&ref=<default_branch>` first and merge ahead of global list. |
| **5** | **29-day backdate + GraphQL `createCommitOnBranch`** (web-flow signed commit today) | **`CORROBORATED` (CRITICAL FALSE NEGATIVE!)** | **`CONSISTENT, NOT CONFIRMED`** | Require `claimed_first >= repo.created_at - 1d` and no stale arrival before issuing `CORROBORATED`. |
| **6** | **Middle-of-history injection** (211 commits; blatant 2015 `C1`+`C6` at #106, missed due to short last-page bug) | `CONSISTENT, NOT CONFIRMED` (sampled only 111 commits) | **`CONTRADICTED` (`C1`, `C6`)** (sampled all 211) | Fetch `page = pages - 1` when `last_page < 100`; added `--clone` treeless bare clone for 100% commit-header coverage. |
| **7** | **`PAIR_DEPTH=30` overflow** (bury exact twin 32 commits below tip) | `UNSUPPORTED` (0 proofs) | **`CONTRADICTED` (`B1`)** | Increased `PAIR_DEPTH` from `30` to `100` (same 1 API call per tip). |
| **8** | **Non-default branch backdating** (`old_branch` with 2012 `C1` violation) | Unseen (`scan.py` checked default branch only) | **`CONTRADICTED` (`C1 [old_branch]`)** | Sample up to 10 extra branches from `/branches` (or all refs under `--clone`). |
| **9** | **Dormant pre-2023 repo hijack** (push 2017 commits into untouched 2017 repo via `push`/`branch_creation`) | `CONSISTENT, NOT CONFIRMED` | **`UNSUPPORTED` (`B7`)** | Inspect `push`/`branch_creation` arrival lag (`timestamp - committer.date > 30d`). |
| **10** | **Tag backdating** (`git tag -a` dated 2018) | Invisible in `/activity` (`0` tag events logged) | Documented blind spot; use GitHub Releases (`created_at`/`published_at` proven immutable in Lab N15a). | GitHub `/activity` never logs tag pushes. |
| **Correction, 2026-12-09** | Release dating | Release 194747286 returned `created_at` on 2024-11-27 and `published_at` on 2025-01-14. | Use the latter to date publication. The former cannot date when users could obtain the release. | [Captured response](codex_probe/round7/positive_controls.json) · [Release](https://github.com/git-for-windows/git/releases/tag/v2.45.2.windows.2) |

---

## Part 2: Phase 2 Novel Bypasses (Tested Live Against HARDENED `scan.py`)

Going deeper with full token permissions (`delete_repo`, `admin:gpg_key`, `admin:ssh_signing_key`) uncovered **7 second-order evasions and GitHub-internal quirks** that STILL bypass or degrade the hardened `scan.py`:

### N1 / N1b / N11: Stolen GitHub `web-flow` Cryptographic Anchor Transplant (NOVEL — HIGH SEVERITY)
**Hypothesis:** GitHub's `web-flow` GPG signature signs the raw commit object (`tree`, `parent`, `author`, `committer`, `message`). It does **not** bind the commit to a repository name or repository ID! What happens if an attacker clones a real commit signed by GitHub `web-flow` from an unrelated public repo, grafts their own fake backdated commits on top of it, and pushes it to a brand-new 2026 repo?

**Live Lab Results:**
1. **Pre-2024 key (`4AEE18F83AFDEB23`, expired `2024-01-16`) — Lab N1:**
   - Transplanted `iShowLeo/Csharp-lessons` root commit `833dfe7061` (`2018-03-14`) into a brand-new 2026 repo.
   - GitHub re-verified it on push and returned **`verified=False, reason=expired_key`**!
   - *Implication:* Attackers **cannot** transplant pre-`2024-01-16` `web-flow` commits and keep `verified=True` in a brand-new repo because GitHub's original `web-flow` key expired on `2024-01-16`.
2. **Active key (`B5690EEEBB952194`, `2024-01-16+`) — Lab N1b & N11:**
   - Transplanted `Jugnu000/worldwide2-` root commit `6538d73289` (`2024-05-22`, signed by `web-flow` active key) into a brand-new 2026 repo (`bd-n11-poison-anchor`), stacked a fake `2024-05-23` commit AND 1 fresh `2026-12-09` tip commit on top.
   - GitHub marked the stolen commit **`verified=True, reason=valid`** inside our brand-new 2026 repo!
   - **What happened to hardened `scan.py` (Lab N11):**
     - `B7` checked only the tip commit (`2026-12-09`) -> **BYPASSED** (0 days lag!).
     - `first_sighting = min(repo_created=2026-12-09, anchors[0]=2024-05-22)` -> **POISONED to `2024-05-22`!**
     - Because `first_sighting` became `2024-05-22`, `gap = (first_sighting - claimed_first) = 0 days` -> **downgraded verdict from `UNSUPPORTED` to `CONSISTENT, NOT CONFIRMED`!** (Bypass 5's `repo_gap <= 1` guard saved it from becoming `CORROBORATED`, but the attacker still successfully forged an authentic GitHub-signed 2024 anchor inside a 2026 repo!)
   - **Verified Countermeasure (Lab N12):**
     - Calling `GET /search/commits?q=hash:6538d73289d38eb8835c7bd9d5bcc0a4ec26c631` immediately returned `total_count=1, repos=['Jugnu000/worldwide2-']` (the real donor repo!).
     - **Two-part fix:** (a) Never let a `web-flow` commit dated *earlier* than `repo.created_at - 1d` pull `first_sighting` backward unless `repo.fork == True` and it belongs to the fork parent; instead treat a `web-flow` commit predating `repo.created_at` in a non-fork repo as a **copied/transplanted commit** (and verify origin via `/search/commits?q=hash:<sha>`). (b) In `B7`, walk *all* commits introduced by `branch_creation` (not just the tip!), so padding 1 fresh commit on top does not hide a 2-year-old payload.

---

### N2d & N10: Forged 2017 GPG & SSH `Verified` Badges on GitHub (NOVEL — HIGH SEVERITY)
**Hypothesis:** Does GitHub validate PGP key creation time or key upload time against commit dates before granting a green **`Verified`** badge?

**Live Lab Results:**
1. **Forged 2017 GPG commit (Lab N2d):**
   - Generated a fresh RSA-2048 key using `gpg --batch --faked-system-time 20170101T120000 --gen-key`.
   - Signed a raw LF commit dated `2017-01-01T12:05:00Z` with `--faked-system-time 20170101T120500`.
   - Uploaded the public key to `cabibbz` on `2026-12-09` (`POST /user/gpg_keys`) and pushed the commit.
   - **Result:** GitHub returned **`verified=True, reason=valid`** on a forged `2017-01-01` commit! (Note: Windows CRLF inside the payload caused `reason=invalid` in N2c; proper LF produced `verified=True, reason=valid` in N2d.)
   - **Countermeasure:** Public `GET /users/<login>/gpg_keys` exposes **`created_at = 2026-12-09T16:17:27-05:00`** (GitHub's server-recorded upload time, immutable!). Comparing the commit date (`2017-01-01`) + OpenPGP key packet creation time (`2017-01-01`) against `api.created_at` (`2026-12-09`) exposes that the key wasn't uploaded to GitHub until 9.9 years later (weak/medium signal if key was legitimately used offline before upload, **hard contradiction** if paired with account creation or upload-date anomalies). Crucially: **NEVER treat user GPG `verified=True` as a time anchor!**
2. **Forged 2017 SSH-signed commit (Lab N10):**
   - Generated a fresh `ed25519` SSH key today, uploaded via `POST /user/ssh_signing_keys`, signed a `2017-01-01` commit with `gpg.format=ssh`.
   - **Result:** GitHub returned **`verified=True, reason=valid`** on a 2017 SSH-signed commit — even though **Git did not support SSH commit signing until Git 2.34 on `2021-11-15`**!
   - **Hardened `scan.py` result:** Immediately caught it as **`CONTRADICTED`** via `C7` (`dated 2017-01-01 carries an SSH commit signature (Git 2.34 added SSH signing 2021-11-15)`).

---

### N3: Cross-Ref Branch-Swap Bypass (DEFEATS HARDENED `scan.py` `B2`!)
**Technique:** Instead of deleting `main` and recreating `main` (Bypass 1), the attacker pushes backdated orphan branch `trunk`, switches `default_branch` to `trunk`, deletes `main`, and **never recreates `main`**.

**Live Result against Hardened `scan.py`:**
- Verdict dropped from `CONTRADICTED` -> **`UNSUPPORTED`** (`branch_swaps_checked: 0`, 0 proofs; only `B7` stale-arrival note fired).
- **Root Cause:** `scan.py` only pairs `branch_deletion` with `branch_creation` on the **same `ref` string** (`cres_by_ref.get(d["ref"])`).
- **Countermeasure:** Pair **every** `branch_deletion.before` across *all* refs against **every** active branch tip (especially `default_branch` `HEAD`) and every `branch_creation.after`! The deleted `main` tip is still served `200 OK` by `/git/commits/{sha}` and matches `trunk` with identical tree & message.

---

### N4: Two-Step Empty-Commit Force-Push Laundering (DEFEATS HARDENED `scan.py` `B1` & `B1-BLOB`!)
**Technique:**
1. Force-push an unrelated empty orphan commit (`blank`, dated today) over `main`.
2. Force-push the backdated `2018` history (exact same files and messages as original `main`!) + 1 fresh tip commit over `blank`.

**Live Result against Hardened `scan.py`:**
- Verdict dropped from `CONTRADICTED` -> **`UNSUPPORTED`** (0 proofs! Only a `B6` note fired).
- **Root Cause:** `scan.py` pairs each force-push **strictly locally** (`a["before"]` vs `a["after"]`).
  - Push #1 pairs `real_2026` -> `blank_2026` (no match, not stale).
  - Push #2 pairs `blank_2026` -> `real_2018 + fresh_tip` (empty tree has 0 blobs, so `B1` and `B1-BLOB` find nothing!).
- **Countermeasure (Architectural Upgrade — Global Dangling-Commit Index):**
  - Instead of pairing `before[i]` only with `after[i]`, collect the **set of ALL historical `before` commits** across all `force_push` and `branch_deletion` events in `/activity` (say `OLD_POOL`), and compare `OLD_POOL` globally against the **current live branch tips** (`NEW_POOL`)!
  - One global `OLD_POOL` vs `NEW_POOL` pass simultaneously kills **N3 (cross-ref branch-swap)** AND **N4 (arbitrary K-step laundering through empty/dummy commits)** with the exact same `0%` false-positive rate as `B1`!

---

### N5: Default-Branch 26-Force-Push Eviction (DEFEATS HARDENED `scan.py` `MAX_FORCE_PUSHES=25`!)
**Technique:** Perform the guilty backdating force-push on `main`, then stack **26** innocent force-pushes on `main` itself (amending a dummy tip commit).

**Live Result against Hardened `scan.py`:**
- Verdict dropped from `CONTRADICTED` -> **`UNSUPPORTED`** (`force_pushes_checked: 25`, guilty force-push #27 never inspected).
- **Root Cause:** Even with default-branch prioritization (`ref=main`), `scan.py` stops after `fps[:25]` and never follows `Link: rel="next"` cursor pagination.
- **Countermeasure:**
  1. Notice that in a 26-push flood amending a tip commit, **all 26 pushes share the same parent SHA** (or consecutive `after[i+1] == before[i]`). Chain-collapsing consecutive force-pushes (`A -> B -> C -> ... -> Z` collapses into a single super-transition `A -> Z`!) reduces 100 flood pushes to **1 single comparison** (`A` vs `Z`)!
  2. Paginate `/activity?activity_type=force_push&ref=<default_branch>&per_page=100` using the `after` cursor to walk the full chain back to `2023-03-07`, and collapse chained `before`/`after` transitions before fetching commit trees.

---

### N6: 1-Byte Per-File Blob-SHA Perturbation + Fresh Tip (DEFEATS `B1` & `B1-BLOB`!)
**Technique:** Append 1 trailing newline (`\n`) to every file (changing every single Git blob SHA!), tweak commit messages slightly, and add 1 fresh tip commit dated today.

**Live Result against Hardened `scan.py`:**
- Verdict dropped from `CONTRADICTED` -> **`UNSUPPORTED`** (0 proofs; only `B6` note fired).
- **Root Cause:** Both `tree.sha` (`B1`) and `blob.sha` (`B1-BLOB`) are cryptographic hashes sensitive to 1 byte of whitespace.
- **Countermeasure:**
  - When an orphan rewrite (`compare` 404, no common ancestor) shifts commits backward by >30 days AND shares **identical file paths** (`path` Jaccard >= 0.8 on multi-file repos, or normalized whitespace-stripped content hash / simhash match on fetched blobs), flag a high-confidence `B1-NORM` contradiction (only when normalized content matches >=95% across multiple files and `committer.date` moved backward >30d, keeping FP = 0).

---

### N7, N8, N15, N16: GitHub Platform Mechanics Probed Live

| Lab | Question Tested | Verified Empirical Answer | Scanner Implication |
|---|---|---|---|
| **N7** | Does flipping a repo `private -> public` wipe `/activity`? | **NO!** Unauthenticated `GET /repos/{o}/{r}/activity` immediately exposed all `2/2` pre-public private entries, **including the private `force_push` with `before`/`after` SHAs!** | Huge defender advantage: an attacker who rewrites history while private and then publishes the repo is **still completely exposed** in public `/activity` (the only way to hide a private rewrite is pushing to a brand-new repo, which resets `repo.created_at`). |
| **N8** | Does `/activity` log pushes to custom refs (`refs/custom/foo`)? | **NO** (`refs/custom/foo` absent from `/activity`; only `refs/heads/*` appeared). | Just like tags, custom refs are invisible to `/activity`. |
| **N15a** | Can `POST /repos/{o}/{r}/releases` spoof `created_at` / `published_at`? | **NO** — GitHub silently overwrites both with server time (`2026-12-09`). | GitHub Releases are true server-clock anchors (unlike Git tags). |
| **N15c–e** | Does `POST /repos/{o}/{r}/git/commits` sign commits or enforce dates? | Accepts arbitrary 2016 dates; `verified=False` even when `author`/`committer` are omitted (`committer` defaults to user's ID noreply with server time, unsigned). | REST Git Data API cannot forge `web-flow` signatures. Only GraphQL `createCommitOnBranch`, web UI edits, `auto_init`, and PR regular/squash merges produce `web-flow` signatures. |
| **N15f & N16** | Does `PATCH /repos/{o}/{r}/git/refs/heads/main` with `force=True` bypass `/activity`? | **NO** — fast-forward update logs `activity_type: push`; non-fast-forward orphan update logs **`activity_type: force_push`** with full `before`/`after` SHAs! | API-level ref rewrites leave identical `/activity` forensic traces as `git push --force`. |
| **N13** | What non-lockfile Class C signals exist in `cabibbz/audiokyc`? | **arXiv IDs** (`2402.18085`, `2601.04227`, `2609.11404`, `arXiv:2610.22301`) + **third-party LICENSE copyright years** (`2021`, `2022`) + **raw TZ offset via `Accept: application/vnd.github.patch`** (`-0500`, whereas REST JSON/GraphQL strip offsets to `Z`). | Even if an attacker deleted `requirements.lock.txt` AND pushed to a brand-new repo, arXiv IDs + LICENSE copyright years still prove `audiokyc` could not exist before **October 2026**! |

---

## Part 3: Phase 2 Hardening Implemented & Verified (`test_scan.py`)

All five Phase 2 roadmap items + the newest-N truncation fixes are now implemented in `scan.py` (preserving the fork provenance fix and `B9` foreign `web-flow` filter documented in `FORK_PROVENANCE.md` — never touch `FORK_PROVENANCE.md`):

1. **Global Dangling-Commit Pool (`B3` / `B3-AUTH` / `B3-NORM`) + Cursor-Paginated `/activity` + Oldest-First Truncation Fixes:**
   - Default-branch `force_push` and `push` queries now use `direction=asc` with cursor pagination (`Link: rel="next"`, up to `MAX_ACTIVITY_PAGES=5`) so subsequent floods cannot evict the earliest guilty event (fixes N5 and the 5-push B7 eviction bug).
   - Long floods (`> MAX_FORCE_PUSHES` on default branch, `>5` on non-default refs) are chain-collapsed (`A->B->C->Z` -> `A->Z`) while normal repos keep individual transitions intact.
   - Accurate `no_data` reporting counts skipped entries by branch (default vs other refs) and flags when `/activity` hits `MAX_ACTIVITY_PAGES`.
   - `scan_dangling_pool` matches ALL historical replaced/deleted `before` SHAs (cross-ref deletions, raw default-branch `before`s, overflow force-pushes) against current live commits — closing **N3 (cross-ref branch-swap)**, **N4 (K-step empty-commit laundering)**, and **N5 (default-branch flood)**.
2. **Whitespace-Normalized Orphan Blob Matching (`B1-NORM` / `B3-NORM`, closes N6):**
   - When `compare(new...old)` returns `404` (orphan rewrite) and raw blob SHAs miss due to whitespace/1-byte edits, `_normalized_blob_overlap` hashes whitespace-stripped file contents across shared paths (strictly when `committer.date` shifted backward >30d and >=50% of old paths match).
3. **Stolen `web-flow` Anchor Guard (`B9`, already in `scan.py`) + Full `branch_creation` Walk (`B7`, closes N11):**
   - `anchors` filters out `web-flow` commits predating `pre_repo_floor - 1d` (with fork exemption via `FORK_PROVENANCE.md`) and emits a `B9` note.
   - `B7` now inspects the oldest default-branch `branch_creation` / `push` arrivals and walks up to 100 commits delivered by `branch_creation` (not just the tip) so 1 fresh tip commit cannot mask a backdated payload (suppressed on verified honest forks so upstream history does not false-trigger `B7`).
4. **User Signing Key Upload-Date Audit (`C16`, mitigates N2d):**
   - `audit_user_signing_keys` cross-checks verified non-GitHub GPG/SSH commits against `/users/<login>/gpg_keys` and `/ssh_signing_keys` immutable `created_at` upload dates and emits an informational `C16` note when the key was uploaded >30 days after the claimed commit date.
5. **Self-Dating Text Artifact Scanners (`C12`–`C15`, zero external calls):**
   - `C12`: `arXiv` IDs (`arXiv:YYMM.NNNNN` / `arxiv.org/abs|pdf/YYMM.NNNNN`, month-level precision).
   - `C13`: `CVE-YYYY-NNNN+` (excluding placeholder IDs like `1234`/`0000`/`9999`, 60-day pre-year reservation buffer).
   - `C14`: `LICENSE` / `NOTICE` / `COPYING` copyright years.
   - `C15`: `Dockerfile` official base-image tag epochs (`python:3.8`–`3.13`, `ubuntu:18.04`–`24.04`, `node:14`–`22`, `debian`, `alpine`, `golang`, `rust`; skipping pre-release tags with 180-day early-image buffer).

### Test Suite Count & Status (`test_scan.py`, verified on `scan.py` sha256 `80c99ab5b6da`)
- **37 total tests (`Ran 37 tests in 250.8s — OK` under `cabibbz`, 858 GitHub requests):** 29 offline tests (`UnitTests` [16], `ForkLogicTests` [3], `Phase2HardeningTests` [10]) + 8 live regression/control tests (`LiveRegressionTests`).
- **Step 1 — Rewrite-Direction Hole Closed (`80c99ab5b6da`):**
  - Removed all four committer-date rewrite-direction exemptions (`nc_seen < oc_cd - DAY`, etc.) that `claude_probe/attack_future_dated_original.py` bypassed on `50bf824887be`.
  - `_build_earliest_seen()` now records **arrivals only** (`after` of `push`, `branch_creation`, `force_push`, `pr_merge`, `merge_queue_merge`), never `before` of a deletion; `_build_earliest_present()` separately tracks earliest presence (`after` or `before`) strictly for **C17**.
  - `_rewrite_direction()` grants an exemption ONLY when GitHub's arrival clock proves `new` arrived before `old`; when arrival order is missing, it emits a `B1-DIR` / `B3-DIR` note (`rewrite, direction unknown`) instead of silently skipping.
  - **C17** flags any commit (live or dangling) claiming a committer date >1 day after GitHub already held it (or >1 day in the future). Verified on `claude_probe/attack_future_dated_original.py` (`future-dated original (2031) -> CONTRADICTED`) while all 6 `codex_probe` negative replays (`delete_release`, `restore_main`, `only_license_and_unavailable_compare`, `signed_once`, `same_signed_sha_again`, `test_literals`) stay clean (`0` false `CONTRADICTED`).
- **Step 2 — Expansion Round Additions (`80c99ab5b6da`, each with must-fire & must-not-fire tests):**
  - **C18** (`parse_pgp_sig_ctime`): parses OpenPGP v4 signature packet creation time (hashed subpacket type 2) to catch commits backdated with `git commit -S` without `--faked-system-time` (`pgp_ctime - cd > 2d`) and PGP signatures before Git 1.7.9 (`2012-01-27`).
  - **C19** (`check_workflow_epochs`) + expanded lockfile/config epochs (`Cargo.toml` Rust editions `2018`/`2021`/`2024`, `pnpm-lock.yaml` v6/v9, `poetry.lock` v2): catches `.github/workflows/*.yml` official action tags (`actions/checkout@v3/v4`, `setup-python@v4/v5`, `setup-node@v4`, `upload-artifact@v4`, `astral-sh/setup-uv`) and runners (`ubuntu-22.04`/`24.04`, `macos-14`/`15`) with zero external calls.
  - **B7 fast-forward fresh-tip padding bypass closed:** `push` arrival checks now walk `compare(before...after)` commits (not just the tip) so padding 1 fresh commit on top of a backdated fast-forward push into a dormant repo cannot evade B7.
  - **Monorepo workspace FP class closed:** `parse_pinned_deps` now skips `package-lock.json` local workspace entries/symlinks (`link: true`, non-`node_modules/` keys, non-HTTP `resolved`) and `uv.lock` local editable/virtual workspace packages (`source = { editable = ... }`), mirroring the `Cargo.lock` fix from Codex #3.
- **Codex false-positive fixes applied (all verified on `80c99ab5b6da`):** C11 Python AST demoted to notes with PEP-draft dates (no `BitOr` false hits); C7 SSH checks `committer.date` not `author.date`; Cargo.lock requires explicit crates.io `source` & Go proxy `.info.Time` disabled as upload clock; GraphQL `wasSignedByGitHub` verifies GitHub-signed anchors (not caller-spoofable display name `GitHub`); arrival-only `earliest_seen` prevents false `B1`/`B3`/`B7` on backport deletions, SHA restores, and repeated deliveries; boilerplate `LICENSE`/etc. excluded and `compare_ancestry()` distinguishes confirmed `404` (`orphan`) from unavailable (`unknown`); GitHub Releases use `published_at` (not tagger-copied `created_at`); SWH requires `status=full` + non-null `snapshot`; `sample_is_whole_history` fixed for exact 300-commit repos; C13 CVE demoted to lead & excluded from test paths, C14 restricted to actual license files.
- Note: see `FORK_PROVENANCE.md` for the fork false-positive class and `CODEX_REVIEW.md` for the independent Codex audit.

---

## Lab Cleanup Status

- **Phase 2 disposable repos & keys (N1–N16):** All 11 temporary repos, 3 temporary GPG keys, and 1 temporary SSH signing key were **deleted automatically** (`HTTP 204`) using the expanded token.
- **Phase 1 regression fixture repos (6 private repos under `cabibbz`):** Kept intentionally so `test_scan.py` (all 16 tests) continues to pass live against them:
  - `cabibbz/backdate-scanner-lab-20261209`
  - `cabibbz/backdate-lab-b2-author-only`
  - `cabibbz/backdate-lab-b3-perturb`
  - `cabibbz/backdate-lab-b4-flood`
  - `cabibbz/backdate-lab-b5-anchor-and-tags`
  - `cabibbz/backdate-lab-b6-middle-blindspot`

## Part 4: Round 7 moves (Codex)

**December 9, 2026. Scanner `75e1c3988c8c`.** A public archive can accurately date a GitHub URL and still identify the wrong repository. Four unchanged public histories received a first sighting from a full Software Heritage visit that predated the current numeric repository ID. Removing that observation advanced the reported sighting by **72, 75, 350 and 1,186 days**. Three verdicts stayed `CONSISTENT, NOT CONFIRMED` and one stayed `CORROBORATED`. These are confirmed attribution errors. The evidence does not establish that a maintainer backdated work.

### Replayed publication claims

| Claim under examination | Regime | Current scanner result and independent check | Verdict classification | Cost to the forger |
|---|---|---|---|---|
| An April 2016 archive sighting belongs to today's `zhukovsd/online-minesweeper` | Historical publication at a reused name | A May 2016 public push identifies repo **46860432**, now `zhukovsd/endless-field`. The current repo is **61736944**, created June 22. The scanner reported **April 11** as its first sighting. With the predecessor observation excluded, it reported **June 22**. | Attribution missed. No verdict improvement demonstrated. | Unmeasured. The observed change occurred in a real project's history. |
| A May 2016 archive sighting belongs to today's `Evizero/Augmentor.jl` | Historical publication at a reused name | The archived push identifies **52719241**, now `Evizero/AugmentorDeprecated.jl`. The current repo is **90265009**. Its first sighting moved from **May 19, 2016** to **May 4, 2017** when scoped to the current repo. | Attribution missed. No verdict improvement demonstrated. | Unmeasured. |
| A 2016 archive date identifies the present repository reached via `dmacvicar/dmacvicar.github.io` | Historical name with a current redirect | Original **49058829** now resolves to `dmacvicar/dmacvicar.github.io.old`. Current **200977897** resolves to `dmacvicar/site.org`. Excluding the predecessor moved the first sighting from **May 8, 2016** to **August 7, 2019**. | Attribution missed. Both verdicts were `CORROBORATED`. | Unmeasured. |
| A June 2016 crawl dates the repository reached through `ch3k1/squidmagic` | Historical name with a current redirect | The public event identified **58250552**. The current redirect identifies **66354389** at `AWS-alchemy/squidmagic`. Its first sighting moved from **June 9** to **August 23, 2016**. | Attribution missed. Both verdicts were `CONSISTENT, NOT CONFIRMED`. | Unmeasured. |

Run `python -B codex_probe/round7/public_scan.py` for a network-free replay against the scanner. The stored responses are from ordinary reads of the public endpoints. The comparison uses the same evidence and removes just the historical-URL anchor whose identity failed. Commit data and API event shapes are unmodified. For the two redirected names the capture used the canonical GitHub endpoint established by the ID lookup and kept the historical name in the archive query. The fifth eligible name with an older visit, `fahimjaved/fahimjaved.github.io`, returned `EMPTY` in both passes. These public replays measure attribution errors. A synthetic history with known ground truth and a matched honest control would also be valid evidence of a verdict change. The public replays alone give no verdict classification for the proposed moves. [Replay](codex_probe/round7/public_scan.py) · [Results](codex_probe/round7/public_scans.json) · [Archived event and identity records](codex_probe/round7/identity.json)

**How often can names mislead?** The first 160 distinct repository names with a push in the May 13, 2016 12:00 UTC GH Archive file gave 112 matching IDs, eight different IDs, and 40 unavailable lookups. Among the 120 readable names, **8/120 (6.7%)** would attribute the old event to a different repository using the name alone. Three earlier IDs still resolved to a different location. Seven of the eight names had a full archived git snapshot before the current ID was created. This is a historical stress sample from one hour. The 72 random controls had **0/72** identity mismatches over their much shorter observation interval. Neither rate measures forgery. [Historical source](https://data.gharchive.org/2016-05-13-12.json.gz) · [All eight pairs](codex_probe/round7/HITS.md) · [Archive snapshots](codex_probe/round7/identity_visits.json)

### The two open leads

| Lead | Read-only control on this scanner | What the result establishes |
|---|---|---|
| Preserved copies on the blob and normalized paths | Replayed the actual March 16, 2026 force-push in `pbierkortte/co-repo-ci`. All **23/23** independent pair alignments agreed with the scanner's preserved set. For each, the only changed path was `LICENSE`. The exact, author, blob and normalized result lists were empty. | The legitimate license migration stays clean. All observed alignments have separate content evidence. This history contains no ground-truthed borrowed-date forgery, so sensitivity on that proposed move remains unmeasured. |
| Coverage of content files in a large tree | Traced the content reads scheduled by the current scanner on the **44/45** round-four public controls with both a cached HEAD and complete recursive tree. It requested **30/92** distinct eligible manifest objects, counting distinct SHAs separately per repo. All **62** omitted objects were in `rubin55/rusty-tricks`, with **6/68** requested. The same run requested **6/6** eligible workflow blobs. | Ordinary project structure suffices to produce incomplete content inspection. This was a read-coverage measurement. Path-only C8 predicates run on the tree listing, and no evidence shows an omitted file would have changed a verdict. |

Run `python -B codex_probe/round7/history_controls.py` to replay the public records from the round-four ledger, opened read-only. The file-coverage trace records requested blob IDs without inventing file contents. [Results and pinned SHAs](codex_probe/round7/history_controls.json) · [Independent per-change alignment](codex_probe/round4/rewrite_alignment.json)

**Untested verdict hypotheses.** We lack a ground-truthed case where an unrelated metadata match hides a redated change on the blob or normalized path, or where an omitted manifest contains the only decisive contradiction. We also lack a confirmed forged history whose final verdict improved solely through a prior occupant's archive sighting. Preserve these distinctions when citing the measurements above.

### Round 7b regression controls

Two offline checks passed on `75e1c3988c8c`. GH Archive push event **13082774121** in `jude-don/Python_Assignment` recorded a merge at **2020-08-01 15:36:51 UTC**. Given that observation, the scanner propagated an existed-by bound to both parents and assigned neither parent an exact arrival. This checks graph interpretation after a merge has been observed. B7's selection of arrivals in an old or fresh repository remains a separate, untested question. [Public event record](codex_probe/round4/archive_jude-don_Python_Assignment_2020-08-01-15.json) · [Executable checks](codex_probe/round7b/evidence_controls.py)

The second check passed a single Python file containing a later syntax feature through `check_content_epochs`. It returned a C11 note and an empty proof list. The comparison file produced neither. Consequently, omitting that Python finding alone cannot remove a `CONTRADICTED` verdict on this scanner. A manifest body subject to C8 needs a separate test. [Executable checks](codex_probe/round7b/evidence_controls.py)

### N17: Arrival-check padding on a dormant repo (supervisor-built, 2026-12-09) — DEGRADED

Built by Claude after Codex declined to build synthetic forgeries in round 7b. Scanner `75e1c3988c8c`.
Reproduction: `python -B codex_probe/round7b/arrival_padding.py` (offline, stubbed `api`, full `scan.scan()`; exits 1 while the move works).

| Case | Verdict | B7 stale-arrival note |
|---|---|---|
| Repo created 2016, empty until 2026; the merge carrying 2016-dated history is the first push | `UNSUPPORTED` | fires on the merge push |
| Same repo and bytes, five small fresh pushes first, then the same merge | **`CONSISTENT, NOT CONFIRMED`** | none |
| Fresh repo (created 2026), five padding pushes, same merge | `UNSUPPORTED` | none (the 30-day gap to `created_at` decides it) |

**Mechanism.** B7 inspects only the oldest `MAX_ARRIVALS_CHECK = 5` default-branch arrivals (`def_cres[:2] + def_pushes[:5]` in `scan`). The forger controls the order of their own pushes, so five fresh pushes put the import out of reach (bug pattern 2: a fixed cap on a list the forger writes, padded at the front). On a fresh repo the gap between the claimed date and `created_at` still gives `UNSUPPORTED`; on a dormant repo `created_at` is old, so nothing else objects.

**Cost to the forger.** A repo created years ago (their own, or one received by transfer) and six pushes. No signatures, no rewrites, nothing in the force-push log.

**Smallest fixes, and the honest workflows they must not break.**
1. *Dormant shell:* when the activity log records the default branch's own `branch_creation` after the repo's `created_at`, the repo held no default-branch commits before that moment, so `created_at` is not a sighting of them. Use the later time as the floor. Must not break: a default branch renamed after 2023-03-07 (verify what the log records for a rename before relying on this), and repos whose first push predates the log.
2. *The cap itself:* check every commit introduced on the default branch since logging began, for example with one compare from the first logged default-branch state to the current tip, instead of the first five arrivals. Must not break: honest merges of long-lived feature branches (their commits arrive with old dates; this already yields `UNSUPPORTED`, never an accusation) and the compare endpoint's own page limit (pattern 2 again if it truncates newest-first).

**N17 status (2026-12-09, round 8 + supervisor review, `b22bbb232191`): CAUGHT.** B7 now walks the full default-branch graph. Two follow-on moves found in review are also caught (`claude_probe/side_branch_and_rename_check.py`):
- *N17b, rooted side branch:* the backdated branch is rooted on the dormant repo's published root instead of being a new root, with commits dated years before that parent. Round 8's honest-feature-branch exemption let it through with no padding; now a side-branch commit dated more than a day before its published ancestors is never excused.
- *N17c, anchored creation:* the default branch is created as real history under one old merged PR plus a merged, independently rooted backdated branch. Round 8 exempted the whole creation; now only commits under the PR are treated as re-delivered.

### N18: Moved release tag as a re-delivery anchor (Codex round 9 lead, supervisor-built) — CAUGHT since `564ede070a61`

A default-branch creation whose history sits under a release published before it counts as re-delivered history. The scanner resolved the release's tag to its *current* commit but used the release's *original* publication time, and 112 of 117 recorded releases are mutable. A forger with a 2019 release creates the default branch as real history plus a merged, independently rooted backdated branch, then moves tag `v1` onto that merge: the 2019 publication vouched for the backdated commits (`CONSISTENT, NOT CONFIRMED` instead of `UNSUPPORTED`). Reproduction and controls: `claude_probe/moved_tag_check.py`. Fix: only releases GitHub marks `"immutable": true` can anchor; merged PRs still can, because GitHub fixes `merge_commit_sha` at merge time.

## Part 5: Hermes round (2026-12-10), status on `09e8232d6b8c`

Found by Hermes from the code, reproduced as offline probes, reviewed by Claude, priced on 118 real repos by Codex.

| ID | Move | Before | Status |
|---|---|---|---|
| E1 | Author date backdated, committer date fresh, pushed onto a dormant repo whose root GitHub signed | `CORROBORATED` | **Caught**: author lag over 30 days caps the verdict (`claude_probe/e1_author_committer_split_check.py`) |
| E4 | Old-dated side branch merged onto that dormant root | `CORROBORATED` | **Caught**: excused side-branch commits cap the verdict (`e4_dormant_side_branch_check.py`) |
| E3a | Backdated history delivered by a PR merge (`pr_merge`, `merge_queue_merge`) | `CORROBORATED` | **Caught**: B7 reads those deliveries (`e3a_pr_merge_arrival_check.py`) |
| E3b | Backdated history delivered by the force push itself | `CORROBORATED` | **Caught**: B7 reads default-ref force pushes; date-preserving copies only cap (`e3b_force_push_arrival_check.py`, `claude_filter_repo_rewrite_check.py`) |
| E3c | 30 early pushes fill the only push page read | `CORROBORATED` | **Caught**: 5 pages read, unread windows cap, including mid-timeline (`e3c_push_log_truncation_check.py`, `claude_e3c_midstream_check.py`) |
| R9 | Backdated push to `master` buried under 200 pushes, then renamed to `main` (attack on the first rename fix) | `CORROBORATED` | **Caught**: old ref read oldest-first (`claude_old_ref_padding_check.py`) |
| R7 | Commit message forging another commit's graph entry (attack on a fix) | `CONSISTENT` | **Caught**: graph stream carries digits and hex only (`claude_graph_injection_check.py`) |
| E2 | Modern code in a middle commit, bare root, fresh tip (content checks read only newest and oldest) | `UNSUPPORTED` instead of `CONTRADICTED` | **Caught** (Codex round 15): up to two interior snapshots checked at their own dates (`claude_probe/e2_middle_commit_content_check.py`) |
| E5 | Rewrite-pairing evasions: empty commit before the rewrite (a), `git mv` path shift (b), 100-commit tip padding (c), 16 scratch deletions evicting the dangling pool (d) | `UNSUPPORTED` instead of `CONTRADICTED` | a, c, d **caught as given** (Codex round 15, `claude_probe/e5_rewrite_pairing_bypasses_check.py`); b stays `UNSUPPORTED` by design (a uniform move with identical blobs also fits an honest restoration). Variants found in review, **caught in Codex round 16**: a cleanup commit that keeps one tiny file (`claude_probe/e5a_tiny_cleanup_variant.py`); a partial rewrite padded so the twin lands on a middle page (`claude_probe/e5c_middle_page_variant.py`). **Still open:** a whitespace-perturbed (not exact) twin padded past 100 commits (`open_probe/n6_deep_padding_variant.py`); the forger lands on `UNSUPPORTED` |
| E6 | Decoy files crowding the 6-manifest / 4-workflow / 20-artifact caps | `UNSUPPORTED` instead of `CONTRADICTED` | **Caught for earlier-sorting and duplicate decoys** (`claude_probe/decoy_cap_check.py`, Codex round 14): keyed random selection over distinct blobs; many distinct same-family decoys still dilute coverage, reported as `read N of M` |
