# Backdated-repo scanner

Git commit dates are written by whoever makes the commit, so any date can be faked. This scanner checks a GitHub repo's commit dates against clocks the committer does not control: GitHub's own server logs (`/activity` pushes, force-pushes, branch creation), GitHub-made signatures, pull request and release records, package registries (PyPI, npm, crates.io, Go proxy), Software Heritage archive visits, and dates that are fixed by the content itself (file formats, syntax, dependency versions, citations).

## Verdicts

- **`CONTRADICTED`**: an outside record proves at least one commit's claimed date false. Each proof line says what it disproves: `[A: the work]`, `[B: the commit object]` or `[C: the history GitHub served]`, and the result's `proof_summary` names the strongest. Every rule that can produce this verdict is listed in `PROOF_RULES.md`, with the clock it trusts and the honest look-alikes it must not fire on.
- **`UNSUPPORTED`**: commits claim dates older than any outside record. **This is not an accusation.** Imported projects and copied history look exactly the same.
- **`CONSISTENT, NOT CONFIRMED`**: nothing contradicts the dates, and nothing confirms them either.
- **`CORROBORATED`**: outside records confirm the claimed dates.

## Status (2026-12-11)

- `scan.py` sha256 prefix `c66296bd9602`.
- `test_scan.py`: 136 tests (128 offline, 8 live). All 136 pass.
  - The offline suite (`python test_scan.py --unit-only`) also runs every script in `claude_probe/` and requires each one to exit 0.
  - The 8 live tests scan the author's specimen and lab repos, which are private, so the live tests pass only with the author's token.
- Measured on 118 public repos chosen to be hard for it (Codex rounds 10 to 13, replayed through round 25): 0 false accusations (0 of 40 on a uniform random control, 0 to 8.81% at 95%).
- Confirmed catches in the wild: `dev-sas002/cedx-agent` and `remotecraftr/TradeGPT` (2026 repos whose 2020-2023 commits pin packages and images released years later; adjudicated in Codex round 24).
- Where backdating lives (Codex round 26): a uniform random sample of 25 public repos created 2026-09 to 2026-11 whose history claims to be at least a year older. 4 were `CONTRADICTED` and all 4 were confirmed by outside evidence (precision 4/4, 95% interval 40% to 100%); the other 21 were `UNSUPPORTED`, mostly honest imports and mirrors of older upstream work. Population recall is not measured.
- **A contradiction is about the dated snapshot, not about who made it.** Templates and copied projects carry their dates along: `shipnest-cz` inherited a template that was already misdated upstream, seven months before it was copied.
- Known open items are ranked under "Still open" in `PROOF_RULES.md`. The main ones:
  - Renamed default branches: 17 of 28 honest renamed repos are still `UNSUPPORTED` (was 26), mostly old branches with very long logs or records that GitHub no longer serves.
  - **History rewrites (owner decision, 2026-12-11):** a rewrite is proof only when an exact copy (same tree and same message) moved its author date back, or moved its committer date to more than a day before its own author date. A match on content alone (B1-BLOB, B1-NORM, deep and dangling matches) is a note that withholds `CORROBORATED`, never proof: a replaced history only shows when content was pushed, so restoring older, never-pushed history or copied files looks the same. Undoing a rebase (committer dates restored, author dates unchanged) is a note too.
  - **Metadata and text rules (owner decision after Codex round 22):** a GitHub no-reply address on pre-2017 commits (C1) and a license year (C14) are notes that withhold `CORROBORATED`, because privacy email rewrites and license edits across history are honest; CI runner labels (C19) are notes, since a self-hosted runner can carry any name. Signature floors (C7, C18) use the first public Git patches, and bot cutoffs (C6) GitHub's account creation times.
  - Remaining honest look-alike for the exact-copy proof: restoring never-pushed originals after a rewrite that reset **author** dates. Rare, and documented in `PROOF_RULES.md`.
  - Without git, the content notes rest on a REST fallback that compares at most 12 files (`open_probe/n6_shape_variant.py`, `open_probe/n6_decoy_variant.py`).
  - Content checks read a budget of distinct files per tree (24 manifests, 12 workflows, 20 Python, 32 text), chosen with a per-run secret key so decoys cannot be placed ahead of real evidence. Many distinct decoys in the same family still dilute coverage; the scan reports `read N of M` with the key to reproduce the run (`BDSCAN_SAMPLE_KEY`).

## Layout

- `scan.py`: the scanner. Fork provenance (ancestry, not the fork date), oldest-first cursor-paginated `/activity`, a full default-branch arrival check over the commit graph (one treeless `git fetch`, with a REST fallback), dangling-commit and rewrite pairing, GraphQL-verified `web-flow` signatures, content epochs (`C1` to `C19`), signing-key upload audit, PR survival, and Software Heritage sightings bound to the current repo.
- `test_scan.py`: offline unit and replay tests plus live regression tests.
- `PROOF_RULES.md`: ledger of every rule that can produce `CONTRADICTED`, the recurring bug patterns behind past false accusations and evasions, and the ranked open items.
- `BYPASS_ANALYSIS.md`: adversarial bypasses (`N1` to `N18`), how each was tested, and its current status.
- `DETECTION_LIMITS.md`: chronology of the outside clocks and what can and cannot be proven for each era.
- `CODEX_REVIEW.md`: twenty-six rounds of independent review by a Codex agent, with supervisor notes. Its evidence links into `codex_probe/` and the `C:/Users/...` paths point to raw data that is kept local and not published (API dumps about third-party repos and about 1.2 GB of git mirrors).
- `FORK_PROVENANCE.md`: the fork false-positive class and its fix.
- `claude_probe/`: runnable attack and false-accusation reproductions. Each exits 0 when the scanner handles its case.
- `open_probe/`: known evasions still open; each exits 1 until fixed (not run by the suite).
- `controls/`: false-positive experiments on random public repos, with raw results (900 force-pushes on 15 large repos; 261 force-pushes across 2,097 random repos; weak-signal base rates on 297 random repos).
- `fixture_snapshot.json`: read-only snapshot of the six lab fixture repos (metadata, `/activity`, commit headers).
- `run_bypass_lab.py`, `run_novel_lab*.py` and the `*_results.json` files: adversarial lab harnesses and their baseline results.
- `schemas/`: GitHub GraphQL and REST descriptions used to list every record that pairs a commit hash with a server time.
- `specimen/`: the scripts used to re-date the known-positive specimen.

## Running

The scanner makes read-only GitHub API calls, plus optional registry and Software Heritage lookups. The arrival check needs `git` on `PATH`.

```
GH_TOKEN=$(gh auth token) python scan.py owner/repo [owner/repo ...]
GH_TOKEN=$(gh auth token) python scan.py --json --no-external owner/repo
GH_TOKEN=$(gh auth token) python scan.py --clone owner/repo
python test_scan.py --unit-only
GH_TOKEN=$(gh auth token) python test_scan.py
```

A full live suite costs about 770 API requests, out of GitHub's 5,000 per hour per account.

## Limits

- A clean-room forgery cannot be proven `CONTRADICTED` and stays `UNSUPPORTED`. That means era-accurate code with no modern dependencies, pushed once to a brand-new repo. It is indistinguishable from a genuine offline import.
- GitHub `/activity` only exists from 2023-03-07 onward and does not log tag pushes.
- Fork provenance stops at the immediate parent. The compare call caps at 250 commits, so a fork with more than 250 commits of its own is reported as not checked rather than trusted.
- Without `--clone`, content checks see a sample of commits on the default branch and up to 10 extra branches.
- The false-accusation rate is bounded, not established: 0 of 20 random repos (0 to 16.1% at 95% confidence).

## License

MIT. See `LICENSE`. The files in `schemas/` are copies of GitHub's published API descriptions and remain under GitHub's own terms.
