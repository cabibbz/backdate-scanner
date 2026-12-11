"""Backdated-repo scanner. Read-only GitHub API + public registry/archive checks.

For each repo it prints a verdict, the proof (if any), notes, and which checks had no data.
Verdicts: CONTRADICTED / UNSUPPORTED / CONSISTENT, NOT CONFIRMED / CORROBORATED. Never "genuine".

Usage:
  GH_TOKEN=... python scan.py [--json] [--no-external] [--clone] owner/repo [owner/repo ...]
"""
import argparse
import ast
import base64
import datetime as dt
import hashlib
import heapq
import http.client
import json
import itertools
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import ChainMap, defaultdict
from typing import NamedTuple
from contextlib import contextmanager
from graphlib import CycleError, TopologicalSorter
from concurrent.futures import ThreadPoolExecutor

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 can use the standard library parser's backport.
    try:
        import tomli as tomllib
    except ModuleNotFoundError:
        tomllib = None

TOKEN = os.environ.get("GH_TOKEN", "")
DAY = 86400

# ---- Verified epoch cliffs (see DETECTION_LIMITS.md) ----
NOREPLY_ID = re.compile(r"^\d+\+[^@]+@users\.noreply\.github\.com$", re.I)
NOREPLY_ID_START = dt.datetime(2017, 7, 18, tzinfo=dt.timezone.utc).timestamp()
BOTS = {
    # GitHub REST /users/{login}.created_at, in UTC.
    "dependabot[bot]": "2019-04-16T22:34:25Z",
    "github-actions[bot]": "2018-07-30T09:30:16Z",
    "dependabot-preview[bot]": "2017-04-21T12:03:36Z",
}
# Earliest public upstream signing patches located (UTC calendar dates). Allow a
# further day before midnight UTC for author preparation and timezone differences.
# https://github.com/git/git/pull/1041 (opened July 5, posted to the list July 6)
SSH_SIGNING_PATCH = "2021-07-05"
# https://public-inbox.org/git/7vaa9f3pk8.fsf@alter.siamese.dyndns.org/
PGP_SIGNING_PATCH = "2011-10-06"
ACTIVITY_LOG_START = dt.datetime(2023, 3, 7, tzinfo=dt.timezone.utc).timestamp()

# Format & lockfile birth epochs: (path_predicate, epoch_iso, label)
LOCKFILE_EPOCHS = [
    (lambda p: p == "uv.lock" or p.endswith("/uv.lock"), "2024-02-15", "uv.lock (uv first released 2024-02-15; lockfiles shipped before the Aug 20 announcement)"),
    (lambda p: p.startswith(".github/workflows/") and p.endswith((".yml", ".yaml")), "2019-07-11", "GitHub Actions YAML workflow"),
]

# Python AST syntax epochs (PEP release dates)
PY_SYNTAX_EPOCHS = [
    ("Py3.7 from __future__ import annotations", "2018-06-27"),
    ("Py3.8 walrus operator (:=", "2019-10-14"),
    ("Py3.10 match/case", "2021-10-04"),
    ("Py3.10 PEP604 X | Y type annotation", "2021-10-04"),
]

# Docker base image tag birth epochs (major official releases)
# Distro codename/LTS tags exist during the development series, long before the stable release
# (Codex round 3 #1: debian:bookworm-slim was on Docker Hub 2022-01-25). Dates are when that series opened.
DOCKER_BASE_EPOCHS = [
    (re.compile(r"^python:3\.13\b", re.I), "2024-10-07", "Docker python:3.13"),
    (re.compile(r"^python:3\.12\b", re.I), "2023-10-02", "Docker python:3.12"),
    (re.compile(r"^python:3\.11\b", re.I), "2022-10-24", "Docker python:3.11"),
    (re.compile(r"^python:3\.10\b", re.I), "2021-10-04", "Docker python:3.10"),
    (re.compile(r"^python:3\.9\b", re.I), "2020-10-05", "Docker python:3.9"),
    (re.compile(r"^python:3\.8\b", re.I), "2019-10-14", "Docker python:3.8"),
    (re.compile(r"^ubuntu:(?:24\.04|noble)\b", re.I), "2023-10-12", "Docker ubuntu:24.04 (devel series opened at 23.10)"),
    (re.compile(r"^ubuntu:(?:22\.04|jammy)\b", re.I), "2021-10-14", "Docker ubuntu:22.04 (devel series opened at 21.10)"),
    (re.compile(r"^ubuntu:(?:20\.04|focal)\b", re.I), "2019-10-17", "Docker ubuntu:20.04 (devel series opened at 19.10)"),
    (re.compile(r"^ubuntu:(?:18\.04|bionic)\b", re.I), "2017-10-19", "Docker ubuntu:18.04 (devel series opened at 17.10)"),
    (re.compile(r"^node:22\b", re.I), "2024-04-24", "Docker node:22"),
    (re.compile(r"^node:20\b", re.I), "2023-04-18", "Docker node:20"),
    (re.compile(r"^node:18\b", re.I), "2022-04-19", "Docker node:18"),
    (re.compile(r"^node:16\b", re.I), "2021-04-20", "Docker node:16"),
    (re.compile(r"^node:14\b", re.I), "2020-04-21", "Docker node:14"),
    (re.compile(r"^debian:(?:trixie|13)\b", re.I), "2023-06-10", "Docker debian:trixie (testing from bookworm release)"),
    (re.compile(r"^debian:(?:bookworm|12)\b", re.I), "2021-08-14", "Docker debian:bookworm (testing from bullseye release)"),
    (re.compile(r"^debian:(?:bullseye|11)\b", re.I), "2019-07-06", "Docker debian:bullseye (testing from buster release)"),
    (re.compile(r"^alpine:3\.20\b", re.I), "2024-05-22", "Docker alpine:3.20"),
    (re.compile(r"^alpine:3\.19\b", re.I), "2023-12-07", "Docker alpine:3.19"),
    (re.compile(r"^alpine:3\.18\b", re.I), "2023-05-09", "Docker alpine:3.18"),
    (re.compile(r"^golang:1\.23\b", re.I), "2024-08-13", "Docker golang:1.23"),
    (re.compile(r"^golang:1\.22\b", re.I), "2024-02-06", "Docker golang:1.22"),
    (re.compile(r"^golang:1\.21\b", re.I), "2023-08-08", "Docker golang:1.21"),
    (re.compile(r"^golang:1\.20\b", re.I), "2023-02-01", "Docker golang:1.20"),
    (re.compile(r"^rust:1\.80\b", re.I), "2024-07-25", "Docker rust:1.80"),
    (re.compile(r"^rust:1\.75\b", re.I), "2023-12-28", "Docker rust:1.75"),
    (re.compile(r"^rust:1\.70\b", re.I), "2023-06-01", "Docker rust:1.70"),
]

# Self-dating citation & artifact regexes (Roadmap #5)
# Require explicit arXiv prefix/URL to keep false positives at 0 on version strings/phone numbers
ARXIV_RE = re.compile(r"(?:arxiv\.org/(?:abs|pdf)/|arxiv\s*:\s*)(\d{2})(0[1-9]|1[0-2])\.\d{4,5}\b", re.I)
CVE_RE = re.compile(r"\bCVE-(20\d{2})-\d{4,}\b", re.I)
LICENSE_YEAR_RE = re.compile(r"(?:copyright|©)\s*(?:\(c\)\s*)?(?:(?:19|20)\d{2}\s*[-–,]\s*)*(20\d{2})\b", re.I)
DOCKER_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s@]+)", re.I | re.M)

MAX_FORCE_PUSHES = 25          # force-pushes examined per repo (oldest default-branch entries prioritized)
MAX_ACTIVITY_PAGES = 5         # cursor-pagination cap per /activity query (up to 500 events)
MAX_BRANCH_SWAPS = 15          # branch_deletion -> branch_creation pairs examined
MAX_DANGLING_TIPS = 15         # global OLD_POOL tips compared against live tips (closes N3, N4, N5)
EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
MAX_CLEANUP_SNAPSHOTS = 12
MAX_TWIN_MESSAGE_READS = 12
MAX_PAIR_REST_PAGES = 5
PAIR_DEPTH = 100               # commits walked back per tip (1 API call at per_page=100)
MAX_EXTRA_BRANCHES = 10        # non-default branches sampled
# Per-tree distinct blob budgets. Independent quotas protect the smaller classes.
CONTENT_LIMITS = {"manifests": 24, "workflows": 12, "python": 20, "text": 32}
# Secret per run so a forger cannot rank decoys ahead of real evidence; reported in `no_data` whenever it
# decided anything, and settable (64 hex chars) to reproduce a run exactly.
CONTENT_SAMPLE_KEY = (bytes.fromhex(os.environ["BDSCAN_SAMPLE_KEY"]) if re.fullmatch(r"[0-9a-fA-F]{64}", os.environ.get("BDSCAN_SAMPLE_KEY", ""))
                      else os.urandom(32))
MANIFEST_RE = re.compile(
    r"(^|/)(requirements[^/]*\.txt|package-lock\.json|cargo\.lock|cargo\.toml|pnpm-lock\.yaml|poetry\.lock|go\.mod|uv\.lock)$", re.I,
)

MAX_LATE_TREES = 8
MAX_LATE_REST_BLOBS = 32

MAX_PKG_LOOKUPS = 12           # max external registry lookups per repo
BLOB_OVERLAP_MIN_FILES = 1     # minimum shared (path, sha) blobs for perturbed twin check
BLOB_OVERLAP_RATIO = 0.5       # fraction of old tree blobs still present in shifted new commit
NORM_BLOB_MAX_FILES = 12       # max blobs fetched per orphan rewrite for whitespace-normalized check (N6)
NORM_BLOB_MAX_SIZE = 200_000   # max single blob size for normalized comparison
STALE_ARRIVAL_DAYS = 30        # flag non-force-push arrival >30d older than push timestamp


def _http_json(url, headers=None, timeout=20, return_headers=False):
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "repo-date-audit"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = json.load(r)
            return (body, r.headers) if return_headers else body
    except urllib.error.HTTPError as e:
        if "api.github.com" in url and e.headers.get("X-RateLimit-Remaining") == "0":
            raise SystemExit("rate limit exhausted")
        return (None, None) if return_headers else None
    except Exception:
        return (None, None) if return_headers else None


def api(path, headers=False, token=None):
    tok = TOKEN if token is None else token
    hdrs = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "repo-date-audit",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if tok:
        hdrs["Authorization"] = "Bearer " + tok
    return _http_json("https://api.github.com" + path, headers=hdrs, timeout=30, return_headers=headers)


def api_status(path, headers=False, token=None):
    """Like api(), but returns (status_code, body, hdrs) so callers can distinguish
    HTTP 404 (no common ancestor on /compare/) from network/rate-limit/5xx errors."""
    tok = TOKEN if token is None else token
    hdrs = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "repo-date-audit",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if tok:
        hdrs["Authorization"] = "Bearer " + tok
    req = urllib.request.Request("https://api.github.com" + path, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = json.load(r)
            return (r.status, body, r.headers) if headers else (r.status, body)
    except urllib.error.HTTPError as e:
        if e.headers.get("X-RateLimit-Remaining") == "0":
            raise SystemExit("rate limit exhausted")
        body = None
        if e.code == 404:
            try:
                body = json.loads(e.read(65536))
            except (ValueError, OSError):
                pass
        return (e.code, body, e.headers) if headers else (e.code, body)
    except Exception:
        return (None, None, None) if headers else (None, None)


def compare_ancestry(name, base_sha, head_sha):
    """Compare two commits via GitHub compare API.
    Returns one of: 'ahead', 'behind', 'identical', 'diverged', 'orphan' (confirmed 404),
    or 'unknown' (API unavailable/error/stub returning None).
    Closes Codex Finding #6: never treat an unavailable compare response as orphan_rewrite=True."""
    # Allow offline tests that monkeypatch scan.api to work seamlessly:
    # if scan.api is mocked (not the default function), defer to it and treat None as 'unknown'
    # unless it returns an explicit sentinel {'_orphan': True}.
    if api is not _default_api:
        res = api(f"/repos/{name}/compare/{base_sha}...{head_sha}")
        if isinstance(res, dict):
            if res.get("_orphan"):
                return "orphan"
            if "status" in res:
                return res["status"]
        return "unknown"
    code, body = api_status(f"/repos/{name}/compare/{base_sha}...{head_sha}")
    if code == 200 and isinstance(body, dict) and "status" in body:
        return body["status"]
    if code == 404 and isinstance(body, dict) and str(body.get("message", "")).lower().startswith("no common ancestor"):
        return "orphan"
    return "unknown"


_default_api = api
_github_api = api


def ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def day(t):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d")


def iso_ts(iso_day):
    return dt.datetime.fromisoformat(iso_day + "T00:00:00+00:00").timestamp()


def _verify_github_signed_graphql(name, candidate_shas):
    """Classify candidate OIDs individually, including partial resolver failures and the batch cap."""
    confirmed, rejected = set(), set()
    candidates = set(candidate_shas)
    owner, _, repo_name = name.partition("/")
    if not candidates or api is not _default_api or not TOKEN or not owner or not repo_name:
        return confirmed, rejected, candidates
    # Callers pass candidates OLDEST first: the earliest GitHub-signed commit is the one that anchors the
    # verdict, and checking only the newest 25 lost it (Codex round 3 #7, Qimiao6/C-yy). Batches of 25, up to 100.
    for start in range(0, min(len(candidate_shas), 100), 25):
        batch = candidate_shas[start:start + 25]
        aliases = "\n".join(
            f'c{i}: object(oid: "{sha}") {{ ... on Commit {{ oid signature {{ isValid wasSignedByGitHub }} }} }}'
            for i, sha in enumerate(batch)
        )
        query = f'query {{ repository(owner: "{owner}", name: "{repo_name}") {{\n{aliases}\n}} }}'
        req = urllib.request.Request(
            "https://api.github.com/graphql",
            data=json.dumps({"query": query}).encode("utf-8"),
            headers={
                "Authorization": "Bearer " + TOKEN,
                "Content-Type": "application/json",
                "User-Agent": "repo-date-audit",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                body = json.load(r)
            repo_data = (body.get("data") or {}).get("repository")
            if not isinstance(repo_data, dict):
                continue
            errors = [error.get("path") or [] for error in body.get("errors", [])]
            if any(len(path) < 2 for path in errors):
                continue
            failed = {path[1] for path in errors if path[0] == "repository"}
            for i, sha in enumerate(batch):
                alias = f"c{i}"
                val = repo_data.get(alias)
                if alias in failed or not isinstance(val, dict) or val.get("oid") != sha or "signature" not in val:
                    continue
                sig = val["signature"]
                if sig is None:
                    rejected.add(sha)
                elif isinstance(sig, dict):
                    valid, github = sig.get("isValid"), sig.get("wasSignedByGitHub")
                    if valid is True and github is True:
                        confirmed.add(sha)
                    elif valid is False or github is False:
                        rejected.add(sha)
        except (OSError, http.client.HTTPException, ValueError, TypeError, AttributeError):
            continue
    return confirmed, rejected, candidates - confirmed - rejected


def github_signed(c):
    v = c["commit"].get("verification") or {}
    return c["commit"]["committer"]["name"] == "GitHub" and bool(v.get("verified"))


def commit_dates(c):
    """Return (author_ts, committer_ts, earliest_ts)."""
    ad = ts(c["commit"]["author"]["date"])
    cd = ts(c["commit"]["committer"]["date"])
    return ad, cd, min(ad, cd)


# ---- External package registry release-date lookups ----

def _pypi_release_ts(pkg, ver):
    url = f"https://pypi.org/pypi/{urllib.parse.quote(pkg)}/{urllib.parse.quote(ver)}/json"
    d = _http_json(url, timeout=10)
    if not isinstance(d, dict):
        return None
    times = [u["upload_time_iso_8601"] for u in d.get("urls", []) if u.get("upload_time_iso_8601")]
    return min(ts(t) for t in times) if times else None


def _npm_release_ts(pkg, ver):
    url = f"https://registry.npmjs.org/{urllib.parse.quote(pkg, safe='@/')}"
    d = _http_json(url, timeout=10)
    if not isinstance(d, dict):
        return None
    t = (d.get("time") or {}).get(ver)
    return ts(t) if t else None


def _crates_release_ts(crate, ver):
    url = f"https://crates.io/api/v1/crates/{urllib.parse.quote(crate)}/{urllib.parse.quote(ver)}"
    d = _http_json(url, headers={"User-Agent": "repo-date-audit (github.com/cabibbz/backdate-scanner)"}, timeout=10)
    if not isinstance(d, dict):
        return None
    t = (d.get("version") or {}).get("created_at")
    return ts(t) if t else None


def _goproxy_release_ts(mod, ver):
    # Codex Finding #3: Go proxy's /@v/<ver>.info `Time` field is the upstream Git commit time
    # (per https://go.dev/ref/mod#goproxy-protocol), NOT an independent registry upload clock.
    # Do not treat it as an independent C10 upload timestamp.
    return None


def parse_pinned_deps(path, text):
    """Extract (ecosystem, name, version) tuples from pinned manifests/lockfiles."""
    base = os.path.basename(path).lower()
    deps = []
    if re.match(r"requirements.*\.txt$", base):
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            m = re.match(r"^([A-Za-z0-9_.\-]+)==([0-9][A-Za-z0-9_.\-+]*)", line)
            if m:
                deps.append(("pypi", m.group(1), m.group(2)))
    elif base == "package-lock.json":
        try:
            d = json.loads(text)
            pkgs = d.get("packages") or {}
            for k, v in pkgs.items():
                if not k or not isinstance(v, dict) or "version" not in v:
                    continue
                # Skip workspace symlinks / local packages (`link: true` or no `resolved` URL to registry)
                if v.get("link") is True:
                    continue
                if "resolved" in v and not str(v["resolved"]).startswith(("http://", "https://")):
                    continue
                if "node_modules/" not in k:
                    continue
                name = k.split("node_modules/")[-1]
                if name and re.match(r"^\d+\.\d+\.\d+", str(v["version"])):
                    deps.append(("npm", name, str(v["version"])))
            if not deps and isinstance(d.get("dependencies"), dict):
                for name, v in d["dependencies"].items():
                    if isinstance(v, dict) and re.match(r"^\d+\.\d+\.\d+", str(v.get("version", ""))):
                        if v.get("resolved") and not str(v["resolved"]).startswith(("http://", "https://")):
                            continue
                        deps.append(("npm", name, str(v["version"])))
        except Exception:
            pass
    elif base == "cargo.lock":
        # Codex Finding #3: Only query entries with an explicit crates.io registry `source`!
        # Local workspace packages (e.g. BurntSushi/ripgrep 0.1.0 before initial publish) have NO `source` field.
        cur_name = None
        cur_ver = None
        cur_src = None
        def _flush_cargo():
            if cur_name and cur_ver and cur_src and "crates.io-index" in cur_src:
                deps.append(("crates", cur_name, cur_ver))
        for line in text.splitlines():
            s = line.strip()
            if s == "[[package]]":
                _flush_cargo()
                cur_name = cur_ver = cur_src = None
            elif s.startswith("name = "):
                cur_name = s.split("=", 1)[1].strip().strip('"')
            elif s.startswith("version = "):
                ver = s.split("=", 1)[1].strip().strip('"')
                if re.match(r"^\d+\.\d+\.\d+", ver):
                    cur_ver = ver
            elif s.startswith("source = "):
                cur_src = s.split("=", 1)[1].strip().strip('"')
        _flush_cargo()
    elif base == "go.mod":
        for m in re.finditer(r"^\s*([a-z0-9.\-]+/[A-Za-z0-9_.\-/]+)\s+(v\d+\.\d+\.\d+(?:[+-][A-Za-z0-9_.\-]+)?)\b", text, re.M):
            deps.append(("go", m.group(1), m.group(2)))
    elif base == "uv.lock":
        # Only query PyPI-sourced packages (exclude local editable/workspace members with source = { editable/virtual = ... })
        cur_name = None
        cur_ver = None
        cur_src = None
        def _flush_uv():
            if cur_name and cur_ver and (cur_src is None or "registry" in cur_src):
                deps.append(("pypi", cur_name, cur_ver))
        for line in text.splitlines():
            s = line.strip()
            if s == "[[package]]":
                _flush_uv()
                cur_name = cur_ver = cur_src = None
            elif s.startswith("name = "):
                cur_name = s.split("=", 1)[1].strip().strip('"')
            elif s.startswith("version = "):
                ver = s.split("=", 1)[1].strip().strip('"')
                if re.match(r"^\d+\.\d+", ver):
                    cur_ver = ver
            elif s.startswith("source = "):
                cur_src = s.split("=", 1)[1].strip()
        _flush_uv()
    return deps


# GitHub Actions official action major-tag & runner release epochs (Expansion Round 2: C19)
# Uses conservative first-tag/announcement dates minus 30-day buffer to avoid pre-release FPs.
GH_ACTIONS_EPOCHS = [
    (re.compile(r"uses:\s*actions/checkout@v4\b", re.I), "2023-09-05", "actions/checkout@v4"),
    (re.compile(r"uses:\s*actions/checkout@v3\b", re.I), "2022-03-01", "actions/checkout@v3"),
    (re.compile(r"uses:\s*actions/setup-python@v5\b", re.I), "2023-12-07", "actions/setup-python@v5"),
    (re.compile(r"uses:\s*actions/setup-python@v4\b", re.I), "2022-06-14", "actions/setup-python@v4"),
    (re.compile(r"uses:\s*actions/setup-node@v4\b", re.I), "2023-10-18", "actions/setup-node@v4"),
    (re.compile(r"uses:\s*actions/upload-artifact@v4\b", re.I), "2023-12-14", "actions/upload-artifact@v4"),
    (re.compile(r"uses:\s*astral-sh/setup-uv@", re.I), "2024-08-01", "astral-sh/setup-uv"),
]
GH_RUNNER_EPOCHS = [
    (re.compile(r"runs-on:\s*['\"]?ubuntu-24\.04\b", re.I), "2024-04-25", "runner ubuntu-24.04"),
    (re.compile(r"runs-on:\s*['\"]?ubuntu-22\.04\b", re.I), "2022-04-21", "runner ubuntu-22.04"),
    (re.compile(r"runs-on:\s*['\"]?macos-14\b", re.I), "2024-01-30", "runner macos-14"),
    (re.compile(r"runs-on:\s*['\"]?macos-15\b", re.I), "2024-09-16", "runner macos-15"),
]


def check_lockfile_format_epochs(path, text, commit_ts):
    """Return format floors later than the claim. Severity is assigned by check_content_epochs."""
    base = os.path.basename(path).lower()
    formats = []
    if base in ("cargo.toml", "cargo.lock", "poetry.lock") and tomllib is None:
        return []
    try:
        if base == "package-lock.json":
            data = json.loads(text)
            version = data.get("lockfileVersion") if isinstance(data, dict) else None
            floors = {2: "2020-01-01", 3: "2021-10-12"}
            if type(version) is int and version in floors:
                formats.append((floors[version], f"package-lock.json lockfileVersion {version}"))
        elif base == "cargo.lock":
            version = tomllib.loads(text).get("version")
            if type(version) is int and version in (3, 4):
                formats.append(({3: "2020-07-31", 4: "2023-06-22"}[version], f"Cargo.lock format v{version}"))
        elif base == "cargo.toml":
            manifest = tomllib.loads(text)
            workspace = manifest.get("workspace")
            tables = [manifest.get("package"), workspace.get("package") if isinstance(workspace, dict) else None]
            floors = {"2018": "2018-05-10", "2021": "2021-01-09", "2024": "2023-10-12"}
            for table in tables:
                edition = table.get("edition") if isinstance(table, dict) else None
                if isinstance(edition, str) and edition in floors:
                    formats.append((floors[edition], f"Cargo.toml Rust edition {edition}"))
        elif base == "pnpm-lock.yaml":
            m = re.search(r"""^lockfileVersion:[ \t]*(['"]?)(6\.0|9\.0)\1[ \t]*(?:#.*)?\r?$""", text, re.M)
            if m:
                version = m[2]
                formats.append(({"6.0": "2023-01-09", "9.0": "2024-04-09"}[version],
                                f"pnpm-lock.yaml lockfileVersion {version}"))
        elif base == "poetry.lock":
            data = tomllib.loads(text)
            metadata = data.get("metadata", data)
            version = metadata.get("lock-version") if isinstance(metadata, dict) else None
            if isinstance(version, str) and re.fullmatch(r"2\.\d+", version):
                formats.append(("2022-12-09", f"poetry.lock lock-version {version}"))
    except ValueError:  # Malformed JSON or TOML.
        pass
    return [(floor, label) for floor, label in formats if commit_ts < iso_ts(floor)]


def check_workflow_epochs(path, text, claim_ts, *, runner_notes=None):
    """Return C19 action findings and optionally collect self-hostable runner labels."""
    hits = []
    if not (path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml"))):
        return hits
    for rx, ep_iso, label in GH_ACTIONS_EPOCHS:
        if rx.search(text) and claim_ts < iso_ts(ep_iso) - 30 * DAY:
            hits.append(("C19", ep_iso, f"workflow {path} uses {label} (released {ep_iso})"))
            break
    if runner_notes is not None:
        for rx, ep_iso, label in GH_RUNNER_EPOCHS:
            if rx.search(text) and claim_ts < iso_ts(ep_iso) - 30 * DAY:
                runner_notes.append(f"workflow {path} references {label} before hosted availability "
                                    f"({ep_iso}). Self-hosted runners can use this label.")
                break
    return hits


def check_python_syntax_epochs(src):
    """Return list of (label, epoch_iso) syntax features present in valid Python source.
    Codex Finding #1: Use conservative PEP-draft / early-alpha dates (NOT final CPython release dates!)
    because pre-release / PEP-prototype repos (e.g. femoiseev/patma-regex on 2020-07-01, CPython 3.10.0b1
    in May 2021) legitimately used syntax >1 year before final release. Also NEVER flag generic
    ast.BitOr in annotations because valid runtime expressions like `def f(x: 1 | 2)` existed since Python 3.0.
    Treat Python syntax epochs as informational notes (C11), not standalone CONTRADICTED proof."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    found = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            if any(a.name == "annotations" for a in node.names):
                found["Py3.7 from __future__ import annotations (PEP 563 draft 2017-09)"] = "2017-09-01"
        elif isinstance(node, ast.NamedExpr):
            found["Py3.8 walrus operator (:=) (PEP 572 draft 2018-02)"] = "2018-02-01"
        elif isinstance(node, ast.Match):
            found["Py3.10 match/case (PEP 622 draft 2020-06)"] = "2020-06-01"
    return list(found.items())


def parse_pgp_sig_ctime(armored):
    """Parse OpenPGP v4 Signature Packet (tag 2) creation time from hashed subpacket type 2.
    Returns unix timestamp (int) or None if not a valid v4 PGP signature."""
    if not armored or "BEGIN PGP SIGNATURE" not in armored:
        return None
    try:
        lines = [
            l.strip() for l in armored.splitlines()
            if l.strip() and not l.startswith("-----") and not l.startswith("=")
            and ":" not in l
        ]
        raw = base64.b64decode("".join(lines))
        if len(raw) < 10:
            return None
        b0 = raw[0]
        if not (b0 & 0x80):
            return None
        if b0 & 0x40:  # new packet format
            tag = b0 & 0x3F
            if tag != 2:
                return None
            l1 = raw[1]
            if l1 < 192:
                body = raw[2:2 + l1]
            elif l1 < 224:
                length = ((l1 - 192) << 8) + raw[2] + 192
                body = raw[3:3 + length]
            else:
                length = int.from_bytes(raw[2:6], "big")
                body = raw[6:6 + length]
        else:  # old packet format
            tag = (b0 >> 2) & 0x0F
            if tag != 2:
                return None
            lt = b0 & 3
            if lt == 0:
                body = raw[2:2 + raw[1]]
            elif lt == 1:
                length = int.from_bytes(raw[1:3], "big")
                body = raw[3:3 + length]
            elif lt == 2:
                length = int.from_bytes(raw[1:5], "big")
                body = raw[5:5 + length]
            else:
                body = raw[1:]
        if len(body) < 6 or body[0] != 4:
            return None
        hashed_len = int.from_bytes(body[4:6], "big")
        sub = body[6:6 + hashed_len]
        i = 0
        while i < len(sub):
            sl = sub[i]
            i += 1
            if sl == 255:
                if i + 4 > len(sub):
                    break
                sl = int.from_bytes(sub[i:i + 4], "big")
                i += 4
            elif sl >= 192:
                if i >= len(sub):
                    break
                sl = ((sl - 192) << 8) + sub[i] + 192
                i += 1
            if sl < 1 or i + sl > len(sub):
                break
            stype = sub[i] & 0x7F
            sdata = sub[i + 1:i + sl]
            if stype == 2 and len(sdata) == 4:
                return int.from_bytes(sdata, "big")
            i += sl
    except Exception:
        return None
    return None


def check_commit_metadata(c, branch_label=None, notes=None):
    """Class C metadata contradictions on a single commit object."""
    hits = []
    ad, cd, earliest = commit_dates(c)
    prefix = f"[{branch_label}] " if branch_label else ""
    for who in ("author", "committer"):
        email = c["commit"][who].get("email") or ""
        wdate = ts(c["commit"][who]["date"])
        if notes is not None and NOREPLY_ID.match(email) and wdate < NOREPLY_ID_START:
            notes.append(
                f"C1 {prefix}{c['sha'][:10]} {who} dated {day(wdate)}: identity written after 2017-07-18 "
                "(ID-based noreply address); consistent with a later privacy email rewrite"
            )
        bot = c["commit"][who].get("name") or ""
        if bot in BOTS and wdate < ts(BOTS[bot]):
            hits.append(
                f"C6 {prefix}{c['sha'][:10]} {who} dated {day(wdate)} is by {bot} (created {BOTS[bot]})"
            )
    v = c["commit"].get("verification") or {}
    sig = v.get("signature") or ""
    # Codex Finding #2: Compare SSH signature against COMMITTER date (`cd`), NOT `earliest` (`min(ad, cd)`),
    # because maintainers routinely sign & land older contributor PR commits years later (e.g. OpenSSH PR #262:
    # author_date=2021-09-01, committer_date=2024-07-20, signed at commit time in 2024!).
    if "BEGIN SSH SIGNATURE" in sig and cd < iso_ts(SSH_SIGNING_PATCH) - DAY:
        hits.append(
            f"C7 {prefix}{c['sha'][:10]} committer dated {day(cd)} carries an SSH commit signature "
            f"before the public Git signing patch ({SSH_SIGNING_PATCH})"
        )
    # C18: OpenPGP v4 signature creation timestamp vs committer date!
    # A backdater who runs `GIT_COMMITTER_DATE=2018-01-01 git commit -S` without `--faked-system-time`
    # stamps 2026 inside the OpenPGP signature packet while claiming 2018 on the commit object!
    if "BEGIN PGP SIGNATURE" in sig:
        if cd < iso_ts(PGP_SIGNING_PATCH) - DAY:
            hits.append(
                f"C18 {prefix}{c['sha'][:10]} committer dated {day(cd)} carries a PGP commit signature "
                f"before the public Git signing patch ({PGP_SIGNING_PATCH})"
            )
        else:
            pgp_ctime = parse_pgp_sig_ctime(sig)
            # A NOTE, not proof: retroactive re-signing with preserved dates
            # (`git rebase --committer-date-is-author-date --gpg-sign`) produces exactly this, and the signer
            # controls the signature clock anyway (claude_probe/c18_resign_check.py).
            if pgp_ctime is not None and (pgp_ctime - cd) > 2 * DAY and notes is not None:
                notes.append(
                    f"C18 {prefix}{c['sha'][:10]} committer dated {day(cd)} carries a PGP signature created {day(pgp_ctime)} "
                    f"({(pgp_ctime - cd)/DAY:,.0f} days later): signed after the date it claims; retroactive re-signing looks the same"
                )
    return hits


def clone_scan_commits(name):
    """Optional --clone mode: treeless bare clone to scan 100% of commits across all refs."""
    tmp = tempfile.mkdtemp(prefix="bdscan_")
    try:
        url = f"https://x-access-token:{TOKEN}@github.com/{name}.git" if TOKEN else f"https://github.com/{name}.git"
        r = subprocess.run(
            ["git", "clone", "--bare", "--filter=blob:none", "--quiet", url, tmp],
            capture_output=True, text=True, timeout=120,
        )
        if r.returncode != 0:
            return None
        fmt = "%H%x1f%an%x1f%ae%x1f%at%x1f%cn%x1f%ce%x1f%ct%x1e"
        out = subprocess.run(
            ["git", "-C", tmp, "log", "--all", f"--format={fmt}"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
        ).stdout
        commits = []
        for rec in out.split("\x1e"):
            rec = rec.strip("\n")
            if not rec:
                continue
            parts = rec.split("\x1f")
            if len(parts) != 7:
                continue
            sha, an, ae, at, cn, ce, ct = parts
            commits.append({
                "sha": sha,
                "commit": {
                    "author": {"name": an, "email": ae, "date": dt.datetime.fromtimestamp(int(at), dt.timezone.utc).isoformat()},
                    "committer": {"name": cn, "email": ce, "date": dt.datetime.fromtimestamp(int(ct), dt.timezone.utc).isoformat()},
                    "verification": {},
                },
            })
        return commits
    except Exception:
        return None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _next_link_path(hdrs):
    """Extract relative API path from Link: <...>; rel="next" header."""
    link = (hdrs.get("Link") if hdrs else None) or ""
    m = re.search(r'<https://api\.github\.com([^>]+)>;\s*rel="next"', link)
    return m.group(1) if m else None


def _paginate_activity(initial_path, max_pages=MAX_ACTIVITY_PAGES):
    """Cursor-paginate a GitHub /activity endpoint up to max_pages.
    Returns (entries_or_None, truncated_bool)."""
    items = []
    path = initial_path
    first_call = True
    truncated = False
    for page_idx in range(max_pages):
        res = api(path, headers=True)
        # Support offline test stubs that return a bare list even when headers=True
        if isinstance(res, tuple) and len(res) == 2:
            body, hdrs = res
        else:
            body, hdrs = res, {}
        if body is None:
            # A failed later page leaves the list incomplete (Codex round 9 finding 2).
            return (None, False) if first_call else (items, True)
        if not isinstance(body, list):
            return (items, True) if not first_call else (items, truncated)
        first_call = False
        items.extend(body)
        nxt = _next_link_path(hdrs)
        if not nxt:
            break
        if page_idx + 1 >= max_pages:
            truncated = True
            break
        path = nxt
    return items, truncated


def collapse_force_push_chains(events):
    """Collapse consecutive chained force-pushes on the same ref (A->B, B->C, ..., Y->Z -> A->Z).
    Defeats default-branch tip-amend floods (N5) and 2-step laundering (N4) in O(N) before API calls."""
    if not events:
        return []
    ordered = sorted(events, key=lambda a: (a.get("timestamp") or "", a.get("id") or 0))
    collapsed = []
    by_ref_tip = {}
    for a in ordered:
        ref = a.get("ref")
        before, after = a.get("before"), a.get("after")
        prev_idx = by_ref_tip.get((ref, before))
        if prev_idx is not None:
            # Extend existing chain: keep earliest `before`, update `after` and `timestamp`
            prev = dict(collapsed[prev_idx])
            prev["after"] = after
            prev["timestamp"] = a.get("timestamp") or prev.get("timestamp")
            prev["chain_len"] = prev.get("chain_len", 1) + 1
            collapsed[prev_idx] = prev
            del by_ref_tip[(ref, before)]
            by_ref_tip[(ref, after)] = prev_idx
        else:
            entry = dict(a)
            entry["chain_len"] = 1
            by_ref_tip[(ref, after)] = len(collapsed)
            collapsed.append(entry)
    return collapsed


def fetch_activity_prioritized(name, default_branch):
    """Fetch /activity with cursor pagination and OLDEST-first default-branch prioritization.
    Closes Bypass 1, 4, 9 and Phase 2 N3, N4, N5 (newest-N eviction bug)."""
    def_ref = urllib.parse.quote(default_branch, safe="")
    # Query OLDEST-first (direction=asc) for default branch so subsequent floods cannot evict the guilty event!
    fps_def, fps_def_trunc = _paginate_activity(
        f"/repos/{name}/activity?activity_type=force_push&ref={def_ref}&direction=asc&per_page=100",
        max_pages=MAX_ACTIVITY_PAGES,
    )
    fps_all, fps_all_trunc = _paginate_activity(
        f"/repos/{name}/activity?activity_type=force_push&per_page=100",
        max_pages=2,
    )
    dels, _ = _paginate_activity(
        f"/repos/{name}/activity?activity_type=branch_deletion&direction=asc&per_page=100",
        max_pages=2,
    )
    cres, creations_truncated = _paginate_activity(
        f"/repos/{name}/activity?activity_type=branch_creation&direction=asc&per_page=100",
        max_pages=2,
    )
    if creations_truncated:
        default_creations, _ = _paginate_activity(
            f"/repos/{name}/activity?activity_type=branch_creation&ref={def_ref}&direction=asc&per_page=100",
            max_pages=2,
        )
        known = {e["id"] for e in cres}
        cres.extend(e for e in default_creations or [] if e["id"] not in known)
    # These observations date individual transitions. B7 also walks to the pinned current tip.
    # Include `pr_merge` and `merge_queue_merge` on the default ref (E3a: 2 extra requests per repo
    # in the common single-page case; both shapes match `push` with before/after/ref/timestamp,
    # e.g. fixture_snapshot.json id 53930490415).
    # Read per_page=100 up to MAX_ACTIVITY_PAGES (500 pushes) and preserve truncation (E3c).
    pushes_def, pushes_def_trunc = _paginate_activity(
        f"/repos/{name}/activity?activity_type=push&ref={def_ref}&direction=asc&per_page=100",
        max_pages=MAX_ACTIVITY_PAGES,
    )
    pr_merges_def, pr_merges_trunc = _paginate_activity(
        f"/repos/{name}/activity?activity_type=pr_merge&ref={def_ref}&direction=asc&per_page=100",
        max_pages=MAX_ACTIVITY_PAGES,
    )
    mq_merges_def, mq_merges_trunc = _paginate_activity(
        f"/repos/{name}/activity?activity_type=merge_queue_merge&ref={def_ref}&direction=asc&per_page=100",
        max_pages=2,
    )
    def_deliveries = list(pushes_def or []) + list(pr_merges_def or []) + list(mq_merges_def or [])
    first_logged = api(f"/repos/{name}/activity?direction=asc&per_page=1")

    if fps_all is None and fps_def is None:
        return None, [], [], [], None, {}

    raw_def_fps = fps_def or []
    raw_all_fps = fps_all or []
    # Preserve raw default-branch `before` SHAs for global OLD_POOL before chain collapsing
    raw_def_befores = [a for a in raw_def_fps if a.get("before")]

    # Only collapse long floods (> MAX_FORCE_PUSHES on a ref) so normal repos keep every individual
    # force-push transition intact (preserving intermediate B1 / B1-AUTH proofs like b2-author-only!),
    # while a 26+ push flood (N5) still collapses cleanly AND retains its earliest `before` in OLD_POOL.
    collapsed_def = collapse_force_push_chains(raw_def_fps) if len(raw_def_fps) > MAX_FORCE_PUSHES else list(raw_def_fps)
    # For non-default refs, collapse only refs with >5 force-pushes
    by_ref = {}
    for a in raw_all_fps:
        by_ref.setdefault(a.get("ref"), []).append(a)
    collapsed_all = []
    for ref_events in by_ref.values():
        collapsed_all.extend(collapse_force_push_chains(ref_events) if len(ref_events) > 5 else ref_events)

    # Deduplicate with OLDEST default-branch entries FIRST, then non-default entries
    seen = set()
    fps = []
    def_count = 0
    for is_def, src in ((True, collapsed_def), (False, collapsed_all)):
        for a in src:
            key = (a.get("ref"), a.get("before"), a.get("after"))
            if key not in seen:
                seen.add(key)
                entry = dict(a)
                entry["_is_default"] = is_def or (a.get("ref") == f"refs/heads/{default_branch}")
                if entry["_is_default"]:
                    def_count += 1
                fps.append(entry)

    def _trunc_boundary(evs, is_trunc):
        if not is_trunc:
            return None
        times = [ts(e["timestamp"]) for e in (evs or []) if e.get("timestamp")]
        return max(times) if times else 0.0

    trunc_bounds = [
        b for b in (
            _trunc_boundary(pushes_def, pushes_def_trunc),
            _trunc_boundary(pr_merges_def, pr_merges_trunc),
            _trunc_boundary(mq_merges_def, mq_merges_trunc),
            _trunc_boundary(raw_def_fps, fps_def_trunc),
        )
        if b is not None
    ]
    def_deliveries = def_deliveries + list(raw_def_fps)
    meta = {
        "fps_def_count": def_count,
        "fps_def_truncated": fps_def_trunc,
        "fps_all_truncated": fps_all_trunc,
        "pushes_def_truncated": pushes_def_trunc,
        "pr_merges_def_truncated": pr_merges_trunc,
        "mq_merges_def_truncated": mq_merges_trunc,
        "deliveries_def_truncated": bool(trunc_bounds),
        "deliveries_trunc_boundary": min(trunc_bounds) if trunc_bounds else None,
        "raw_def_befores": raw_def_befores,
    }
    return fps, (dels or []), (cres or []), def_deliveries, (first_logged or []), meta


def _tree_blobs(name, tree_sha):
    """Return list of blob entries {path, sha, size} from a recursive git tree."""
    t = api(f"/repos/{name}/git/trees/{tree_sha}?recursive=1")
    if not t or "tree" not in t or t.get("truncated"):
        return []
    return [e for e in t["tree"] if e.get("type") == "blob"]


# Boilerplate files that routinely match across completely unrelated repositories/rewrites (Codex Finding #6)
BOILERPLATE_BASENAMES = {
    "license", "license.txt", "license.md", "copying", "copying.txt", "notice", "notice.txt",
    ".gitignore", ".gitattributes", ".gitkeep", ".editorconfig", "code_of_conduct.md",
}


def _is_boilerplate_path(path):
    return os.path.basename(path).lower() in BOILERPLATE_BASENAMES


def _blob_set(name, tree_sha, exclude_boilerplate=False):
    blobs = _tree_blobs(name, tree_sha)
    if exclude_boilerplate:
        blobs = [e for e in blobs if not _is_boilerplate_path(e["path"])]
    return {(e["path"], e["sha"]) for e in blobs}


def _norm_blob_hash(text_bytes):
    """Ignore line-ending style, blank lines and trailing horizontal whitespace (N6)."""
    lines = (line.rstrip(b" \t") for line in re.split(rb"\r\n?|\n", text_bytes))
    normalized = b"\n".join(line for line in lines if line)
    return hashlib.sha256(normalized).hexdigest() if normalized else None


def _normalized_blob_overlap(name, old_tree_sha, new_tree_sha, *, complete=False, tree_cache=None):
    """Compare non-boilerplate files sharing identical paths across two trees using whitespace-normalized hashes.
    Returns (matched_count, compared_count, total_old_files)."""
    cache = {} if tree_cache is None else tree_cache

    full = _git_matches(cache, old_tree_sha, new_tree_sha)
    if full is not None:
        return full

    def files(tree):
        if complete or tree in cache:
            return _complete_files(name, tree, cache) or []
        return [e for e in _tree_blobs(name, tree) if not _is_boilerplate_path(e["path"])]

    old_blobs, new_blobs = files(old_tree_sha), files(new_tree_sha)
    substantive = _substantive_blobs(old_blobs)
    strict = complete or len(substantive) >= 2
    if strict:
        old_blobs = [e for e in old_blobs if _project_file(e["path"], e["sha"])]
        if (len(substantive) < 2 or len(_substantive_blobs(new_blobs)) < 2
                or (complete and len(old_blobs) != len(new_blobs)) or len(old_blobs) > NORM_BLOB_MAX_FILES):
            return 0, 0, len(old_blobs)
    if not old_blobs or not new_blobs:
        return 0, 0, len(old_blobs)
    new_by_path = {e["path"]: e for e in new_blobs}
    shared_paths = [
        (e, new_by_path[e["path"]])
        for e in old_blobs
        if e["path"] in new_by_path
        and e.get("size", 0) <= NORM_BLOB_MAX_SIZE
        and new_by_path[e["path"]].get("size", 0) <= NORM_BLOB_MAX_SIZE
    ]
    if not shared_paths:
        return 0, 0, len(old_blobs)
    # Require >=50% of old paths to still exist at the same paths
    if len(shared_paths) / len(old_blobs) < BLOB_OVERLAP_RATIO:
        return 0, 0, len(old_blobs)

    sampled = shared_paths[:NORM_BLOB_MAX_FILES]
    matched = 0
    compared = 0
    for oe, ne in sampled:
        if oe["sha"] == ne["sha"]:
            matched += 1
            compared += 1
            continue
        ob = api(f"/repos/{name}/git/blobs/{oe['sha']}")
        nb = api(f"/repos/{name}/git/blobs/{ne['sha']}")
        if not ob or not nb or not ob.get("content") or not nb.get("content"):
            continue
        oh = _norm_blob_hash(base64.b64decode(ob["content"]))
        nh = _norm_blob_hash(base64.b64decode(nb["content"]))
        if oh and nh:
            compared += 1
            if oh == nh:
                matched += 1
    if strict and compared != len(old_blobs):
        return 0, 0, len(old_blobs)
    return matched, compared, len(old_blobs)


def _example_path(path):
    return bool(re.search(
        r"(?:^|/)(?:tests?|specs?|__tests__|testdata|fixtures?|examples?|docs?[-_]examples?)/"
        r"|(?:^|/)(?:tests?|specs?|fixtures?|examples?|docs?[-_]examples?)[._-][^/]+$"
        r"|[._-](?:tests?|specs?|fixtures?|examples?)\.[^/]+$",
        path, re.I,
    ))


def check_text_artifact_epochs(path, text, claim_ts):
    """Scan text/markdown/code/LICENSE/Dockerfile blobs for self-dating anachronisms (Roadmap #5):
    - C12: arXiv IDs (arXiv:YYMM.NNNNN or arxiv.org/abs/YYMM.NNNNN)
    - C13: CVE IDs (CVE-YYYY-NNNN+)
    - C14: Third-party LICENSE / NOTICE copyright years
    - C15: Dockerfile official base-image release tags
    Returns list of (code, epoch_iso, detail) tuples."""
    hits = []
    base = os.path.basename(path).lower()
    claim_year = dt.datetime.fromtimestamp(claim_ts, dt.timezone.utc).year

    cited_months = set()
    # C12: arXiv IDs (modern YYMM.NNNNN scheme began April 2007 -> 0704)
    for m in ARXIV_RE.finditer(text):
        yy, mm = int(m.group(1)), int(m.group(2))
        year = 2000 + yy
        if 2007 <= year <= 2030:
            ep_iso = f"{year:04d}-{mm:02d}-01"
            if ep_iso not in cited_months and claim_ts < iso_ts(ep_iso) - 7 * DAY:
                cited_months.add(ep_iso)
                hits.append(("C12", ep_iso, f"references {m.group(0)} in {path} (arXiv paper from {year:04d}-{mm:02d})"))

    # CVE strings are leads, including in parser fixtures.
    for m in CVE_RE.finditer(text):
        cve_year = int(m.group(1))
        if m.group(0).split("-")[-1] in ("0000", "0001", "1234", "12345", "56789", "9999", "99999"):
            continue
        ep_iso = f"{cve_year:04d}-01-01"
        if claim_ts < iso_ts(ep_iso) - 60 * DAY:
            hits.append(("C13", ep_iso, f"references {m.group(0)} in {path} (CVE year {cve_year})"))
            break

    # C14: LICENSE / NOTICE copyright year (strictly actual license files — NOT test_license_year.py! Codex Finding #11)
    is_actual_license = bool(re.match(r"^(license|notice|copying)(\.[a-z0-9_-]+)?$", base)) and not base.endswith((".py", ".js", ".ts", ".go", ".rs", ".c", ".h", ".java", ".rb", ".sh"))
    if is_actual_license:
        seen_years = set()
        for m in LICENSE_YEAR_RE.finditer(text):
            yr = int(m.group(1))
            if claim_year < yr and yr not in seen_years:
                ep_iso = f"{yr:04d}-01-01"
                if claim_ts < iso_ts(ep_iso) - 60 * DAY:
                    seen_years.add(yr)
                    hits.append(("C14", ep_iso, f"contains copyright year {yr} in {path}"))

    # C15: Dockerfile base image tag epochs (skip alpha/beta/rc pre-release tags; 180d buffer for early daily images)
    if base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile"):
        for m in DOCKER_FROM_RE.finditer(text):
            img = m.group(1)
            python_prerelease = re.match(
                r"^python:\d+(?:\.\d+)*[-.]?(?:a(?:lpha)?|b(?:eta)?|rc)\d*(?=$|[-.])", img, re.I,
            )
            if python_prerelease or re.search(r"-(?:alpha|beta|rc\d*|dev|nightly)\b", img, re.I):
                continue
            for rx, ep_iso, label in DOCKER_BASE_EPOCHS:
                if rx.match(img) and claim_ts < iso_ts(ep_iso) - 180 * DAY:
                    hits.append(("C15", ep_iso, f"uses {label} (`FROM {img}`) in {path} (released {ep_iso})"))
                    break
    return hits


def audit_user_signing_keys(sample):
    """Roadmap #4: Audit user-signed (non-GitHub) verified commits against GitHub's immutable
    key upload timestamps (/users/<login>/gpg_keys and /users/<login>/ssh_signing_keys).
    Returns list of informational notes (never hard contradictions alone, because a genuine
    offline key can be uploaded to GitHub years after it was created)."""
    notes = []
    # Collect earliest claimed commit per (login, sig_kind) for non-GitHub verified commits
    by_user = {}
    for c in sample:
        v = c["commit"].get("verification") or {}
        if not v.get("verified"):
            continue
        if c["commit"]["committer"]["name"] == "GitHub":
            continue
        sig = v.get("signature") or ""
        kind = "ssh" if "BEGIN SSH SIGNATURE" in sig else "gpg" if "BEGIN PGP SIGNATURE" in sig else None
        if not kind:
            continue
        login = (c.get("committer") or {}).get("login") or (c.get("author") or {}).get("login")
        if not login:
            continue
        _, _, earliest = commit_dates(c)
        key = (login, kind)
        if key not in by_user or earliest < by_user[key][0]:
            by_user[key] = (earliest, c["sha"])

    for (login, kind), (c_ts, c_sha) in list(by_user.items())[:5]:
        ep = f"/users/{urllib.parse.quote(login, safe='')}/{'ssh_signing_keys' if kind == 'ssh' else 'gpg_keys'}"
        keys = api(ep)
        if not isinstance(keys, list) or not keys:
            continue
        upload_times = [ts(k["created_at"]) for k in keys if k.get("created_at")]
        if not upload_times:
            continue
        earliest_upload = min(upload_times)
        gap_days = (earliest_upload - c_ts) / DAY
        if gap_days > 30:
            notes.append(
                f"C16 verified {kind.upper()}-signed commit {c_sha[:10]} claims {day(c_ts)}, "
                f"but {login}'s earliest {kind.upper()} signing key on GitHub was uploaded {day(earliest_upload)} "
                f"({gap_days:,.0f} days later): user-signed Verified badges do not prove commit dates"
            )
    return notes


ARRIVAL_ACTIVITY_TYPES = {"push", "branch_creation", "force_push", "pr_merge", "merge_queue_merge"}


def _build_earliest_seen(activity_events):
    """Map commit SHA -> earliest GitHub server arrival timestamp (`after` of a push,
    branch_creation, force_push, pr_merge, or merge_queue_merge event).
    A `before` SHA (e.g. in a branch_deletion or force_push) only proves the commit was
    still present at that time, NOT when it originally arrived — so `before` must NOT
    populate arrival time."""
    arrived = {}
    for a in activity_events or []:
        t_raw = a.get("timestamp")
        if not t_raw:
            continue
        if a.get("activity_type") not in ARRIVAL_ACTIVITY_TYPES:
            continue
        sha = a.get("after")
        if sha and sha != "0" * 40:
            t_val = ts(t_raw)
            if sha not in arrived or t_val < arrived[sha]:
                arrived[sha] = t_val
    return arrived


def _build_earliest_present(activity_events):
    """Map commit SHA -> earliest server timestamp when GitHub definitely ALREADY held the commit
    (either as `after` on arrival OR as `before` on a deletion/push/force_push).
    Supplies existed-by bounds for C17 and rewrite ordering."""
    present = {}
    for a in activity_events or []:
        t_raw = a.get("timestamp")
        if not t_raw:
            continue
        t_val = ts(t_raw)
        for field in ("after", "before"):
            sha = a.get(field)
            if sha and sha != "0" * 40:
                if sha not in present or t_val < present[sha]:
                    present[sha] = t_val
    return present


def _ancestor_bounds(commits, observed, arrivals):
    """A recorded descendant supplies an existed-by upper bound on each reachable parent."""
    parents = {c["sha"]: [p["sha"] for p in c.get("parents", [])] for c in commits}
    return _propagate_bounds(parents, observed, arrivals)


def _propagate_bounds(parents, observed, arrivals):
    bounds = dict(observed)
    for sha, t in arrivals.items():
        bounds[sha] = min(t, bounds.get(sha, t))
    queue = [(bounds[sha], sha) for sha in parents.keys() & bounds.keys()]
    heapq.heapify(queue)
    while queue:
        t, sha = heapq.heappop(queue)
        if t != bounds[sha]:
            continue
        for p in parents.get(sha, []):
            if p not in bounds or t < bounds[p]:
                bounds[p] = t
                heapq.heappush(queue, (t, p))
    return bounds


def _check_future_vs_server(commits, earliest_present, now_ts=None):
    """Part (c): A commit whose committer date is >1 day AFTER GitHub already held it
    (or >1 day in the future relative to wall-clock now) is provably mis-dated (C17).
    0/297 random controls in fp_random.json had a future-dated commit."""
    proofs = []
    seen = set()
    now_t = dt.datetime.now(dt.timezone.utc).timestamp() if now_ts is None else now_ts
    for c in commits or []:
        sha = c.get("sha")
        if not sha or sha in seen:
            continue
        seen.add(sha)
        cd = ts(c["commit"]["committer"]["date"])
        held_t = earliest_present.get(sha)
        if held_t is not None and cd > held_t + DAY:
            proofs.append(
                f"C17 {sha[:10]} claims committer date {day(cd)}, which is {(cd - held_t)/DAY:,.0f} day(s) AFTER GitHub already held it ({day(held_t)})"
            )
        elif cd > now_t + DAY:
            proofs.append(
                f"C17 {sha[:10]} claims future committer date {day(cd)} ({(cd - now_t)/DAY:,.0f} day(s) ahead of current UTC time)"
            )
    return proofs


def _rewrite_direction(
    old_sha, new_sha, earliest_arrived, old_tip_sha=None, new_tip_sha=None,
    is_direct_transition=False, same_ref_ev_ts=None, old_was_replaced_before_new=False, existed_by=None,
):
    """Determine rewrite order strictly from GitHub's server clock (never trusting committer dates!).
    Returns:
      - 'exempt'  : GitHub proves `new_sha` arrived strictly BEFORE `old_sha` arrived (restoring an earlier SHA
                    or deleting a later backport branch -> NOT backdating).
      - 'forward' : GitHub proves `old_sha` was replaced by `new_sha`:
                      (1) the old commit was observed strictly before the new arrival, OR
                      (2) `old` was replaced on the SAME ref before `new` arrived (`old_was_replaced_before_new`,
                          e.g. N4 multi-step laundering: `real26 -> blank26` at T1, `blank26 -> fresh26` at T2), OR
                      (3) direct same-ref transition where `new` did not already arrive earlier than the event.
      - 'unknown' : GitHub's records lack arrival order for both SHAs (e.g. cross-ref branch deletion where
                    `old`'s arrival is unlogged and `new` arrived before the deletion, as in `delete_release`
                    or a minimal N3 stub without `main`'s creation event) -> emit a note saying
                    "rewrite, direction unknown", NEVER skip silently!
    """
    # A commit arrives at or before the tip that carried it, so a tip's arrival is only an UPPER bound
    # for a commit that was never itself a tip (claude_probe/direction_bounds_check.py). Exempt needs an
    # upper bound on `new` strictly below the EXACT arrival of `old`; forward needs an upper bound on `old`
    # strictly below the EXACT arrival of `new`. Ties and missing exact arrivals are not an order.
    n_exact = earliest_arrived.get(new_sha)
    o_exact = earliest_arrived.get(old_sha)
    if n_exact is not None and n_exact == o_exact:
        return "unknown"
    bounds = existed_by or {}

    def upper(sha, tip):
        return min((t for t in (bounds.get(sha), earliest_arrived.get(sha), earliest_arrived.get(tip),
                                 bounds.get(tip)) if t is not None), default=None)

    n_upper = upper(new_sha, new_tip_sha)
    o_upper = upper(old_sha, old_tip_sha)
    # An explicit push can re-deliver a SHA already observed through a descendant.
    # Such a push supplies no lower bound on the SHA's first arrival.
    if n_exact is not None and n_upper < n_exact:
        n_exact = None
    if o_exact is not None and o_upper < o_exact:
        o_exact = None
    if n_upper is not None and o_exact is not None and n_upper < o_exact:
        return "exempt"
    if o_upper is not None and n_exact is not None and o_upper < n_exact:
        return "forward"
    # Independently logged tip arrivals can tie even if the matched ancestor was never itself a tip.
    old_logged = earliest_arrived.get(old_sha, earliest_arrived.get(old_tip_sha))
    new_logged = earliest_arrived.get(new_sha, earliest_arrived.get(new_tip_sha))
    if old_logged is not None and old_logged == new_logged:
        return "unknown"
    if same_ref_ev_ts is not None and n_upper is not None and n_upper < same_ref_ev_ts:
        return "unknown"
    if old_was_replaced_before_new:
        return "forward"
    if is_direct_transition:
        if n_upper is not None and o_exact is None and same_ref_ev_ts is None:
            return "unknown"
        return "forward"
    return "unknown"


def _message_without_trailers(message):
    paragraphs = re.split(r"\n[ \t]*\n", message.strip().replace("\r\n", "\n"))
    if len(paragraphs) > 1:
        lines = paragraphs[-1].splitlines()
        trailer = r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*:[ \t]+\S"
        if re.match(trailer, lines[0]) and all(re.match(trailer, line) or line.startswith((" ", "\t")) for line in lines):
            paragraphs.pop()
    return " ".join(" ".join(paragraphs).split())


def _aligned_copies(old, new):
    """Align one-to-one date-preserving changes. Use known parent mappings to resolve ties."""
    old_by_sha = {c["sha"]: c for c in old}
    new_by_sha = {c["sha"]: c for c in new}
    aligned = {sha: sha for sha in new_by_sha.keys() & old_by_sha.keys()}
    by_message = {}
    for c in old:
        msg = _message_without_trailers(c["commit"]["message"])
        by_message.setdefault(msg, []).append((c["sha"], *commit_dates(c)[:2]))
    candidates = {}
    for c in new:
        if c["sha"] in aligned:
            continue
        author, committer, _ = commit_dates(c)
        options = by_message.get(_message_without_trailers(c["commit"]["message"]), ())
        candidates[c["sha"]] = {sha for sha, ad, cd in options if abs(ad - author) <= 1 and abs(cd - committer) <= 1}

    old_parent_shas = {p["sha"] for c in old for p in c.get("parents", [])}
    # Parents resolved on a previous pass can distinguish repeated commits with identical metadata.
    while candidates:
        proposals = {}
        taken = set(aligned.values())
        for sha, options in candidates.items():
            options = options - taken
            parent_shas = {p["sha"] for p in new_by_sha[sha].get("parents", [])}
            if any(candidates.get(p) for p in parent_shas):
                continue
            parents = {aligned[p] if p in aligned else p for p in parent_shas if p in aligned or p in old_parent_shas}
            related = {o for o in options if any(p["sha"] in parents for p in old_by_sha[o].get("parents", []))}
            remaining = related if parents else options
            if len(remaining) == 1:
                proposals.setdefault(next(iter(remaining)), []).append(sha)
        matches = {children[0]: parent for parent, children in proposals.items() if len(children) == 1}
        if not matches:
            break
        aligned.update(matches)
        for sha in matches:
            del candidates[sha]
    return aligned


def _same_tree_copies(records, aligned, originals):
    """Metadata-aligned states with identical content need no tree or blob reads."""
    return {c["sha"] for c in records if c["sha"] in aligned
            and c["commit"]["tree"]["sha"] == originals[aligned[c["sha"]]]}


def scan_dangling_pool(name, dangling_entries, live_commits, existing_shas, earliest_seen=None, earliest_present=None, no_data=None, graph=None, default_sample=(), content_store=None, content_notes=None):
    """Roadmap #1: Global OLD_POOL vs NEW_POOL matching across ALL historical `before` SHAs
    (from branch_deletions and force_pushes across all refs) against current live branch commits.
    Simultaneously defeats cross-ref branch-swaps (N3), multi-step empty-commit laundering (N4),
    and default-branch floods (N5).
    Returns (proofs, notes).
    Direction is judged STRICTLY from GitHub's arrival clock (`earliest_seen`), NEVER from
    caller-supplied committer dates. Any dangling commit whose committer date is >1d after
    GitHub already held it also produces a C17 mis-dated proof."""
    proofs = []
    notes = []
    if not dangling_entries or not live_commits:
        return proofs, notes
    earliest_seen = earliest_seen or {}
    earliest_present = earliest_present or {}

    # Index current live commits by exact (tree_sha, message)
    live_by_key = {}
    live_shas = set()
    for c in live_commits:
        live_shas.add(c["sha"])
        tree_sha = ((c.get("commit") or {}).get("tree") or {}).get("sha")
        msg = (c.get("commit") or {}).get("message")
        if tree_sha and tree_sha != EMPTY_TREE_SHA and msg is not None:
            live_by_key.setdefault((tree_sha, msg), []).append(c)

    # Deduplicate candidate dangling `before` SHAs, skipping ones already checked or still reachable
    seen_before = set()
    candidates = []
    for a in dangling_entries:
        bsha = a.get("before")
        if not bsha or bsha == "0" * 40 or bsha in seen_before or bsha in live_shas or bsha in existing_shas:
            continue
        seen_before.add(bsha)
        candidates.append(a)

    # Pinned REST pages for the live side are shared across all dangling candidates.
    deep_records = live_commits
    if candidates and len(live_commits) >= PAIR_DEPTH:
        live = _reachable(graph or {}, live_commits[0]["sha"])
        if not live.issubset(graph or {}):
            deep_records = live_commits + _deep_rewrite_candidates(
                name, live_commits, default_sample, [], no_data if no_data is not None else [])

    def _check_dangling(a):
        bsha = a["before"]
        old_list = api(f"/repos/{name}/commits?sha={bsha}&per_page=30") or []
        if not old_list:
            return [], [], []
        gaps = no_data if no_data is not None else []
        history = _ReplacedHistory(name, old_list, graph, 30, gaps, content_store)
        bounds = _ancestor_bounds(old_list + deep_records, earliest_present, earliest_seen)
        local_proofs = _check_future_vs_server(old_list, bounds)
        local_notes = history.notes
        matched_notes = []

        # If `a` is a force_push on the same ref (or a historical force-push that replaced `bsha`
        # BEFORE the current live tip arrived on GitHub, e.g. N4 2-step laundering:
        # push1 force_push(real26 -> blank26 at T1), push2 force_push(blank26 -> fresh26 at T2)),
        # GitHub's own clock proves `bsha` was already on GitHub at <= T1 < T2 (live tip arrival)!
        ev_t = ts(a["timestamp"]) if a.get("timestamp") else None
        live_tip_sha = live_commits[0]["sha"]
        live_tip_arr = earliest_seen.get(live_tip_sha)
        old_replaced_before_live = (
            a.get("activity_type") == "force_push"
            and ev_t is not None
            and live_tip_arr is not None
            and ev_t < live_tip_arr
        )

        aligned = _aligned_copies(old_list, live_commits)
        originals = {c["sha"]: c["commit"]["tree"]["sha"] for c in old_list}
        identical = _same_tree_copies(live_commits, aligned, originals)
        old_list_shas = {c["sha"] for c in old_list}
        # 1. Exact (tree, msg) match against live commits
        back_comm, back_auth = [], []
        unk_comm, unk_auth = [], []
        for oc in old_list:
            if oc["sha"] in live_shas:
                continue
            oc_cd = ts(oc["commit"]["committer"]["date"])
            k = (oc["commit"]["tree"]["sha"], oc["commit"]["message"])
            for nc in live_by_key.get(k, []):
                # Only identical SHAs are skipped here. The preserved-copy exemption (message and both
                # dates) must NOT apply to an exact twin: a real preserved copy of `oc` has `oc`'s dates and
                # a zero shift anyway, so the exemption only ever fired for a twin that BORROWED the dates of
                # a different commit with the same message (claude_probe/borrowed_dates_check.py).
                if nc["sha"] in old_list_shas:
                    continue
                dc = ts(nc["commit"]["committer"]["date"]) - oc_cd
                da = ts(nc["commit"]["author"]["date"]) - ts(oc["commit"]["author"]["date"])
                if dc >= -DAY and da >= -DAY:
                    continue
                nc_arr = earliest_seen.get(nc["sha"])
                old_before_nc = old_replaced_before_live and (nc_arr is None or ev_t < nc_arr)
                direction = _rewrite_direction(
                    oc["sha"], nc["sha"], earliest_seen,
                    old_tip_sha=bsha, new_tip_sha=live_tip_sha,
                    is_direct_transition=False,
                    old_was_replaced_before_new=old_before_nc, same_ref_ev_ts=ev_t, existed_by=bounds,
                )
                if direction == "forward" and len(old_list) >= 30:
                    ancestry = compare_ancestry(name, nc["sha"], bsha)
                    if ancestry in ("identical", "ahead"):
                        continue
                    if ancestry not in ("diverged", "behind", "orphan"):
                        direction = "unknown"
                if direction == "exempt":
                    continue
                if direction == "forward":
                    dc, da = history.exact_shifts(oc["sha"], nc["sha"], dc, da)
                    if dc < -DAY:
                        back_comm.append(dc)
                    if da < -DAY:
                        back_auth.append(da)
                else:
                    if dc < -DAY:
                        unk_comm.append(dc)
                    if da < -DAY:
                        unk_auth.append(da)

        ref_short = (a.get("ref") or "?").split("/")[-1]
        ev_day = (a.get("timestamp") or "")[:10]
        kind_lbl = a.get("activity_type", "rewrite")
        if back_comm:
            local_proofs.append(
                f"B3 dangling tip {bsha[:10]} (from {kind_lbl} on {ref_short} {ev_day}) matches "
                f"{len(back_comm)} current commit(s) with identical tree & message moved "
                f"{'author and committer dates back' if back_auth else 'the committer date back to before its own author date'}; "
                f"committer date is {-min(back_comm)/DAY:,.0f} days earlier"
            )
            return local_proofs, local_notes, matched_notes
        if back_auth:
            local_proofs.append(
                f"B3-AUTH dangling tip {bsha[:10]} (from {kind_lbl} on {ref_short} {ev_day}) matches "
                f"{len(back_auth)} current commit(s) with identical tree & message moved author date {-min(back_auth)/DAY:,.0f} days earlier"
            )
            return local_proofs, local_notes, matched_notes
        if unk_comm or unk_auth:
            shift_d = -min(unk_comm or unk_auth) / DAY
            cnt = len(unk_comm or unk_auth)
            local_notes.append(
                f"B3-DIR dangling tip {bsha[:10]} (from {kind_lbl} on {ref_short} {ev_day}) matches "
                f"{cnt} current commit(s) with identical tree & message differing by {shift_d:,.0f} days: "
                f"rewrite, direction unknown (GitHub activity log lacks arrival order for both SHAs)"
            )
            return local_proofs, local_notes, matched_notes

        # 2. Orphan whitespace-normalized blob check against current older commits (catches N4 + N6 combined!)
        cache = {}
        def direction(oid, nid):
            arrived = earliest_seen.get(nid)
            replaced = old_replaced_before_live and (arrived is None or ev_t < arrived)
            return _rewrite_direction(oid, nid, earliest_seen, bsha, live_tip_sha,
                                      old_was_replaced_before_new=replaced, same_ref_ev_ts=ev_t, existed_by=bounds)
        _prime_rewrite_content(name, old_list, deep_records, graph, cache, gaps, content_store,
                               direction, earliest_seen, bounds)
        old_tip = _rewrite_reference(name, old_list, live_commits, identical, live_shas, cache,
                                     no_data if no_data is not None else [])
        if old_tip is None:
            return local_proofs, local_notes, matched_notes
        old_cd = commit_dates(old_tip)[1]
        from_ancestor = old_tip["sha"] != bsha
        # Keep the original small-project rule on its historical sample.
        older_live = sorted(
            (c for c in live_commits
             if c["sha"] not in identical and ts(c["commit"]["committer"]["date"]) - old_cd < -30 * DAY),
            key=lambda c: ts(c["commit"]["committer"]["date"]),
        )
        for nc in older_live[:5]:
            # Codex Finding #6: require CONFIRMED 'orphan' (404), NOT 'unknown' (unavailable compare)!
            if compare_ancestry(name, nc["sha"], bsha) != "orphan":
                continue
            order = direction(old_tip["sha"], nc["sha"])
            if order == "exempt":
                continue
            m_cnt, c_cnt, tot_old = _normalized_blob_overlap(
                name, old_tip["commit"]["tree"]["sha"], nc["commit"]["tree"]["sha"], complete=from_ancestor, tree_cache=cache)
            if from_ancestor and (c_cnt < 2 or c_cnt != tot_old):
                continue
            if c_cnt >= 1 and m_cnt == c_cnt and (c_cnt / max(1, tot_old)) >= BLOB_OVERLAP_RATIO:
                if nc["sha"] in aligned and not _reference_closer(
                        name, old_tip["commit"]["tree"]["sha"], nc["commit"]["tree"]["sha"],
                        originals[aligned[nc["sha"]]], cache, gaps):
                    continue
                new_ad, new_cd, _ = commit_dates(nc)
                match = history.dated_match("B3-NORM", old_tip, nc["commit"]["tree"]["sha"], cache,
                                            m_cnt, tot_old, nc["sha"], new_cd, new_ad, direction, 30)
                if match:
                    matched_notes.append(match[2])
                    break
        if not matched_notes:
            match = _deep_normalized_pair(name, old_list, live_tip_sha, deep_records, graph, direction, cache,
                                          gaps, 30, history, "B3-NORM")
            if match:
                matched_notes.append(match[2])
        return local_proofs, local_notes, matched_notes

    with ThreadPoolExecutor(6) as pool:
        for lp, ln, matched in pool.map(_check_dangling, candidates[:MAX_DANGLING_TIPS]):
            proofs.extend(lp)
            notes.extend(ln)
            notes.extend(matched)
            if content_notes is not None:
                content_notes.extend(matched)
    return proofs, notes


def _complete_files(name, tree, cache):
    if tree not in cache:
        listing = {"tree": []} if tree == EMPTY_TREE_SHA else api(f"/repos/{name}/git/trees/{tree}?recursive=1")
        files = None
        if isinstance(listing, dict) and not listing.get("truncated") and isinstance(listing.get("tree"), list):
            files = [e for e in listing["tree"] if e.get("type") == "blob" and not _is_boilerplate_path(e["path"])]
        cache[tree] = files
    return cache[tree]


def _substantive_blobs(files):
    return {e["sha"] for e in files if (e.get("size") or 0) >= 16 and _project_file(e["path"], e["sha"])}


def _substantive_snapshot(name, old, cache, no_data):
    """Walk actual parent links. An unread tree or ambiguous merge cannot be skipped as cleanup."""
    by_sha = {c["sha"]: c for c in old}
    current = old[0]
    for depth in range(MAX_CLEANUP_SNAPSHOTS):
        files = _complete_files(name, current["commit"]["tree"]["sha"], cache)
        if files is not None and len(_substantive_blobs(files)) >= 2:
            return current
        if files is None or any(e.get("size") is None and _project_file(e["path"], e["sha"]) for e in files):
            no_data.append(f"rewrite {old[0]['sha'][:10]}: incomplete cleanup tree at {current['sha'][:10]}")
            return None
        parents = current.get("parents", [])
        if not parents:
            return None
        if len(parents) != 1:
            no_data.append(f"rewrite {old[0]['sha'][:10]}: cleanup ancestry ambiguous at merge {current['sha'][:10]}")
            return None
        if depth + 1 == MAX_CLEANUP_SNAPSHOTS:
            break
        oid = parents[0]["sha"]
        current = by_sha.get(oid)
        if current is None:
            rows = api(f"/repos/{name}/commits?sha={oid}&per_page=1")
            if not isinstance(rows, list) or not rows or rows[0].get("sha") != oid:
                no_data.append(f"rewrite {old[0]['sha'][:10]}: cleanup parent {oid[:10]} unavailable")
                return None
            current = rows[0]
    no_data.append(f"rewrite {old[0]['sha'][:10]}: cleanup walk limited to {MAX_CLEANUP_SNAPSHOTS} snapshots")
    return None


def _rewrite_reference(name, old, new, preserved, live_shas, cache, no_data, candidate_floor=None):
    tip = old[0]
    if not tip.get("parents"):
        return tip
    latest = max(commit_dates(c)[1] for c in old)
    if (candidate_floor is None or candidate_floor >= latest - 30 * DAY) and not any(
            commit_dates(c)[1] < latest - 30 * DAY for c in new if c["sha"] not in preserved):
        return tip
    snapshot = _substantive_snapshot(name, old, cache, no_data)
    if snapshot and snapshot["sha"] not in live_shas:
        return snapshot
    # The walk found no richer replaced snapshot (merge, unread parent, or limit). Fall back to the old tip, as
    # before Codex round 16, unless it is a cleanup snapshot: a small project is still evidence
    # (live fixture cabibbz/backdate-lab-b3-perturb: B1-BLOB on 1/1 shared blob). Legacy trees without size data too.
    listed = cache.get(tip["commit"]["tree"]["sha"])
    if listed is not None and all(os.path.basename(e["path"]).lower().startswith("readme")
                                  or e["sha"] == "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391" for e in listed):
        return None  # a cleanup snapshot: only README or empty files left (boilerplate already excluded)
    return tip


def _project_file(path, oid):
    vendor_dirs = {"vendor", "vendors", "vendored", "third_party", "third-party", "node_modules", "external"}
    return (not _is_boilerplate_path(path) and os.path.basename(path).lower() != "__init__.py"
            and oid != "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
            and not any(part.lower() in vendor_dirs for part in path.split("/")))


def _relocated_project(old_files, new_files):
    """Exact relative paths and blobs under one added directory prefix. A lead about content identity."""
    if len(old_files) != len(new_files) or len({oid for _, oid in old_files}) < 2:
        return False
    path, oid = min(old_files)
    for new_path, new_oid in new_files:
        if new_oid != oid or not new_path.endswith("/" + path):
            continue
        prefix = new_path[:-len(path)]
        if {(prefix + p, h) for p, h in old_files} == new_files:
            return len({h for p, h in new_files if _project_file(p, h)}) >= 2
    return False


MAX_REWRITE_TREES = 32
MAX_NORMALIZED_TREES = 6


def _content_sample_key(value):
    return hashlib.blake2b(value.encode(), key=CONTENT_SAMPLE_KEY, digest_size=16).digest()


def _independent_history(graph, live, old):
    """Apart from retained SHAs, exclude every commit descended from retained history."""
    introduced = live - old
    if not any(not graph[s][1] for s in introduced):
        return set()
    if live.isdisjoint(old):
        return introduced
    children = {}
    for s in introduced:
        for parent in graph[s][1]:
            children.setdefault(parent, []).append(s)
    shared = list(children.keys() & old)
    while shared:
        for child in children.pop(shared.pop(), ()):
            if child in introduced:
                introduced.remove(child)
                shared.append(child)
    return introduced


def _rank_rewrite_trees(name, before, files, groups, cache, no_data):
    original = {e["path"]: e for e in files}
    sample = sorted(groups, key=_content_sample_key)[:MAX_REWRITE_TREES]
    ranked = []
    for tree in sample:
        listing = _complete_files(name, tree, cache)
        if not listing or {e["path"] for e in listing} != original.keys() or len(_substantive_blobs(listing)) < 2:
            continue
        identical = sum(original[e["path"]]["sha"] == e["sha"] for e in listing)
        delta = sum(abs((original[e["path"]].get("size") or 0) - (e.get("size") or 0)) for e in listing)
        ranked.append((-identical, delta, _content_sample_key(tree), tree))
    read = sum(cache.get(tree) is not None for tree in sample)
    if read < len(groups):
        no_data.append(f"rewrite {before[:10]}: read {read} of {len(groups)} candidate tree listings")
    return [row[-1] for row in sorted(ranked)]


# Git transport and local output limits apply to one pinned rewrite comparison.
REWRITE_PACK_BYTES = 32 << 20
REWRITE_EXPANDED_BYTES = 96 << 20
REWRITE_CONTENT_SECONDS = 90
_GIT_OID = re.compile(r"[0-9a-f]{40}")


def _rewrite_pack(name, wants, trees_only, deadline, meter):
    """Read Git protocol v2 sideband data from the fixed GitHub host. No redirects or remote helpers."""
    if (not re.fullmatch(r"[\w.-]+/[\w.-]+", name, re.ASCII) or any(p in (".", "..") for p in name.split("/"))
            or not wants or not all(_GIT_OID.fullmatch(s) for s in wants)):
        raise ValueError("invalid Git request")
    if len(wants) > 100_000:
        raise ValueError("Git want list exceeds size limit")
    def packet(data):
        return f"{len(data)+4:04x}".encode() + data
    args = [b"no-progress", b"ofs-delta"]
    if trees_only:
        args.extend([b"deepen 1", b"filter blob:none"])
    args.extend(b"want " + s.encode("ascii") for s in sorted(wants))
    data = packet(b"command=fetch\n") + b"0001" + b"".join(packet(a + b"\n") for a in args + [b"done"]) + b"0000"
    headers = {"Content-Type": "application/x-git-upload-pack-request", "Git-Protocol": "version=2",
               "User-Agent": "git/repo-date-audit"}
    if TOKEN:
        auth = base64.b64encode(("x-access-token:" + TOKEN).encode()).decode()
        headers["Authorization"] = "Basic " + auth
    timeout = deadline - time.monotonic()
    if timeout <= 0:
        raise TimeoutError("content deadline")
    conn = http.client.HTTPSConnection("github.com", timeout=timeout)
    try:
        meter["requests"] += 1
        conn.request("POST", f"/{name}.git/git-upload-pack", data, headers)
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"upload-pack HTTP {response.status}")
        raw = bytearray()
        while True:
            remaining = meter["limit"] - meter["bytes"]
            timeout = deadline - time.monotonic()
            if remaining <= 0 or timeout <= 0:
                raise ValueError("content transfer limit")
            if conn.sock is not None:
                conn.sock.settimeout(timeout)
            block = response.read(min(65536, remaining))
            if not block:
                break
            meter["bytes"] += len(block)
            raw.extend(block)
        pack = bytearray()
        in_pack = False
        pos = 0
        while pos < len(raw):
            prefix = raw[pos:pos + 4]
            if not re.fullmatch(b"[0-9a-fA-F]{4}", prefix):
                raise ValueError("invalid Git packet")
            size = int(prefix, 16)
            pos += 4
            if size <= 2:
                if in_pack:
                    break
                continue
            if size < 5 or pos + size - 4 > len(raw):
                raise ValueError("incomplete Git packet")
            line = raw[pos:pos + size - 4]
            pos += size - 4
            if in_pack:
                if line[:1] == b"\x01":
                    pack.extend(line[1:])
                elif line[:1] != b"\x02":
                    raise ValueError("Git pack refused")
            elif line == b"packfile\n":
                in_pack = True
        if not pack.startswith(b"PACK"):
            raise ValueError("missing Git pack")
        return pack
    finally:
        conn.close()


@contextmanager
def _bare_pack_reader(name, deadline, meter):
    # Explicit cwd; ignore repository overrides, global config, templates and replace objects.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_REPLACE_OBJECTS="1",
               GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1")
    with tempfile.TemporaryDirectory(prefix="bdscan_content_") as tmp:
        def git(args, data=b"", limit=8 << 20):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("content deadline")
            with tempfile.TemporaryFile() as src:
                src.write(data)
                src.seek(0)
                with subprocess.Popen(["git", "--no-lazy-fetch", "-c", "core.hooksPath=" + os.devnull, *args],
                                      cwd=tmp, env=env, stdin=src, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL) as proc:
                    timer = threading.Timer(remaining, proc.kill)
                    timer.start()
                    try:
                        out = proc.stdout.read(limit + 1)
                        if len(out) > limit:
                            raise ValueError("Git output limit")
                        if proc.wait(timeout=max(0.01, deadline - time.monotonic())):
                            raise ValueError("local Git object unavailable")
                        return out
                    finally:
                        timer.cancel()
                        if proc.poll() is None:
                            proc.kill()

        def install(wants, trees_only):
            pack = _rewrite_pack(name, wants, trees_only, deadline, meter)
            git(["index-pack", "--threads=1", "--stdin"], pack)

        git(["init", "--bare", "--quiet", "--template="])
        yield git, install


def _pack_blob_bodies(git, blobs):
    ids = sorted(blobs)
    query = b"".join(s.encode() + b"\n" for s in ids)
    sizes = git(["cat-file", "--batch-check"], query).splitlines()
    total = 0
    if len(sizes) != len(ids):
        raise ValueError("incomplete Git blob headers")
    for sha, line in zip(ids, sizes):
        oid, typ, size = line.split()
        if oid != sha.encode() or typ != b"blob" or not size.isdigit():
            raise ValueError("unexpected Git object")
        if int(size) > 4 << 20:
            raise ValueError("individual blob exceeds 4 MiB")
        total += int(size)
    if total > REWRITE_EXPANDED_BYTES:
        raise ValueError("expanded blob size limit")
    raw = git(["cat-file", "--batch"], query, total + sum(len(s) + 2 for s in sizes))
    pos = 0
    for sha, header in zip(ids, sizes):
        if not raw.startswith(header + b"\n", pos):
            raise ValueError("Git blob header mismatch")
        pos += len(header) + 1
        size = int(header.rsplit(b" ", 1)[1])
        body = raw[pos:pos+size]
        pos += size
        if len(body) != size or raw[pos:pos+1] != b"\n":
            raise ValueError("incomplete Git blob")
        pos += 1
        yield sha, body


def _read_rewrite_trees(name, commits, no_data, *, sources=None, known_paths=(), meter=None, seconds=REWRITE_CONTENT_SECONDS):
    """Materialize only bare Git objects. Object text and path bytes never enter Git argument parsing."""
    if not commits or not all(_GIT_OID.fullmatch(oid) for pair in commits.items() for oid in pair):
        return {}
    deadline = time.monotonic() + min(seconds, REWRITE_CONTENT_SECONDS)
    if meter is None:
        meter = {"bytes": 0, "requests": 0, "limit": REWRITE_PACK_BYTES}
    result = {}
    try:
        with _bare_pack_reader(name, deadline, meter) as (git, install):
            install(set(commits.values()), True)
            query = b"".join(oid.encode() + b"^{tree}\n" for oid in commits.values())
            roots = git(["cat-file", "--batch-check"], query).splitlines()
            if len(roots) != len(commits) or any(row.split()[:2] != [tree.encode(), b"tree"]
                                                  for tree, row in zip(commits, roots)):
                raise ValueError("commit does not name expected tree")
            listings = {}
            path_bytes = 0
            for tree in commits:
                raw = git(["ls-tree", "-rz", "--full-tree", tree])
                path_bytes += len(raw)
                if path_bytes > REWRITE_EXPANDED_BYTES:
                    raise ValueError("tree listing limit")
                listing = {}
                for record in raw.split(b"\0"):
                    if not record:
                        continue
                    header, path = record.split(b"\t", 1)
                    mode, kind, oid = header.split(b" ")
                    if mode not in (b"100644", b"100755") or kind != b"blob":
                        continue
                    sha = oid.decode("ascii")
                    if not _GIT_OID.fullmatch(sha):
                        raise ValueError("invalid blob id")
                    path = path.decode("utf-8", "surrogateescape")
                    if path in listing:
                        raise ValueError("ambiguous Git path")
                    if _project_file(path, sha):
                        listing[path] = sha
                listings[tree] = listing
            # An addition matters only if it distinguishes a possible original. Keep
            # its path and object identity, but never download unrelated added bodies.
            relevant = set(known_paths)
            for tree in (listings if sources is None else sources & listings.keys()):
                relevant.update(listings[tree])
            blobs = {sha for listing in listings.values() for path, sha in listing.items() if path in relevant}
            if blobs:
                install(blobs, False)
            hashes = {}
            if blobs:
                for sha, body in _pack_blob_bodies(git, blobs):
                    norm = sha if b"\0" in body else _norm_blob_hash(body)
                    hashes[sha] = (norm, len(body))
            for tree, listing in listings.items():
                result[tree] = [dict(path=path, sha=sha, norm=hashes[sha][0], size=hashes[sha][1]) if sha in hashes
                                else dict(path=path, sha=sha) for path, sha in listing.items()]
    except (OSError, ValueError, http.client.HTTPException, subprocess.SubprocessError) as exc:
        no_data.append(f"rewrite Git content: read {len(result)} of {len(commits)} trees ({type(exc).__name__}: {exc}); bounded REST fallback")
    return result


_github_pack = _rewrite_pack


def _pair_graph(graph, old, new):
    # Dangling tips often exist only in the pinned REST pages. Their parent links
    # can establish shared ancestry without another download or an orphan comparison.
    graph = graph or {}
    supplement = _rest_commit_graph(c for c in itertools.chain(old, new) if c["sha"] not in graph)
    return ChainMap(graph, supplement) if supplement else graph


def _prime_rewrite_content(name, old, new, graph, cache, no_data, store, direction, observed, bounds):
    """Fetch one representative commit per eligible tree, including possible earlier originals."""
    if api is not _github_api and _rewrite_pack is _github_pack:
        return
    graph = _pair_graph(graph, old, new)
    before, after = old[0]["sha"], new[0]["sha"]
    left, right = _reachable(graph, before), _reachable(graph, after)
    if before in right:
        return
    live_closed = right.issubset(graph)
    independent = _independent_history(graph, right, left) if live_closed else right - left
    if live_closed and not independent:
        return
    latest = max(commit_dates(c)[1] for c in old)
    candidates = {s: graph[s] for s in independent if s in graph and len(graph[s]) >= 4
                  and graph[s][0] < latest - 30 * DAY}
    for c in new:
        ad, cd, _ = commit_dates(c)
        if cd < latest - 30 * DAY and (not live_closed or c["sha"] in independent):
            candidates[c["sha"]] = (cd, (), ad, c["commit"]["tree"]["sha"])
    # The cleanup reference can only be on this bounded first-parent chain. An
    # unordered cross-ref match can produce a note, but cannot justify a bulk proof search.
    possible = {}
    oid = before
    by_sha = {c["sha"]: c for c in old}
    for _ in range(MAX_CLEANUP_SNAPSHOTS):
        possible[(observed.get(oid), bounds.get(oid))] = oid
        parents = graph[oid][1] if oid in graph else [p["sha"] for p in by_sha.get(oid, {}).get("parents", [])]
        if len(parents) != 1:
            break
        oid = parents[0]
    candidates = {s: entry for s, entry in candidates.items() if
                  any(direction(ref, s) == "forward" for ref in possible.values())}
    if not candidates:
        return
    pins = {e[3]: s for s, e in candidates.items()}
    times = {int(e[0]) for e in candidates.values()}
    sources = {}
    for sha in left:
        e = graph.get(sha)
        if e and len(e) >= 4 and any(int(e[0]) + i in times for i in (-1, 0, 1)):
            sources[e[3]] = sha
    for i, c in enumerate(old):
        if i < MAX_CLEANUP_SNAPSHOTS or any(int(commit_dates(c)[1]) + j in times for j in (-1, 0, 1)):
            sources[c["commit"]["tree"]["sha"]] = c["sha"]
    pins.update(sources)
    if not all(isinstance(s, str) and _GIT_OID.fullmatch(s) for pair in pins.items() for s in pair):
        return
    objects = (store.read(name, pins, sources.keys(), no_data) if store else
               _read_rewrite_trees(name, pins, no_data, sources=sources.keys()))
    cache.update(objects)
    cache[_GIT_TREES] = objects


class _RewriteContentStore:
    """Reuse immutable content across rewrite and dangling jobs within one repository scan."""
    def __init__(self):
        self.lock = threading.Lock()
        self.trees = {}
        self.entries = 0
        self.meter = {"bytes": 0, "requests": 0}
        self.seconds_left = 120.0

    def read(self, name, pins, sources, no_data, known_paths=()):
        with self.lock:
            found = {t: self.trees[t] for t in pins.keys() & self.trees.keys()}
            missing = {t: oid for t, oid in pins.items() if t not in found}
            if missing:
                start = time.monotonic()
                self.meter["limit"] = min(128 << 20, self.meter["bytes"] + REWRITE_PACK_BYTES)
                if self.seconds_left <= 0 or self.meter["bytes"] >= self.meter["limit"]:
                    no_data.append(f"rewrite Git content: read {len(found)} of {len(pins)} trees; repository limit")
                    return found
                known_paths = set(known_paths) | {e["path"] for tree in sources & found.keys() for e in found[tree]}
                fresh = _read_rewrite_trees(name, missing, no_data, sources=sources, known_paths=known_paths,
                                            meter=self.meter, seconds=self.seconds_left)
                self.seconds_left -= time.monotonic() - start
                # A later reference may need paths that were irrelevant to this comparison.
                reusable = {t: rows for t, rows in fresh.items() if all("norm" in row for row in rows)}
                count = sum(len(entries) for entries in reusable.values())
                if self.entries + count > 100_000:
                    self.trees.clear()
                    self.entries = 0
                if count <= 100_000:
                    self.trees.update(reusable)
                    self.entries += count
                found.update(fresh)
            return found


_GIT_TREES = object()
_NORM_CACHE = object()


def _git_matches(cache, old, new):
    """All original project paths must survive. Extra paths provide no credit."""
    trees = cache.get(_GIT_TREES, {})
    if old not in trees or new not in trees:
        return None
    left = trees[old]
    if len({e["norm"] for e in left if (e.get("size") or 0) >= 16 and e.get("norm")}) < 2:
        return None
    right = {e["path"]: e for e in trees[new]}
    matched = 0
    for e in left:
        other = right.get(e["path"])
        if other and (e["sha"] == other["sha"] or (e.get("norm") and e["norm"] == other.get("norm"))):
            matched += 1
    return matched, len(left), len(left)


class _ReplacedHistory:
    """Dates from the complete pinned before-history, including retained ancestors and reverts."""

    def __init__(self, name, old, graph, page_size, no_data, store=None):
        self.name = name
        self.old = old
        self.graph = graph or {}
        self.page_size = page_size
        self.no_data = no_data
        self.store = store
        self.states = None
        self.loaded = False
        self.rest_trees = 0
        self.exact_restorations = set()
        self.notes = []

    def unavailable(self, reason):
        note = f"rewrite {self.old[0]['sha'][:10]}: first appearance unavailable ({reason}); proof withheld"
        if note not in self.no_data:
            self.no_data.append(note)

    def load(self):
        if self.loaded:
            return self.states
        self.loaded = True
        graph = _pair_graph(self.graph, self.old, [])
        tip = self.old[0]["sha"]
        reachable = _reachable(graph, tip)
        if all(s in graph and len(graph[s]) >= 4 and graph[s][3] for s in reachable):
            self.states = {s: (graph[s][3], graph[s][0], graph[s][2]) for s in reachable}
        else:
            # A short pinned page enumerates the whole history, even for clients
            # which omit parent headers. A named but absent parent is a real gap.
            records = {c["sha"]: c for c in self.old}
            missing_parent = any(p["sha"] not in records for c in self.old for p in c.get("parents", []))
            if len(self.old) >= self.page_size or missing_parent or not reachable.issubset(records):
                self.unavailable("incomplete replaced ancestry")
                return None
            self.states = {s: (c["commit"]["tree"]["sha"], commit_dates(c)[1], commit_dates(c)[0])
                           for s, c in records.items()}
        self.parents = {sha: graph[sha][1] if sha in graph else [] for sha in self.states}
        if any(p not in self.states for parents in self.parents.values() for p in parents):
            self.unavailable("missing merge or first-parent history")
            self.states = None
            return None
        # On a linear chain with strictly increasing dates, the earliest timestamp
        # identifies the first occurrence. Otherwise use actual ancestry.
        self.needs_topology = (sum(not ps for ps in self.parents.values()) != 1 or
                               any(len(ps) > 1 or any(self.states[p][1] >= self.states[sha][1] for p in ps)
                                   for sha, ps in self.parents.items()))
        if self.needs_topology:
            try:
                self.order = tuple(TopologicalSorter(self.parents).static_order())
            except CycleError:
                self.unavailable("cyclic ancestry")
                self.states = None
                return None
        self.repeated = set()
        self.unique_origin = {}
        self.exact = {}
        for tree, cd, ad in self.states.values():
            if tree in self.exact:
                self.repeated.add(tree)
            prev = self.exact.get(tree, (cd, ad))
            self.exact[tree] = min(prev[0], cd), min(prev[1], ad)
        return self.states

    def first_in_ancestry(self, matched_trees):
        # A merge can bring in two independent copies. A timestamp cannot order them.
        # Propagate even across commits deleting the content, so a later re-add is
        # still descended from the first appearance.
        seen = set()
        origin = None
        for sha in self.order:
            if any(parent in seen for parent in self.parents[sha]):
                seen.add(sha)
            elif self.states[sha][0] in matched_trees:
                if origin is not None:
                    self.unavailable("independent introductions on merged branches")
                    return None
                origin = sha
                seen.add(sha)
        return origin

    def exact_shifts(self, oid, candidate, dc, da):
        if not self.load() or oid not in self.states:
            return 0, 0
        tree, cd, ad = self.states[oid]
        if self.restoration(oid, cd + dc, ad + da):
            self.exact_restorations.add((oid, candidate))
            return 0, 0
        if self.needs_topology and tree in self.repeated:
            if tree not in self.unique_origin:
                self.unique_origin[tree] = self.first_in_ancestry({tree})
            if self.unique_origin[tree] is None:
                return 0, 0
        first_cd, first_ad = self.exact[tree]
        author_shift = da + ad - first_ad
        if author_shift >= -1:
            # Owner decision 2026-12-11: an unchanged author date is not proof (restoring a pre-rebase original
            # moves only the committer clock), EXCEPT a committer date moved back to more than a day before the
            # copy's own author date: no honest workflow commits a change long before it was authored.
            if cd + dc < ad + da - DAY:
                return dc + cd - first_cd, 0
            return 0, 0
        return dc + cd - first_cd, author_shift

    def restoration(self, oid, new_cd, new_ad):
        """A refreshed committer clock can move back when a local original is restored."""
        _, old_cd, old_ad = self.states[oid]
        if abs(old_ad - new_ad) <= 1 and new_ad <= new_cd < old_cd:
            note = (f"rewrite {self.old[0]['sha'][:10]}: matched {oid[:10]} keeps its author date; "
                    "the earlier committer date is consistent with restoring a pre-rebase commit")
            if note not in self.notes:
                self.notes.append(note)
            return True
        return False

    def content(self, reference, candidate_tree, cache, count, raw_paths=None):
        """Earliest old committer date at which all witnessed path/content pairs coexist.
        An ambiguous introduction or inverted clock cannot establish a unique dated origin.
        """
        states = self.load()
        if not states or reference["sha"] not in states:
            return None
        tree, cd, _ = states[reference["sha"]]
        first = (cd, reference["sha"])
        matched_trees = {tree, candidate_tree}
        earlier = {}
        for sha, (t, when, _) in states.items():
            if t in matched_trees:
                first = min(first, (when, sha))
            elif t not in earlier or (when, sha) < earlier[t]:
                earlier[t] = when, sha
        if not self.needs_topology:
            earlier = {t: v for t, v in earlier.items() if v < first}
        def dated_origin():
            if not self.needs_topology:
                return first
            origin = self.first_in_ancestry(matched_trees)
            if origin is None:
                return None
            if states[origin][1] > first[0]:
                self.unavailable("inverted dates on matching old states")
                return None
            return states[origin][1], origin

        if not earlier:
            return dated_origin()

        def files(t):
            if t not in cache:
                if self.rest_trees >= MAX_REWRITE_TREES:
                    return None
                self.rest_trees += 1
            rows = _complete_files(self.name, t, cache)
            return None if rows is None else {e["path"]:e for e in rows if _project_file(e["path"], e["sha"])}

        ref = files(tree)
        new = files(candidate_tree)
        if ref is None or new is None:
            self.unavailable("unread matched tree")
            return None
        evidence = {}
        for path in ref.keys() & new.keys():
            if raw_paths is not None:
                match = (path, ref[path]["sha"]) in raw_paths
            else:
                match = _same_blob_content(self.name, ref[path], new[path], cache)
            if match:
                evidence[path] = ref[path]
        if not evidence or len(evidence) != count:
            self.unavailable("incomplete matched paths")
            return None
        pins = {t:v[1] for t,v in earlier.items() if t not in cache}
        if pins and (api is _github_api or _rewrite_pack is not _github_pack) and all(
                _GIT_OID.fullmatch(oid) for pair in pins.items() for oid in pair):
            if self.store is None:
                self.store = _RewriteContentStore()
            cache.update(self.store.read(self.name, pins, set(), self.no_data, known_paths=evidence))
        for t, record in sorted(earlier.items(), key=lambda item: item[1]):
            rows = files(t)
            if rows is None:
                self.unavailable("unread ancestor tree or REST tree limit")
                return None
            if not evidence.keys() <= rows.keys():
                continue
            outcomes = [_same_blob_content(self.name, entry, rows[path], cache) for path, entry in evidence.items()]
            if False in outcomes:
                continue
            if None in outcomes:
                self.unavailable("unread ancestor blobs")
                return None
            if not self.needs_topology:
                return record
            first = min(first, record)
            matched_trees.add(t)
        return dated_origin()

    def dated_match(self, rule, reference, candidate_tree, cache, count, total, candidate,
                    new_cd, new_ad, direction, min_days, raw_paths=None):
        if (reference["sha"], candidate) in self.exact_restorations:
            return None
        origin = self.content(reference, candidate_tree, cache, count, raw_paths)
        if origin is None:
            return None
        old_cd, oid = origin
        order = direction(oid, candidate)
        shift = new_cd - old_cd
        if order == "exempt" or shift >= -min_days * DAY:
            return None
        self.restoration(reference["sha"], new_cd, new_ad)
        description = "identical file blobs" if raw_paths is not None else "whitespace-normalized files"
        qualifier = " (delivery order unknown)" if order == "unknown" else ""
        note = (f"{rule} {count}/{total} {description} match. First matching snapshot in replaced history "
                f"{oid[:10]} is dated {day(old_cd)}; {candidate[:10]} is dated {day(new_cd)}, "
                f"{-shift / DAY:,.1f} days earlier{qualifier}. Content similarity is not proof; corroboration withheld.")
        return oid, shift, note


def _same_blob_content(name, a, b, cache):
    if b is None:
        return False
    if a["sha"] == b["sha"]:
        return True
    x = _blob_content_digest(name, a, cache)
    y = _blob_content_digest(name, b, cache)
    return x == y if x and y else None


def _blob_content_digest(name, e, cache):
    hashes = cache.setdefault(_NORM_CACHE, {})
    if "norm" in e:
        return e["norm"]
    oid = e["sha"]
    if oid not in hashes:
        if len(hashes) >= 2 * NORM_BLOB_MAX_FILES or (e.get("size") or 0) > NORM_BLOB_MAX_SIZE:
            return None
        row = api(f"/repos/{name}/git/blobs/{oid}")
        value = base64.b64decode(row["content"]) if isinstance(row, dict) and row.get("content") else None
        hashes[oid] = _norm_blob_hash(value) if value and b"\0" not in value else oid if value else None
    return hashes[oid]



def _reference_closer(name, reference, candidate, original, cache, no_data):
    """A tie (e.g. a path filter removed the distinguishing files) cannot support a shift."""
    if original == candidate or original == reference:
        return False
    def files(tree):
        rows = _complete_files(name, tree, cache)
        return None if rows is None else {e["path"]: e for e in rows if _project_file(e["path"], e["sha"])}
    ref, new, source = map(files, (reference, candidate, original))
    if ref is None or new is None or source is None:
        no_data.append(f"rewrite {candidate[:10]}: possible original content unavailable")
        return False
    advantage = 0
    for path, state in new.items():
        r, o = ref.get(path), source.get(path)
        if (r and r["sha"]) == (o and o["sha"]):
            continue  # identical alternatives cannot distinguish a copy
        mr, mo = _same_blob_content(name, state, r, cache), _same_blob_content(name, state, o, cache)
        if mr is None or mo is None:
            no_data.append(f"rewrite {candidate[:10]}: relative content comparison incomplete")
            return False
        advantage += int(mr) - int(mo)
    return advantage > 0


def _deep_normalized_pair(name, old, after, records, graph, direction, cache, no_data, old_page_size, history, rule):
    """Search distinct, date-qualified trees. Report full orphan content matches as notes."""
    graph = _pair_graph(graph, old, records)
    before = old[0]["sha"]
    live = _reachable(graph, after)
    old_history = _reachable(graph, before)
    live_closed = live.issubset(graph)
    if before in live:
        return None
    independent = _independent_history(graph, live, old_history) if live_closed else live - old_history
    if live_closed and not independent:
        return None
    entries = {s: (graph[s][0], graph[s][2], graph[s][3]) for s in independent
               if s in graph and len(graph[s]) >= 4 and graph[s][3]}
    for c in records:
        sha = c["sha"]
        if sha not in old_history and (not live_closed or sha in independent):
            ad, cd, _ = commit_dates(c)
            entries[sha] = cd, ad, c["commit"]["tree"]["sha"]
    latest = max(commit_dates(c)[1] for c in old)
    qualified = {s: row for s, row in entries.items() if row[0] < latest - 30 * DAY}
    if not qualified:
        return None
    if len(old) >= old_page_size and not old_history.issubset(graph):
        # An unread old commit could be a date-preserving original.
        no_data.append(f"rewrite {before[:10]}: incomplete original history for deep content pairing")
        return None
    reference = _rewrite_reference(name, old, records, set(), live | entries.keys(), cache, no_data,
                                   candidate_floor=min(cd for cd, _, _ in qualified.values()))
    if reference is None or reference["sha"] in live or reference["sha"] in entries:
        return None
    cd_old = commit_dates(reference)[1]
    old_tree = reference["commit"]["tree"]["sha"]
    groups = {}
    for sha, (cd, ad, tree) in qualified.items():
        if cd >= cd_old - 30 * DAY or direction(reference["sha"], sha) != "forward":
            continue
        groups.setdefault(tree, []).append(sha)
    if not groups:
        return None
    files = _complete_files(name, old_tree, cache)
    if not files or len(_substantive_blobs(files)) < 2:
        return None
    bulk = cache.get(_GIT_TREES, {})
    over_git = old_tree in bulk and groups.keys() <= bulk.keys()
    if over_git and len({e["norm"] for e in files if (e.get("size") or 0) >= 16 and e.get("norm")}) < 2:
        return None
    if not over_git and len(files) > NORM_BLOB_MAX_FILES:
        no_data.append(f"rewrite {before[:10]}: read 0 of {len(files)} files for deep normalization; "
                       f"complete comparison exceeds the {NORM_BLOB_MAX_FILES}-file limit")
        return None
    ranked = list(groups) if over_git else _rank_rewrite_trees(name, before, files, groups, cache, no_data)
    # Only consult messages for a content-confirmed state with a potential preserved original.
    originals = {s: (graph[s][0], graph[s][2]) for s in old_history if s in graph and len(graph[s]) >= 3}
    for c in old:
        ad, cd, _ = commit_dates(c)
        originals[c["sha"]] = cd, ad
    by_time = {}
    for s, (cd, ad) in originals.items():
        by_time.setdefault((int(cd), int(ad)), []).append(s)
    messages = {c["sha"]: c["commit"]["message"] for c in [*old, *records]}
    reads = 0

    def message(oid):
        nonlocal reads
        if oid not in messages and reads < MAX_TWIN_MESSAGE_READS:
            reads += 1
            row = api(f"/repos/{name}/git/commits/{oid}")
            messages[oid] = row.get("message") if isinstance(row, dict) and row.get("sha") == oid else None
        msg = messages.get(oid)
        return _message_without_trailers(msg) if isinstance(msg, str) else None

    def nearby_buckets(sha):
        cd, ad, _ = entries[sha]
        return ((int(cd) + i, int(ad) + j) for i in (-1, 0, 1) for j in (-1, 0, 1))

    old_trees = {s: graph[s][3] for s in old_history if s in graph and len(graph[s]) >= 4}
    old_trees.update((c["sha"], c["commit"]["tree"]["sha"]) for c in old)

    def distinct_from_originals(sha):
        cd, ad, _ = entries[sha]
        for bucket in nearby_buckets(sha):
            for oid in by_time.get(bucket, ()):
                old_cd, old_ad = originals[oid]
                if abs(cd - old_cd) > 1 or abs(ad - old_ad) > 1:
                    continue
                left, right = message(oid), message(sha)
                if left is None or right is None:
                    no_data.append(f"rewrite {before[:10]}: original or candidate message unread for {sha[:10]}")
                    return False
                if left == right:
                    original = old_trees.get(oid)
                    if not original or not _reference_closer(name, old_tree, entries[sha][2], original, cache, no_data):
                        return False
        return True

    for tree in (ranked if over_git else ranked[:MAX_NORMALIZED_TREES]):
        matched, compared, total = _normalized_blob_overlap(name, old_tree, tree, complete=True, tree_cache=cache)
        if matched != total or compared != total or matched < 2:
            continue
        if not live.issubset(graph):
            # A pinned REST page proves membership, but it cannot prove the reference was removed.
            if compare_ancestry(name, reference["sha"], after) not in ("orphan", "behind", "diverged"):
                continue
        family = groups[tree]
        # Start with candidates having no possible date-preserving original; break ties by keyed hash.
        ordered = sorted(family, key=lambda s: (any(k in by_time for k in nearby_buckets(s)), _content_sample_key(s)))
        for sha in ordered[:MAX_TWIN_MESSAGE_READS]:
            if distinct_from_originals(sha) and compare_ancestry(name, sha, before) == "orphan":
                cd, ad, _ = entries[sha]
                match = history.dated_match(rule, reference, tree, cache, matched, total, sha, cd, ad, direction, 30)
                if match:
                    origin, shift, note = match
                    return origin, (shift, matched, total, sha), note
        if len(family) > MAX_TWIN_MESSAGE_READS:
            no_data.append(f"rewrite {before[:10]}: read {MAX_TWIN_MESSAGE_READS} of {len(family)} candidate states for tree {tree[:10]}")
    if not over_git and len(ranked) > MAX_NORMALIZED_TREES:
        no_data.append(f"rewrite {before[:10]}: read {MAX_NORMALIZED_TREES} of {len(ranked)} shortlisted trees for normalization")
    return None


def _deep_rewrite_candidates(name, new, sample, old, no_data):
    """Return additional pinned records for both exact and normalized comparisons."""
    if len(new) < PAIR_DEPTH:
        return []
    old_members = {c["sha"] for c in old} | {p["sha"] for c in old for p in c.get("parents", [])}
    by_sha = {c["sha"]: c for c in sample}
    by_sha.update((c["sha"], c) for c in new)
    parents = {sha: (None, [p["sha"] for p in c.get("parents", [])]) for sha, c in by_sha.items()}
    reachable = _reachable(parents, new[0]["sha"], stop=old_members)
    new_shas = {c["sha"] for c in new}
    extra = {c["sha"]: c for c in sample
             if c["sha"] not in new_shas and c["sha"] in reachable}
    if reachable - by_sha.keys() or any("parents" not in c for c in new):
        # History outside the connected sample. Read the next and last pages pinned to
        # THIS event tip. Never borrow a same-looking commit from another branch.
        path = f"/repos/{name}/commits?sha={new[0]['sha']}&per_page={PAIR_DEPTH}&page="
        page, headers = api(path + "2", headers=True)
        pages = list(page or [])
        last = re.search(r'[?&]page=(\d+)>; rel="last"', (headers or {}).get("Link", ""))
        if last and int(last[1]) > 2:
            end = int(last[1])
            indices = range(3, end + 1)
            if end > MAX_PAIR_REST_PAGES:
                indices = sorted(indices, key=lambda i: _content_sample_key(f"{new[0]['sha']}:{i}"))[:MAX_PAIR_REST_PAGES - 2]
            read = 1 + int(bool(page))
            for i in indices:
                rows = api(path + str(i)) or []
                pages.extend(rows)
                read += bool(rows)
            if read < end:
                no_data.append(f"rewrite {new[0]['sha'][:10]}: git ancestry unavailable; REST read {read} of {end} pinned pages")
        for c in pages:
            if c["sha"] not in old_members and c["sha"] not in new_shas:
                extra[c["sha"]] = c
    return list(extra.values())


def _graph_twin_shifts(name, before, after, graph, records, no_data):
    """None means incomplete graph; an empty list means no confirmed backward pair."""
    if not graph or before not in graph or after not in graph:
        return None
    old = _reachable(graph, before)
    new = _reachable(graph, after)
    if any(s not in graph or len(graph[s]) < 4 or not graph[s][3] for side in (old, new) for s in side):
        return None

    def by_tree(side):
        groups = {}
        for oid in side:
            tree = graph[oid][3]
            if tree != EMPTY_TREE_SHA:
                groups.setdefault(tree, []).append(oid)
        return groups

    removed, added = by_tree(old - new), by_tree(new - old)
    messages = {c["sha"]: c["commit"]["message"] for c in records
                if isinstance(c.get("commit", {}).get("message"), str)}
    reads = 0
    incomplete = False
    shifts = []

    def unique_by_message(side):
        result = {}
        for oid in side:
            msg = messages[oid]
            result[msg] = None if msg in result else oid
        return result

    for tree in sorted(removed.keys() & added.keys(), key=_content_sample_key):
        left, right = removed[tree], added[tree]
        latest_c = max(graph[s][0] for s in left)
        latest_a = max(graph[s][2] for s in left)
        right = [s for s in right if graph[s][0] < latest_c - DAY or graph[s][2] < latest_a - DAY]
        if not right:
            continue
        # Other added commits cannot have shifted backward; keep all possible originals.
        missing = [s for side in (left, right) for s in side if s not in messages]
        if len(missing) > MAX_TWIN_MESSAGE_READS - reads:
            incomplete = True
            continue
        for oid in missing:
            reads += 1
            row = api(f"/repos/{name}/git/commits/{oid}")
            if (isinstance(row, dict) and row.get("sha") == oid and (row.get("tree") or {}).get("sha") == tree
                    and isinstance(row.get("message"), str)):
                messages[oid] = row["message"]
        if any(s not in messages for s in missing):
            incomplete = True
            continue
        # Repeated identical checkpoints do not identify a particular change. A unique
        # message on each side of this tree avoids pairing it to the wrong occurrence.
        originals = unique_by_message(left)
        replacements = unique_by_message(right)
        for msg in originals.keys() & replacements.keys():
            o, n = originals[msg], replacements[msg]
            if o and n:
                dc = graph[n][0] - graph[o][0]
                da = graph[n][2] - graph[o][2]
                if min(dc, da) < -DAY:
                    shifts.append((o, n, dc, da))
    if incomplete:
        no_data.append(f"rewrite {before[:10]} to {after[:10]}: candidate messages unavailable or beyond {MAX_TWIN_MESSAGE_READS}-read limit")
    return shifts


def pair_rewrite(name, before_sha, after_sha, ref, event_time, kind="force_push", earliest_seen=None, earliest_present=None, default_sample=(), graph=None, no_data=None, content_store=None):
    """Compare exact twins across full pinned graphs, falling back to bounded REST history.
    Checks BOTH committer and author dates (Bypass 2), deeper depth (Bypass 7),
    and falls back to blob-set overlap when tree/message were perturbed (Bypass 3).
    Direction is judged STRICTLY from GitHub's arrival clock (`earliest_seen`), NEVER from
    caller-supplied committer dates."""
    earliest_seen = earliest_seen or {}
    earliest_present = earliest_present or {}
    no_data = [] if no_data is None else no_data
    old = api(f"/repos/{name}/commits?sha={before_sha}&per_page={PAIR_DEPTH}") or []
    new = api(f"/repos/{name}/commits?sha={after_sha}&per_page={PAIR_DEPTH}") or []
    if not old or not new:
        return {"readable": False}

    key = lambda c: (c["commit"]["tree"]["sha"], c["commit"]["message"])
    graph_pairs = _graph_twin_shifts(name, before_sha, after_sha, graph, old + new + list(default_sample), no_data)
    extra = _deep_rewrite_candidates(name, new, default_sample, old, no_data) if graph_pairs is None else []
    old_keys = {key(c) for c in old}
    deep = [c for c in extra if key(c) in old_keys]
    deep_shas = {c["sha"] for c in deep}
    exact_new = new + deep
    bounds = _ancestor_bounds(old + new + extra, earliest_present, earliest_seen)
    c17_proofs = _check_future_vs_server(old + new, bounds)
    new_shas = {n["sha"] for n in exact_new}
    olds = {key(c): c for c in old if c["sha"] not in new_shas and c["commit"]["tree"]["sha"] != EMPTY_TREE_SHA}

    comm_shifts, auth_shifts = [], []
    unk_comm, unk_auth = [], []
    ev_t = ts(event_time)
    aligned = _aligned_copies(old, new)
    originals = {c["sha"]: c["commit"]["tree"]["sha"] for c in old}
    identical = _same_tree_copies(new, aligned, originals)
    old_sha_set = {c["sha"] for c in old}
    history = _ReplacedHistory(name, old, graph, PAIR_DEPTH, no_data, content_store)
    if graph_pairs is None:
        pairs = []
        for n in exact_new:
            o = olds.get(key(n))
            if o and n["sha"] not in old_sha_set:
                oa, oc, _ = commit_dates(o)
                na, nc, _ = commit_dates(n)
                if min(nc - oc, na - oa) < -DAY:
                    pairs.append((o["sha"], n["sha"], nc - oc, na - oa))
    else:
        pairs = graph_pairs
    for osha, nsha, dc, da in pairs:
        direction = _rewrite_direction(
            osha, nsha, earliest_seen, old_tip_sha=before_sha, new_tip_sha=after_sha,
            is_direct_transition=True, same_ref_ev_ts=ev_t, existed_by=bounds,
        )
        if direction == "exempt":
            continue
        if direction == "forward" and nsha in deep_shas:
            # The putative original must actually have been removed by this event.
            original = compare_ancestry(name, osha, after_sha)
            if original in ("ahead", "identical"):
                continue
            if original not in ("diverged", "behind", "orphan"):
                direction = "unknown"
        if direction == "forward" and graph_pairs is None and len(old) >= PAIR_DEPTH:
            # The candidate may be an ancestor outside our sampled page.
            ancestry = compare_ancestry(name, nsha, before_sha)
            if ancestry in ("identical", "ahead"):
                continue
            if ancestry not in ("diverged", "behind", "orphan"):
                direction = "unknown"
        if direction == "forward":
            dc, da = history.exact_shifts(osha, nsha, dc, da)
            if dc < -DAY:
                comm_shifts.append(dc)
            if da < -DAY:
                auth_shifts.append(da)
        else:
            if dc < -DAY:
                unk_comm.append(dc)
            if da < -DAY:
                unk_auth.append(da)

    back_comm = [s for s in comm_shifts if s < -DAY]
    back_auth = [s for s in auth_shifts if s < -DAY]

    # Blob-overlap fallback (Bypass 3) + whitespace-normalized orphan check (Roadmap #2 / N6):
    # Exclude boilerplate-only files (LICENSE, .gitignore, etc.) and require confirmed 404 ('orphan')
    # from compare_ancestry() so network/HTTP errors never fabricate orphan_rewrite=True (Codex Finding #6).
    old_shas = {o["sha"] for o in old}
    blob_back = []
    norm_back = []
    content_notes = []
    tag = "B1" if kind == "force_push" else "B2"
    dir_unknown_notes = []
    if unk_comm or unk_auth:
        shift_d = -min(unk_comm or unk_auth) / DAY
        cnt = len(unk_comm or unk_auth)
        dir_unknown_notes.append(
            f"B1-DIR {ref.split('/')[-1]} ({kind} {event_time[:10]}): {cnt} commit(s) with identical tree & message differ by {shift_d:,.0f} days: "
            f"rewrite, direction unknown (target SHA already arrived earlier on GitHub, old SHA arrival unlogged)"
        )
    relocated = None
    content_before = before_sha
    if not back_comm and not back_auth and before_sha not in new_shas:
        old_tip = old[0]
        _, old_cd, _ = commit_dates(old_tip)
        def direction(oid, nid):
            return _rewrite_direction(oid, nid, earliest_seen, before_sha, after_sha, is_direct_transition=True,
                                      same_ref_ev_ts=ev_t, existed_by=bounds)
        def blob_direction(n):
            return direction(old_tip["sha"], n["sha"])
        # Preserve the shallow rules (including small projects) on their original population.
        # The separate full-history search below requires complete, substantive content identity.
        cache = {}
        _prime_rewrite_content(name, old, new + extra, graph, cache, no_data, content_store,
                              direction, earliest_seen, bounds)
        reference = _rewrite_reference(name, old, new, identical, new_shas, cache, no_data)
        older_cands = []
        if reference is not None:
            old_tip = reference
            old_cd = commit_dates(reference)[1]
            content_before = reference["sha"]
            older_cands = sorted(
                (n for n in new if n["sha"] not in old_shas and n["sha"] not in identical
                 and ts(n["commit"]["committer"]["date"]) < old_cd - DAY and blob_direction(n) != "exempt"),
                key=lambda n: ts(n["commit"]["committer"]["date"]),
            )
        from_ancestor = content_before != before_sha
        if older_cands:
            old_tree = old_tip["commit"]["tree"]["sha"]
            def supports_reference(nc):
                return nc["sha"] not in aligned or _reference_closer(
                    name, old_tree, nc["commit"]["tree"]["sha"], originals[aligned[nc["sha"]]], cache, no_data)
            if from_ancestor:
                old_blobs = set()  # Ancestor comparisons require the complete normalized check below.
            elif cache.get(old_tree) is not None:
                old_blobs = {(e["path"], e["sha"]) for e in cache[old_tree]}
            else:
                old_blobs = _blob_set(name, old_tree, exclude_boilerplate=True)
            if len(old_blobs) >= BLOB_OVERLAP_MIN_FILES:
                for nc in older_cands[:8]:
                    nt = nc["commit"]["tree"]["sha"]
                    complete_match = _git_matches(cache, old_tree, nt)
                    listing = cache.get(nt)
                    nb = ({(e["path"], e["sha"]) for e in listing} if listing is not None else
                          _blob_set(name, nt, exclude_boilerplate=True))
                    overlap = old_blobs & nb
                    if (not overlap and relocated is None and _relocated_project(old_blobs, nb)
                            and ts(nc["commit"]["committer"]["date"]) < old_cd - 30 * DAY
                            and compare_ancestry(name, nc["sha"], before_sha) == "orphan"):
                        relocated = nc
                        # The prefix mapping verified every old path and byte. Date that
                        # matched set in the original namespace before applying a cap.
                        new_ad, new_cd, _ = commit_dates(nc)
                        match = history.dated_match(tag + "-BLOB directory relocation", old_tip, old_tree,
                                                    cache, len(old_blobs), len(old_blobs), nc["sha"],
                                                    new_cd, new_ad, direction, 30, old_blobs)
                        if match:
                            content_notes.append(match[2])
                    if complete_match is not None and complete_match[0] != complete_match[2]:
                        continue
                    if len(overlap) >= BLOB_OVERLAP_MIN_FILES and (len(overlap) / len(old_blobs)) >= BLOB_OVERLAP_RATIO:
                        nc_cd = ts(nc["commit"]["committer"]["date"])
                        shift = nc_cd - old_cd
                        if shift < -DAY:
                            status = compare_ancestry(name, nc["sha"], before_sha)
                            if status in ("behind", "diverged", "orphan"):
                                orphan_rewrite = (status == "orphan")
                                if orphan_rewrite and shift < -30 * DAY and complete_match is None:
                                    listing = _complete_files(name, old_tree, cache)
                                    if listing is not None and len(_substantive_blobs(listing)) >= 2:
                                        m, _, total = _normalized_blob_overlap(name, old_tree, nt, complete=True, tree_cache=cache)
                                        if m < 2 or m != total:
                                            continue
                                if nc["sha"] in aligned and (not orphan_rewrite or not supports_reference(nc)):
                                    continue
                                match = history.dated_match(tag + "-BLOB", old_tip, nt, cache, len(overlap),
                                                            len(old_blobs), nc["sha"], nc_cd, commit_dates(nc)[0],
                                                            direction, 1,
                                                            overlap)
                                if match:
                                    content_before, shift, note = match
                                    content_notes.append(note)
                                    blob_back.append((shift, len(overlap), len(old_blobs), nc["sha"], orphan_rewrite))
                                    break
            # Roadmap #2 (N6): whitespace-normalized check strictly on confirmed 'orphan' rewrites shifted >30d back.
            if not blob_back and not dir_unknown_notes:
                for nc in older_cands[:3]:
                    nc_cd = ts(nc["commit"]["committer"]["date"])
                    shift = nc_cd - old_cd
                    if shift >= -30 * DAY:
                        continue
                    if compare_ancestry(name, nc["sha"], before_sha) != "orphan":
                        continue
                    m_cnt, c_cnt, tot_old = _normalized_blob_overlap(
                        name, old_tip["commit"]["tree"]["sha"], nc["commit"]["tree"]["sha"], complete=from_ancestor, tree_cache=cache
                    )
                    if from_ancestor and (c_cnt < 2 or c_cnt != tot_old):
                        continue
                    if c_cnt >= 1 and m_cnt == c_cnt and (c_cnt / max(1, tot_old)) >= BLOB_OVERLAP_RATIO:
                        if not supports_reference(nc):
                            continue
                        match = history.dated_match(tag + "-NORM", old_tip, nc["commit"]["tree"]["sha"],
                                                    cache, m_cnt, tot_old, nc["sha"], nc_cd, commit_dates(nc)[0],
                                                    direction, 30)
                        if match:
                            content_before, shift, note = match
                            content_notes.append(note)
                            norm_back.append((shift, m_cnt, c_cnt, nc["sha"]))
                            break

        if not norm_back and not any(row[4] and row[0] < -30 * DAY for row in blob_back):
            match = _deep_normalized_pair(name, old, after_sha, new + extra, graph, direction, cache, no_data, PAIR_DEPTH, history, tag + "-NORM")
            if match:
                content_before, row, note = match
                content_notes.append(note)
                blob_back.clear()  # A weaker overlap note must not mask a confirmed full match.
                norm_back.append(row)

    ev_t = ts(event_time)
    new_tip_ad, new_tip_cd, new_tip_min = commit_dates(new[0])
    old_tip_ad, old_tip_cd, old_tip_min = commit_dates(old[0])
    # Use committer date for push-arrival age checks (author date is legitimately old on cherry-picks/rebases)
    tip_age = ev_t - new_tip_cd
    d_tip = new_tip_cd - old_tip_cd

    # Also inspect non-tip newly introduced commits (catches Bypass 3 where attacker pads 1 fresh tip commit)
    # All of `new` (up to PAIR_DEPTH), not the newest 20: no API cost here, and 20 fresh commits on top
    # would otherwise hide the oldest delivered commit from this age check.
    introduced = [n for n in new if n["sha"] not in old_shas]
    oldest_intro_age = max((ev_t - ts(n["commit"]["committer"]["date"]) for n in introduced), default=0)

    stale = False
    if (tip_age > 7 * DAY and abs(d_tip) >= DAY) or (oldest_intro_age > 30 * DAY and not back_comm and not back_auth and not blob_back and not norm_back):
        cmp_ = api(f"/repos/{name}/compare/{after_sha}...{before_sha}") or {}
        stale = cmp_.get("status") not in ("ahead", "identical")

    return {
        "readable": True,
        "kind": kind,
        "ref": ref,
        "time": event_time,
        "before": before_sha,
        "after": after_sha,
        "back_comm": back_comm,
        "back_auth": back_auth,
        "blob_back": blob_back,
        "norm_back": norm_back,
        "content_before": content_before,
        "relocated": relocated,
        "c17_proofs": c17_proofs,
        "dir_unknown_notes": dir_unknown_notes + history.notes,
        "content_notes": content_notes,
        "tip_age": max(tip_age, oldest_intro_age),
        "stale": stale,
    }


def _content_candidates(blobs, include_python):
    """Group eligible paths by check and file family without truncating tree order."""
    groups = {kind: [] for kind in CONTENT_LIMITS}
    for entry in blobs:
        path = entry["path"]
        base = os.path.basename(path).lower()
        size = entry.get("size")
        # Even the shortest supported dependency pin (a==1) requires four bytes.
        if entry["sha"] == "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391" or (size is not None and size < 4):
            continue
        if MANIFEST_RE.search(path):
            if size is None or size < 2_000_000:
                family = "requirements" if base.startswith("requirements") else base
                groups["manifests"].append((family, entry))
            continue
        if size is not None and size >= 200_000:
            continue
        if path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml")):
            if size is None or size >= len("runs-on:macos-14"):
                groups["workflows"].append(("workflow", entry))
        if include_python and path.endswith(".py"):
            groups["python"].append(("python", entry))
        if base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile"):
            family = "docker"
        elif re.fullmatch(r"(license|notice|copying)(\.[a-z0-9_-]+)?", base) and not base.endswith((".py", ".js", ".ts", ".go", ".rs")):
            family = "license"
        elif base.endswith((".md", ".rst")):
            family = "docs"
        elif base.endswith((".py", ".txt")):
            family = "source"
        else:
            continue
        groups["text"].append((family, entry))
    return groups


def _select_content(candidates, limit):
    """Sample unique objects within file families and size bands, independent of path order."""
    eligible = {entry["sha"] for _, entry in candidates}
    if len(eligible) <= limit:
        return eligible

    groups = {}
    for family, entry in candidates:
        # Treat unknown sizes as ordinary files; metadata is optional in local trees.
        size = entry.get("size")
        band = 1 if size is None else int(size >= 256) + int(size >= 4096)
        groups.setdefault((family, band), set()).add(entry["sha"])
    queues = [iter(heapq.nsmallest(limit, groups[key], key=_content_sample_key)) for key in sorted(groups)]
    chosen = set()
    while queues and len(chosen) < limit:
        active = []
        for queue in queues:
            oid = next((candidate for candidate in queue if candidate not in chosen), None)
            if oid is not None:
                chosen.add(oid)
                if len(chosen) == limit:
                    break
                active.append(queue)
        queues = active
    return chosen


def _selected_content(groups):
    return set().union(*(_select_content(entries, CONTENT_LIMITS[kind]) for kind, entries in groups.items()))


def _read_content_blobs(name, oids, cache):
    def read(oid):
        result = api(f"/repos/{name}/git/blobs/{oid}")
        if result and result.get("content") is not None:
            return base64.b64decode(result["content"]).decode("utf-8", "replace")
        return None

    missing = sorted(oids - cache.keys())
    if missing:
        with ThreadPoolExecutor(6) as pool:
            cache.update(zip(missing, pool.map(read, missing)))


def check_content_epochs(name, commit_obj, check_external=True, *, no_data=None, blob_cache=None,
                         tree_data=None, release_dates=None):
    """Class C content checks on a commit's tree:
    - File/lockfile path birth epochs (C8)
    - Lockfile format version epochs (C8)
    - External registry release dates for pinned deps (C10)
    - Python AST syntax epochs (C11)
    """
    contradictions = []
    notes = []
    sha = commit_obj["sha"]
    tree_sha = commit_obj["commit"]["tree"]["sha"]
    ad, cd, c_earliest = commit_dates(commit_obj)
    # Use max(ad, cd) as the conservative upper bound on when the commit claims to exist,
    # so rebases (old author, new committer) don't false-positive on files edited at commit time;
    # wait: if author_date is claimed in 2017 and committer_date is 2017, max == 2017.
    # For author-only backdating, B1/author checks catch it; for content checks we use max(ad, cd)
    # to guarantee zero FP on legitimate cherry-picks/rebases!
    claim_ts = max(ad, cd)

    tree = tree_data if tree_data is not None else api(f"/repos/{name}/git/trees/{tree_sha}?recursive=1")
    if not tree or "tree" not in tree:
        if no_data is not None:
            no_data.append(f"content {sha[:10]}: tree unavailable")
        return contradictions, notes
    if tree.get("truncated") and no_data is not None:
        no_data.append(f"content {sha[:10]}: recursive tree truncated; counts cover listed paths only")
    blobs = [e for e in tree["tree"] if e.get("type") == "blob"]

    def record_format(path, floor, label):
        lead = iso_ts(floor) - claim_ts
        if lead > 0:
            target = contradictions if lead > 365 * DAY else notes
            target.append(f"C8 {sha[:10]} dated {day(claim_ts)} contains {path} ({label}, verified availability {floor})")

    # 1. Path birth epochs
    for e in blobs:
        p = e["path"]
        for pred, ep_iso, label in LOCKFILE_EPOCHS:
            if pred(p):
                record_format(p, ep_iso, label)
                break

    # 2. Manifests & lockfiles: format epochs + pinned registry release dates
    candidates = _content_candidates(blobs, claim_ts < iso_ts("2020-06-01"))
    cache = {} if blob_cache is None else blob_cache
    _read_content_blobs(name, _selected_content(candidates), cache)

    def covered(kind):
        entries = candidates[kind]
        eligible = {entry["sha"] for _, entry in entries}
        available = {oid for oid in eligible if cache.get(oid) is not None}
        if no_data is not None and len(available) < len(eligible):
            no_data.append(f"content {sha[:10]} {kind}: read {len(available)} of {len(eligible)} eligible distinct blobs "
                           f"(random sample; rerun with BDSCAN_SAMPLE_KEY={CONTENT_SAMPLE_KEY.hex()} to reproduce)")
        # Preserve tree order for registry sampling. Equivalent copies share a parser run.
        # Text severity and license rules also depend on the path.
        seen = set()
        for family, entry in entries:
            oid, path = entry["sha"], entry["path"]
            if oid not in available:
                continue
            context = family
            if kind == "text":
                # License suffixes have distinct exclusions in C14.
                context = (family, os.path.basename(path).lower() if family == "license" else None, _example_path(path))
            key = (oid, context)
            if key not in seen:
                seen.add(key)
                yield entry, cache[oid]

    dep_candidates = []
    for mf, text in covered("manifests"):
        if tomllib is None and os.path.basename(mf["path"]).lower() in ("cargo.toml", "cargo.lock", "poetry.lock"):
            notes.append(f"C8 format data unavailable for {mf['path']}: TOML parsing requires Python 3.11+ or tomli")
        for ep_iso, label in check_lockfile_format_epochs(mf["path"], text, claim_ts):
            record_format(mf["path"], ep_iso, label)
        if check_external:
            for eco, pkg, ver in parse_pinned_deps(mf["path"], text):
                dep_candidates.append((mf["path"], eco, pkg, ver))

    # 2b. GitHub Actions workflow action/runner epochs (C19, zero external calls)
    for wf, text in covered("workflows"):
        runner_notes = []
        for code, ep_iso, detail in check_workflow_epochs(wf["path"], text, claim_ts, runner_notes=runner_notes):
            contradictions.append(f"{code} {sha[:10]} dated {day(claim_ts)} {detail}")
        notes.extend(f"C19 {sha[:10]} dated {day(claim_ts)} {detail}" for detail in runner_notes)

    if check_external and dep_candidates:
        # Spread lookups across the list (first few + last few + middle) so large lockfiles are well-sampled
        if len(dep_candidates) > MAX_PKG_LOOKUPS:
            step = max(1, len(dep_candidates) // MAX_PKG_LOOKUPS)
            sampled_deps = dep_candidates[::step][:MAX_PKG_LOOKUPS]
        else:
            sampled_deps = dep_candidates

        def lookup(item):
            mpath, eco, pkg, ver = item
            key = (eco, pkg, ver)
            rel_t = release_dates.get(key) if release_dates is not None else None
            if rel_t is None:
                fn = {"pypi": _pypi_release_ts, "npm": _npm_release_ts, "crates": _crates_release_ts, "go": _goproxy_release_ts}[eco]
                rel_t = fn(pkg, ver)
                if release_dates is not None and rel_t is not None:
                    release_dates[key] = rel_t
            return (mpath, eco, pkg, ver, rel_t)

        with ThreadPoolExecutor(6) as pool:
            for mpath, eco, pkg, ver, rel_t in pool.map(lookup, sampled_deps):
                if rel_t and rel_t > claim_ts + 2 * DAY:
                    contradictions.append(
                        f"C10 {sha[:10]} dated {day(claim_ts)} pins {eco}:{pkg}=={ver} in {mpath}, but that version was published {day(rel_t)} ({(rel_t - claim_ts)/DAY:,.0f} days later)"
                    )

    # 3. Python AST syntax epochs (zero external calls) — Codex Finding #1: emit as notes (not hard CONTRADICTED proof)
    # because pre-release / PEP-prototype repos legitimately used draft syntax >1 year before final CPython release.
    for entry, src in covered("python"):
        for label, epoch in check_python_syntax_epochs(src):
            if claim_ts < iso_ts(epoch) - DAY:
                notes.append(f"C11 {sha[:10]} dated {day(claim_ts)} uses {label} in {entry['path']}")
                if len(notes) >= 6:
                    break

    # 4. Self-dating text artifacts
    now_ts = dt.datetime.now(dt.timezone.utc).timestamp()
    for entry, text in covered("text"):
        for code, ep_iso, detail in check_text_artifact_epochs(entry["path"], text, claim_ts):
            message = f"{code} {sha[:10]} dated {day(claim_ts)} {detail}"
            if iso_ts(ep_iso) > now_ts:
                notes.append(f"{message} (artifact date is in the future at scan time)")
            elif _example_path(entry["path"]):
                notes.append(f"{message} (test, fixture or example)")
            elif code == "C13":
                notes.append(f"{message} (unverified CVE reference)")
            elif code == "C14":
                notes.append(f"{message} (the license notice may have been added in a later rewrite)")
            else:
                contradictions.append(message)
            if len(contradictions) >= 16:
                break
    return contradictions, notes


def check_swh_anchor(name, created=None, contains_revision=None):
    """Query Software Heritage for earliest FULL public crawl with a non-null snapshot (Codex Finding #7).
    Rejects partial/null-snapshot visits like casey/just visit 1 (status=partial, snapshot=null)."""
    # The visits endpoint lists NEWEST first, so a plain first page misses the earliest crawls by years
    # (Codex round 3 #10: rails/rails returned 2026-12-02; its visit 1 was full on 2015-07-28).
    # `last_visit=11` is a cursor that returns visits 10..1: the earliest page, in one request.
    base = f"https://archive.softwareheritage.org/api/1/origin/https://github.com/{name}/visits/"

    matched_snapshots = {}
    def matches(snapshot):
        if snapshot in matched_snapshots:
            return matched_snapshots[snapshot]
        url = f"https://archive.softwareheritage.org/api/1/snapshot/{snapshot}/"
        page = _http_json(url, timeout=10)
        ref, seen = "HEAD", set()
        result = False
        while ref and ref not in seen and isinstance(page, dict) and page.get("id") == snapshot:
            seen.add(ref)
            branches = page.get("branches") or {}
            if ref not in branches and page.get("next_branch"):
                query = urllib.parse.urlencode({"branches_from": ref, "branches_count": 1})
                page = _http_json(url + "?" + query, timeout=10)
                if not isinstance(page, dict) or page.get("id") != snapshot:
                    break
                branches = page.get("branches") or {}
            entry = branches.get(ref) or {}
            if entry.get("target_type") == "revision":
                sha = entry.get("target") or ""
                result = bool(re.fullmatch("[0-9a-f]{40}", sha) and contains_revision(sha))
                break
            ref = entry.get("target") if entry.get("target_type") == "alias" else None
        matched_snapshots[snapshot] = result
        return result

    def first_full(visits):
        eligible = [v for v in visits if isinstance(v, dict) and v.get("status") == "full"
                    and v.get("snapshot") and v.get("date")]
        for visit in sorted(eligible, key=lambda v: ts(v["date"])):
            date = ts(visit["date"])
            if created is None or date >= created:
                return date
            if contains_revision and visit.get("type") == "git" and matches(visit["snapshot"]):
                return date

    first = _http_json(base + "?last_visit=11&per_page=10", timeout=10)
    if not isinstance(first, list):
        return None
    date = first_full(first)
    if date is not None:
        return date
    latest = _http_json(base + "?per_page=1", timeout=10)
    if not isinstance(latest, list) or not latest or not isinstance(latest[0], dict):
        return None
    if not isinstance(latest[0].get("visit"), int):
        return None
    newest = latest[0]["visit"]
    # last_visit is exclusive. Visit IDs need not be contiguous, so an empty window is not EOF.
    for low in range(11, newest + 1, 10):
        upper = min(low + 9, newest)
        visits = _http_json(base + f"?last_visit={upper + 1}&per_page=10", timeout=10)
        if not isinstance(visits, list):
            return None
        date = first_full(v for v in visits if isinstance(v, dict) and isinstance(v.get("visit"), int) and low <= v["visit"] <= upper)
        if date is not None:
            return date
    return None


def _fork_provenance(name, repo, head_sha, default_commits, no_data):
    """For each default-history SHA, find the oldest upstream branch verified to contain it."""
    created = ts(repo["created_at"])
    floors = {}
    if not repo.get("fork"):
        return floors, {}, set()
    direct_unique = set()
    dates = {c["sha"]: commit_dates(c)[1] for c in default_commits}
    parent = repo.get("parent") or {}
    source = repo.get("source") or {}
    visited = {name.lower()}
    if not parent.get("full_name"):
        no_data.append("fork parent unavailable for ancestry checks")
        parent = source
    while parent.get("full_name") and parent["full_name"].lower() not in visited:
        pname = parent["full_name"]
        visited.add(pname.lower())
        branch = urllib.parse.quote(parent.get("default_branch") or "main", safe="")
        # All compared heads use the same immutable sampled fork tip, even at deeper ancestors.
        cmp_up = api(f"/repos/{pname}/compare/{branch}...{head_sha}")
        ahead = cmp_up.get("ahead_by") if isinstance(cmp_up, dict) else None
        unique = cmp_up.get("commits") if isinstance(cmp_up, dict) else None
        if pname == (repo.get("parent") or {}).get("full_name") and isinstance(unique, list):
            for c in unique:
                if c.get("sha") and c.get("commit"):
                    direct_unique.add(c["sha"])
                    dates[c["sha"]] = commit_dates(c)[1]
        unique_shas = {c["sha"] for c in unique if c.get("sha")} if isinstance(unique, list) else set()
        if (isinstance(ahead, int) and isinstance(unique, list) and len(unique_shas) == ahead
                and cmp_up.get("status") in ("ahead", "behind", "identical", "diverged") and parent.get("created_at")):
            floor = ts(parent["created_at"])
            # Only SHAs known reachable from the pinned fork tip qualify for set subtraction.
            for sha in dates.keys() - unique_shas:
                if floor < floors.get(sha, (created, ""))[0]:
                    floors[sha] = (floor, pname)
        elif isinstance(ahead, int) and ahead > len(unique_shas) and parent.get("created_at"):
            # A truncated compare cannot establish membership by absence. Check relevant SHAs directly.
            floor = ts(parent["created_at"])
            for sha, cd in dates.items():
                current = floors.get(sha, (created, ""))[0]
                if sha in unique_shas or cd >= current - DAY or floor >= current:
                    continue
                status = compare_ancestry(pname, sha, branch)
                if status in ("ahead", "identical"):
                    floors[sha] = (floor, pname)
                elif status == "unknown":
                    no_data.append(f"fork of {pname}: ancestry unavailable for {sha[:10]}")
        else:
            no_data.append(f"fork of {pname}: upstream comparison incomplete; ancestry not established")
        if not source.get("full_name") or pname.lower() == source["full_name"].lower():
            break
        metadata = api(f"/repos/{pname}")
        parent = (metadata.get("parent") if isinstance(metadata, dict) else None) or source
    return floors, dates, direct_unique


MAX_PRESERVED_MSG_LOOKUPS = 40  # hard cap on REST /git/commits/{sha} calls for force_push message checks
MAX_GRAPH_REFUSED_RETRIES = 8   # max retries dropping `not our ref <sha>` in `_arrival_graph`
_NOT_OUR_REF_RE = re.compile(r"not our ref\s+([0-9a-fA-F]{40})", re.I)


def _arrival_graph(name, tips, no_data=None):
    """Read immutable commit headers in one treeless fetch, independent of REST page limits.
    Output format uses ONLY git-generated digits and hex (`%ct %at %H %T %P`) — never any
    forger-controlled commit message bytes (Round 7 graph-injection fix).
    Round 11 #1: if GitHub refuses an unservable/GC'd SHA (`not our ref <sha>`), drop that SHA
    and retry (bounded by MAX_GRAPH_REFUSED_RETRIES) while recording it in `no_data`, so one
    missing object never invalidates the whole graph."""
    remaining = {sha.lower() for sha in (tips or ()) if isinstance(sha, str) and re.fullmatch(r"[0-9a-fA-F]{40}", sha)}
    if not remaining or len(remaining) != len(set(tips or ())):
        return {}
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", name):
        return {}
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1")
    if TOKEN:
        auth = base64.b64encode(("x-access-token:" + TOKEN).encode()).decode()
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.https://github.com/.extraHeader",
                   GIT_CONFIG_VALUE_0="Authorization: Basic " + auth)
    git = ["git"]
    if os.name == "nt":
        git += ["-c", "http.sslBackend=openssl"]
    dropped = []
    try:
        with tempfile.TemporaryDirectory(prefix="bdscan_graph_") as tmp:
            def run(args, **kw):
                return subprocess.run(git + ["-C", tmp] + args, env=env, capture_output=True,
                                      check=True, timeout=120, **kw)
            run(["init", "--bare", "--quiet"])
            fetched_ok = False
            for _ in range(MAX_GRAPH_REFUSED_RETRIES + 1):
                if not remaining:
                    break
                payload = "\n".join(sorted(remaining)).encode()
                r = subprocess.run(
                    git + ["-C", tmp, "fetch", "--quiet", "--no-tags", "--filter=tree:0", "--stdin",
                           f"https://github.com/{name}.git"],
                    env=env, input=payload, capture_output=True, timeout=120,
                )
                if r.returncode == 0:
                    fetched_ok = True
                    break
                stderr = (r.stderr or b"").decode("utf-8", "replace")
                refused = {m.group(1).lower() for m in _NOT_OUR_REF_RE.finditer(stderr)}
                removable = refused & remaining
                if not removable:
                    break
                remaining -= removable
                dropped.extend(sorted(removable))
            if dropped and no_data is not None:
                sample_shas = ", ".join(s[:10] for s in dropped[:3])
                more = f" (+{len(dropped) - 3} more)" if len(dropped) > 3 else ""
                no_data.append(
                    f"B7 git fetch skipped {len(dropped)} unservable object(s) (`not our ref`: {sample_shas}{more})"
                )
            if not fetched_ok or not remaining:
                return {}
            data = run(["rev-list", "--parents", "--format=%ct %at %H %T %P", "--stdin"],
                       input="\n".join(sorted(remaining)).encode()).stdout
        graph = {}
        for row in data.decode("ascii").splitlines():
            if row.startswith("commit "):
                continue
            parts = row.split()
            if len(parts) < 4 or not all(re.fullmatch(r"-?\d+", v) for v in parts[:2]):
                return {}
            cdate, adate, sha, tree, *parents = parts
            if not all(re.fullmatch(r"[0-9a-f]{40}", oid) for oid in parts[2:]):
                return {}
            graph[sha] = (int(cdate), parents, int(adate), tree)
        return graph
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}


_default_arrival_graph = _arrival_graph


def _reachable(graph, head, stop=()):
    """Return reachable objects up to (excluding) any member of an ancestor-closed stop set."""
    found, pending = set(), [head]
    while pending:
        sha = pending.pop()
        if sha in found or sha in stop:
            continue
        found.add(sha)
        if sha in graph:
            pending.extend(graph[sha][1])
    return found


def _first_parent_or_new_root(graph, tip, added):
    # Old work on a side branch rooted entirely in published history can legitimately
    # land with a fresh merge. An independent imported root has no such connection.
    spine, sha = set(), tip
    while sha in added:
        spine.add(sha)
        parents = graph[sha][1]
        if not parents:
            break
        sha = parents[0]
    # A new root contaminates only its descendants. Compute this once for the
    # whole delivery instead of walking the first-parent history at every merge.
    children = {}
    independent = []
    for sha in added:
        parents = graph[sha][1]
        if not parents:
            independent.append(sha)
        for parent in parents:
            if parent in added:
                children.setdefault(parent, []).append(sha)
    visited = set()
    while independent:
        sha = independent.pop()
        if sha not in visited:
            visited.add(sha)
            independent.extend(children.get(sha, ()))
    return spine | visited


def _rest_commit_graph(commits):
    return {
        c["sha"]: (
            ts(c["commit"]["committer"]["date"]),
            [p["sha"] for p in c["parents"]],
            ts(c["commit"]["author"]["date"]),
            (c["commit"].get("tree") or {}).get("sha"),
        )
        for c in commits if "parents" in c
    }


def _fetch_arrival_graph(name, tips, no_data):
    if _arrival_graph is _default_arrival_graph:
        return _arrival_graph(name, tips, no_data=no_data)
    return _arrival_graph(name, tips)


MAX_DELIVERY_REST_PAGES = 16  # shared across all pinned states in one fallback


def _restore_delivery_graph(name, graph, events, head, messages, no_data):
    """Fill missing immutable parent links. Only a closed ancestry can go to the graph judge."""
    closed = set()
    reads = 0
    zero = "0" * 40

    def covered(oid):
        if not oid or oid == zero or oid in closed:
            return True
        added = _reachable(graph, oid, closed)
        if not added.issubset(graph):
            return False
        closed.update(added)
        return True

    def restore(tip, base=None):
        nonlocal reads
        if covered(tip):
            return
        prefix = f"/repos/{name}"
        compare = base and base != zero and covered(base)
        path = (f"{prefix}/compare/{base}...{tip}" if compare else
                f"{prefix}/commits?sha={tip}&per_page=100")
        while path and reads < MAX_DELIVERY_REST_PAGES:
            reads += 1
            result = api(path, headers=True)
            body, hdr = result if isinstance(result, tuple) else (result, {})
            rows = body.get("commits") if isinstance(body, dict) and compare else body
            if not isinstance(rows, list) or not rows:
                if compare:
                    # Unrelated tips have no compare range. Read the new tip's pinned ancestry.
                    compare = False
                    path = f"{prefix}/commits?sha={tip}&per_page=100"
                    continue
                break
            if compare and "?" not in path and body.get("total_commits", body.get("ahead_by", 0)) > len(rows):
                # A clipped unpaged comparison is not a page of the paginated comparison.
                path += "?per_page=100&page=1"
                continue
            graph.update(_rest_commit_graph(rows))
            messages.update((r["sha"], r["commit"]["message"]) for r in rows
                            if "message" in r.get("commit", {}))
            if covered(tip):
                return
            path = _next_link_path(hdr)

    for event in events:
        base = event.get("before")
        if base and base != zero:
            restore(base)
        restore(event["after"], base)
    restore(head, events[-1]["after"])
    unread = [f"{e.get('activity_type')} {e['timestamp']} {e.get('before', '?')}..{e['after']}"
              for e in events if not covered(e.get("before")) or not covered(e["after"])]
    if not covered(head):
        unread.append(f"head {head}")
    if unread:
        cap = "corroboration withheld: B7 unread default-branch deliveries: " + ", ".join(unread)
        no_data.append(cap)
        return cap
    return None


def _stale_default_arrival(name, branch, head, commits, creations, pushes, observed, inherited,
                           prs, releases, notes, no_data, deliveries_truncated=False,
                           trunc_boundary=None, created=None, deletions=None, fetch_graph=None, late=None):
    """Find a stale delivery using pinned Git history and times observed on the default ref.
    Returns (stale_note_or_None, cap_note_or_None).
    - stale_note: committer-date staleness (>30d) -> drives UNSUPPORTED.
    - cap_note: author-date staleness (>30d), side-branch exemption excused a commit, or
      unread truncated default-ref deliveries exist -> never accuses or marks UNSUPPORTED,
      only caps CORROBORATED at CONSISTENT, NOT CONFIRMED (closes E1, E4, E3c)."""
    if deliveries_truncated and trunc_boundary is None:
        trunc_boundary = 0.0
    ref = "refs/heads/" + branch
    events = sorted((e for e in [*creations, *pushes] if e.get("ref") == ref and e.get("after")
                     and e.get("timestamp")), key=lambda e: (e["timestamp"], e.get("id", 0)))
    if not events:
        return None, None
    zero = "0" * 40

    # Open item 10 + Round 9 fix (renamed default branches): identify replaced prior ref(s)
    # strictly from the activity log (never by hardcoded branch name and never an unrelated ref):
    #   1. Any `branch_deletion` whose `before` matches a default-branch `branch_creation`'s
    #      `after`, or occurred within 7 days of the creation (catches `9.x`, `develop`, `master`, etc.).
    #   2. Any other ref whose `push` activity delivered a SHA already in the default branch's
    #      sampled commits / creation tips before the creation (when no deletion matched).
    # Read each candidate old ref OLDEST-FIRST (`direction=asc`, up to MAX_ACTIVITY_PAGES = 5 pages
    # = 500 events, stopping once timestamps pass the latest creation) so:
    #   - `pre_log_present` is granted ONLY from the `before` of the ref's genuinely first logged
    #     event (and only if that event was not itself a `branch_creation` with zero before).
    #   - If the asc read is truncated before the creation time, the unread middle gets NO coverage
    #     (those commits stay subject to B7 at the creation).
    #   - Only refs whose last logged pre-creation `after` is the created tip or one of its
    #     ancestors qualify as a replaced ref.
    # Request cost per rename: 0 calls when there is no default-branch `branch_creation`;
    # typical +1 call per candidate old ref (<=100 old-ref events, max 2 refs); worst-case
    # +1 discovery call (only when no deletion matched) + up to 5 pages x 2 refs = 11 calls.
    prior_ref_events = {}
    prior_ref_meta = {}
    prior_ref_tips = set()
    def_creations = [e for e in events if e.get("activity_type") == "branch_creation"]
    if def_creations:
        max_cre_ts = max(ts(c["timestamp"]) for c in def_creations)
        # Round 11 #2 (candidate ranking): rank exact matches (`before` == creation `after`)
        # first, then by smallest timestamp distance to a default-branch `branch_creation`,
        # keeping the two-ref cap. Avoids noisy branch deletions pushing the real replaced ref
        # (`9.x`, `master`) below the 2-ref cutoff.
        creation_tips = {e["after"] for e in def_creations}
        cre_ts = [ts(c["timestamp"]) for c in def_creations]
        cand_scores = {}  # ref -> (not_exact_bool, min_abs_dt, first_idx)
        for idx, d in enumerate(deletions or ()):
            dref = d.get("ref") or ""
            if not dref.startswith("refs/heads/") or dref == ref:
                continue
            exact = d.get("before") in creation_tips
            dt_min = min((abs(ts(d["timestamp"]) - ct) for ct in cre_ts), default=float("inf")) if d.get("timestamp") else float("inf")
            if not exact and dt_min > 7 * DAY:
                continue
            score = (0 if exact else 1, dt_min, idx)
            if dref not in cand_scores or score < cand_scores[dref]:
                cand_scores[dref] = score
        cand_old_refs = [r for r, _ in sorted(cand_scores.items(), key=lambda kv: kv[1])]
        seen_old = {ref} | set(cand_old_refs)
        # If no deletion matched (e.g. replaced ref was kept or deleted outside the deletion page),
        # scan recent pushes strictly for refs whose `after`/`before` already sits in our sampled
        # history or creation tips (never an arbitrary unrelated ref — Round 9 #2).
        if not cand_old_refs:
            untyped, _ = _paginate_activity(
                f"/repos/{name}/activity?activity_type=push&direction=desc&per_page=100",
                max_pages=1,
            )
            sample_shas = {c["sha"] for c in commits} | creation_tips
            push_scores = {}
            for idx, ev in enumerate(untyped or ()):
                eref = ev.get("ref") or ""
                if not eref.startswith("refs/heads/") or eref in seen_old or not ev.get("timestamp"):
                    continue
                ev_t = ts(ev["timestamp"])
                if ev_t <= max_cre_ts and (ev.get("after") in sample_shas or ev.get("before") in sample_shas):
                    exact = ev.get("after") in creation_tips
                    dt_min = min((abs(ev_t - ct) for ct in cre_ts), default=float("inf"))
                    score = (0 if exact else 1, dt_min, idx)
                    if eref not in push_scores or score < push_scores[eref]:
                        push_scores[eref] = score
            cand_old_refs = [r for r, _ in sorted(push_scores.items(), key=lambda kv: kv[1])]
        for old_ref in cand_old_refs[:2]:
            old_short = urllib.parse.quote(old_ref[len("refs/heads/"):], safe="")
            # Read OLDEST-FIRST (`direction=asc`) up to MAX_ACTIVITY_PAGES (5 pages = 500 events),
            # stopping early if a page already moves past `max_cre_ts`.
            raw_rows = []
            trunc = False
            path_q = f"/repos/{name}/activity?ref={old_short}&direction=asc&per_page=100"
            for page_idx in range(MAX_ACTIVITY_PAGES):
                res = api(path_q, headers=True)
                body, hdrs = res if (isinstance(res, tuple) and len(res) == 2) else (res, {})
                if body is None:
                    if page_idx > 0:
                        trunc = True
                    break
                if not isinstance(body, list):
                    if page_idx > 0:
                        trunc = True
                    break
                raw_rows.extend(body)
                if body and body[-1].get("timestamp") and ts(body[-1]["timestamp"]) > max_cre_ts:
                    break
                nxt = _next_link_path(hdrs)
                if not nxt:
                    break
                if page_idx + 1 >= MAX_ACTIVITY_PAGES:
                    trunc = True
                    break
                path_q = nxt
            used_fallback = False
            if not raw_rows:
                # Fallback for offline stubs that only route `activity_type=push` queries
                used_fallback = True
                path_q = f"/repos/{name}/activity?activity_type=push&ref={old_short}&direction=asc&per_page=100"
                for page_idx in range(MAX_ACTIVITY_PAGES):
                    res = api(path_q, headers=True)
                    body, hdrs = res if (isinstance(res, tuple) and len(res) == 2) else (res, {})
                    if body is None or not isinstance(body, list):
                        if page_idx > 0:
                            trunc = True
                        break
                    raw_rows.extend(body)
                    if body and body[-1].get("timestamp") and ts(body[-1]["timestamp"]) > max_cre_ts:
                        break
                    nxt = _next_link_path(hdrs)
                    if not nxt:
                        break
                    if page_idx + 1 >= MAX_ACTIVITY_PAGES:
                        trunc = True
                        break
                    path_q = nxt
            all_ref_rows = [
                row for row in raw_rows
                if isinstance(row, dict) and row.get("ref") == old_ref and row.get("timestamp")
            ]
            all_ref_rows.sort(key=lambda e: (e["timestamp"], e.get("id", 0)))
            old_evs = [
                row for row in all_ref_rows
                if row.get("activity_type") in ("push", "pr_merge", "merge_queue_merge", "force_push")
                and row.get("after")
            ]
            if old_evs:
                first_logged_ev = all_ref_rows[0]
                prior_ref_events[old_ref] = old_evs
                prior_ref_meta[old_ref] = {
                    "truncated": trunc,
                    "first_event": first_logged_ev,
                    "used_push_fallback": used_fallback,
                }
                for e in old_evs:
                    for field in ("before", "after"):
                        s = e.get(field)
                        if s and s != zero:
                            prior_ref_tips.add(s)

    graph = _rest_commit_graph(commits)
    msg_by_sha = {c["sha"]: (c["commit"].get("message") or "") for c in commits if "commit" in c}
    if fetch_graph is None:
        fetch_graph = lambda tips: _fetch_arrival_graph(name, tips, no_data)

    def_tips = {s for e in events for s in (e.get("before"), e["after"]) if s and s != zero} | {head}
    def closed(tips):
        needed = set()
        for tip in tips:
            needed.update(_reachable(graph, tip, needed))
        return needed.issubset(graph)

    fallback = not closed(def_tips)
    if fallback and api is _default_api:
        fetched = fetch_graph(def_tips)
        if fetched:
            graph.update(fetched)
            fallback = not closed(def_tips)
    unread_cap = None
    if fallback:
        no_data.append("B7 default-branch graph incomplete: checking pinned REST delivery ranges")
        unread_cap = _restore_delivery_graph(name, graph, events, head, msg_by_sha, no_data)
    if late is not None:
        late.graph_incomplete = bool(unread_cap)
    # Round 11 #1: fetch old-ref tips separately and best-effort so one unservable/GC'd
    # old-ref object never breaks the required default-branch graph.
    extra_old_tips = prior_ref_tips - set(graph)
    if extra_old_tips and api is _default_api:
        old_fetched = fetch_graph(extra_old_tips)
        if old_fetched:
            for sha, entry in old_fetched.items():
                if sha not in graph:
                    graph[sha] = entry
        else:
            no_data.append(
                f"B7 prior-ref git fetch unavailable for {len(extra_old_tips)} tip(s); "
                f"old-ref coverage limited to already-fetched history"
            )
    unresolved_rename = fallback and not closed(prior_ref_tips)
    if unresolved_rename:
        creations_unjudged = ", ".join(f"{e['timestamp']} {e['after']}" for e in def_creations)
        cap = f"corroboration withheld: B7 unread prior-ref ancestry for default-branch creation(s) {creations_unjudged}"
        no_data.append(cap)
        unread_cap = unread_cap or cap
    if unread_cap:
        # Remove every descendant of a missing object. Membership now means the
        # full ancestry is known, including for anchors and the prior-ref judge.
        children = {}
        for sha, entry in graph.items():
            for parent in entry[1]:
                children.setdefault(parent, []).append(sha)
        missing = list(children.keys() - graph.keys())
        while missing:
            parent = missing.pop()
            for child in children.pop(parent, ()):
                graph.pop(child, None)
                missing.append(child)
    if inherited:
        # A verified upstream descendant also establishes inheritance beyond the REST sample.
        upstream = set()
        for sha in inherited:
            upstream.update(_reachable(graph, sha, upstream))
        inherited = upstream
    observed = _propagate_bounds({sha: entry[1] for sha, entry in graph.items()}, observed, {})

    def _adate(entry):
        return entry[2] if len(entry) > 2 else entry[0]

    msg_lookups_used = 0

    def _ensure_messages(shas, tip_hint=None):
        """Fetch commit messages ONLY for date-matched candidate SHAs via REST, with a hard cap
        (MAX_PRESERVED_MSG_LOOKUPS across the whole scan: at most 2 list calls + cap single-commit
        calls). Returns True if every requested SHA's message is known, False if cap hit."""
        nonlocal msg_lookups_used
        missing = [s for s in shas if s not in msg_by_sha]
        if not missing:
            return True
        if tip_hint and msg_lookups_used < MAX_PRESERVED_MSG_LOOKUPS:
            msg_lookups_used += 1
            rows = api(f"/repos/{name}/commits?sha={tip_hint}&per_page=100") or []
            for row in rows:
                if isinstance(row, dict) and row.get("sha") and isinstance(row.get("commit"), dict):
                    msg_by_sha[row["sha"]] = row["commit"].get("message") or ""
        for s in missing:
            if s in msg_by_sha:
                continue
            if msg_lookups_used >= MAX_PRESERVED_MSG_LOOKUPS:
                return False
            msg_lookups_used += 1
            c = api(f"/repos/{name}/git/commits/{s}")
            if isinstance(c, dict) and "message" in c:
                msg_by_sha[s] = c.get("message") or ""
        return all(s in msg_by_sha for s in shas)

    def _force_push_preserved(added_shas, before_tip, new_tip):
        """Return (matched_map, capped_shas) for date-preserving copies of commits in `before_tip`'s
        history (both dates within 1s and identical tree, or the existing normalized-message heuristic).
        Matches dates FIRST in memory, then fetches messages only for date-matched candidates up to
        MAX_PRESERVED_MSG_LOOKUPS. If the message-lookup cap is exceeded for date-matched commits,
        those commits are returned in `capped_shas` so the caller caps CORROBORATED rather than
        issuing unbounded REST requests (Round 7 review #2)."""
        if not before_tip or before_tip == zero or not added_shas:
            return {}, set()
        old_shas = _reachable(graph, before_tip)
        if not old_shas:
            return {}, set()
        # Step 1: index old commits by integer committer timestamp (in-memory, 0 API calls)
        old_by_sec = {}
        for osha in old_shas:
            oentry = graph[osha]
            sec = int(oentry[0])
            old_by_sec.setdefault(sec, []).append((osha, oentry[0], _adate(oentry)))
        # Step 2: collect ONLY date-matched (new_sha -> [old_sha, ...]) candidates
        matched = {}
        date_pairs = {}
        cand_new = set()
        cand_old = set()
        for nsha in added_shas:
            nentry = graph[nsha]
            ncd, nad = nentry[0], _adate(nentry)
            sec = int(ncd)
            opts = []
            for s_off in (sec - 1, sec, sec + 1):
                for osha, ocd, oad in old_by_sec.get(s_off, ()):
                    if abs(ocd - ncd) <= 1 and abs(oad - nad) <= 1:
                        opts.append(osha)
            same_tree = [s for s in opts if len(nentry) >= 4 and nentry[3]
                         and len(graph[s]) >= 4 and graph[s][3] == nentry[3]]
            if same_tree:
                matched[nsha] = min(same_tree, key=lambda s: (observed.get(s, float("inf")), s))
            elif opts:
                date_pairs[nsha] = opts
                cand_new.add(nsha)
                cand_old.update(opts)
        if not date_pairs:
            return matched, set()
        # An unchanged tree and both dates already identify a redelivery, even if messages were scrubbed.
        # Step 3: fetch messages ONLY for date-matched candidates, bounded by MAX_PRESERVED_MSG_LOOKUPS
        _ensure_messages(sorted(cand_new), tip_hint=new_tip)
        _ensure_messages(sorted(cand_old), tip_hint=before_tip)
        cap_exceeded = set()
        for nsha, opts in date_pairs.items():
            nm = msg_by_sha.get(nsha)
            if nm is None:
                if msg_lookups_used >= MAX_PRESERVED_MSG_LOOKUPS:
                    cap_exceeded.add(nsha)
                continue
            nkey = _message_without_trailers(nm)
            msg_opts = []
            missing_old = False
            for osha in opts:
                om = msg_by_sha.get(osha)
                if om is None:
                    missing_old = True
                    continue
                if _message_without_trailers(om) == nkey:
                    msg_opts.append(osha)
            if msg_opts:
                best_old = min(msg_opts, key=lambda o: (observed.get(o, float("inf")), o))
                matched[nsha] = best_old
            elif missing_old and msg_lookups_used >= MAX_PRESERVED_MSG_LOOKUPS:
                cap_exceeded.add(nsha)
        return matched, cap_exceeded

    cap_hits = []  # list of (claim_ts, sha, note_str) for oldest-first CORROBORATED cap

    def record_cap(claim_t, sha, msg):
        cap_hits.append((claim_t, sha, msg))

    def best_cap():
        if not cap_hits:
            return unread_cap
        return min(cap_hits, key=lambda x: (x[0], x[1]))[2]

    pr_candidates, release_candidates = list(prs), list(releases)
    expanded = False
    tags = {}
    def historical_anchor(tip, when, ancestors):
        """Return the SHAs of server records (merged PRs, published releases) from more than a day before
        `when` that are ancestors of `tip`. Only commits under these anchors were re-delivered; anything
        else in the creation still has no earlier record (claude_probe/side_branch_and_rename_check.py)."""
        nonlocal expanded
        def qualifies():
            found = {}
            for pr in pr_candidates:
                sha = pr.get("merge_commit_sha")
                if sha and sha not in found and pr.get("merged_at") and ts(pr["merged_at"]) < when - DAY:
                    if sha in ancestors:
                        found[sha] = f"PR #{pr.get('number', '?')} merged {pr['merged_at'][:10]}"
            for release in release_candidates:
                tag = release.get("tag_name")
                if not tag or release.get("draft") or not release.get("published_at") or ts(release["published_at"]) >= when - DAY:
                    continue
                # A mutable release's tag can be moved at any time, so its CURRENT target says nothing about what
                # it named when published (Codex round 9; claude_probe/moved_tag_check.py). Only releases GitHub
                # has locked as immutable bind the publication time to the commit.
                if release.get("immutable") is not True:
                    continue
                if tag not in tags:
                    ref = urllib.parse.quote("refs/tags/" + tag, safe="")
                    target = api(f"/repos/{name}/commits/{ref}")
                    tags[tag] = target.get("sha") if isinstance(target, dict) else None
                sha = tags[tag]
                if sha and sha not in found and sha in ancestors:
                    found[sha] = f"release {tag} published {release['published_at'][:10]}"
            if found:
                first = next(iter(found.items()))
                notes.append(f"{branch} creation on {day(when)} re-delivered history under {len(found)} earlier "
                             f"server record(s), e.g. {first[1]} ({first[0][:10]})")
            return set(found)
        anchors = qualifies()
        if anchors:
            return anchors
        if not expanded:
            expanded = True
            # The first five PRs can all have closed unmerged. Also check the oldest release page.
            if len(prs) >= 5:
                older = api(f"/repos/{name}/pulls?state=closed&sort=created&direction=asc&per_page=50") or []
                pr_candidates.extend(older)
            if len(releases) >= 5:
                result = api(f"/repos/{name}/releases?per_page=5", headers=True)
                hdr = result[1] if isinstance(result, tuple) else {}
                last = re.search(r'[?&]page=(\d+)>; rel="last"', (hdr or {}).get("Link", ""))
                if last:
                    release_candidates.extend(api(f"/repos/{name}/releases?per_page=5&page={last[1]}") or [])
            return qualifies()
        return set()

    def _prior_ref_redelivery(tip, when, ancestors, local_graph):
        """Open item 10 + Round 9 fix: when the default branch is created (e.g. rename from
        `master` or `9.x`), evaluate deliveries on the replaced prior ref(s) read OLDEST-FIRST.
        - Require that the old ref's last logged pre-creation `after` is the created tip or one
          of its ancestors (Round 9 #2).
        - Grant pre-log presence ONLY from the `before` of the ref's genuinely first logged event
          from the `direction=asc` read (and only if that event is not a `branch_creation` and
          the repo predates ACTIVITY_LOG_START).
        - Walk all read deliveries chronologically up to `when` and apply the same staleness test
          at their own server times (catching a forger who pushes backdated history to `master`
          and immediately renames to `main`, even if buried under 200 fresh pushes!).
        - If the asc read was truncated before `when`, the unread middle receives NO coverage:
          commits only reachable after the last read event stay subject to B7 at `when`."""
        if not prior_ref_events:
            return set(), None, None
        covered = set()
        stale_old_hit = None
        cap_old_hit = None
        matched_records = []
        for old_ref, evs in prior_ref_events.items():
            old_short = old_ref[len("refs/heads/"):]
            meta_ref = prior_ref_meta.get(old_ref) or {}
            rel_evs = [e for e in evs if ts(e["timestamp"]) <= when]
            if not rel_evs:
                continue
            # Round 9 #2: require that the old ref's last logged state before creation is
            # the created tip or one of its ancestors.
            last_after = rel_evs[-1].get("after")
            if not last_after or last_after not in ancestors or last_after not in local_graph:
                continue
            old_obs = {}
            for e in rel_evs:
                ev_t = ts(e["timestamp"])
                for field in ("before", "after"):
                    s = e.get(field)
                    if s and s != zero and s in local_graph:
                        if s not in old_obs or ev_t < old_obs[s]:
                            old_obs[s] = ev_t
            if not old_obs:
                continue
            old_bounds = _propagate_bounds({sha: entry[1] for sha, entry in local_graph.items()}, old_obs, {})
            witnesses = []
            for e in rel_evs:
                ev_t = ts(e["timestamp"])
                for field in ("after", "before"):
                    s = e.get(field)
                    if s and s != zero and s in ancestors and s in local_graph:
                        witnesses.append((s, ev_t, e))
            if not witnesses:
                continue
            # Pre-log presence comes ONLY from `before` of the ref's genuinely FIRST logged event
            # (entry 0 of the oldest-first `direction=asc` read) on a pre-2023-03-07 repo.
            pre_log_present = set()
            first_ev = meta_ref.get("first_event")
            if (
                created is not None
                and created < ACTIVITY_LOG_START
                and first_ev
                and first_ev.get("activity_type") != "branch_creation"
                and ts(first_ev["timestamp"]) <= when
            ):
                eb = first_ev.get("before")
                if eb and eb != zero and eb in local_graph:
                    pre_log_present = _reachable(local_graph, eb)
            # Evaluate every read prior-ref delivery chronologically at its own timestamp
            old_prior = set(pre_log_present)
            old_stale = set()
            for e in rel_evs:
                ev_t = ts(e["timestamp"])
                ev_tip = e["after"]
                ev_base = e.get("before")
                if ev_tip not in local_graph:
                    continue
                if ev_base and ev_base != zero and ev_base in local_graph:
                    old_prior |= _reachable(local_graph, ev_base)
                old_added = _reachable(local_graph, ev_tip, old_prior)
                for s in old_added:
                    if s not in ancestors or s in inherited:
                        continue
                    eff_t = min(ev_t, observed.get(s, ev_t), old_bounds.get(s, ev_t))
                    c_date = local_graph[s][0]
                    if eff_t - c_date > STALE_ARRIVAL_DAYS * DAY:
                        if late is not None:
                            late.observe(s, local_graph[s], eff_t)
                        old_stale.add((c_date, s, eff_t, e.get("activity_type", "push"), ev_tip, old_short))
                    else:
                        a_date = _adate(local_graph[s])
                        if eff_t - a_date > STALE_ARRIVAL_DAYS * DAY and cap_old_hit is None:
                            lag = (eff_t - a_date) / DAY
                            cap_old_hit = (
                                a_date, s,
                                f"corroboration withheld: prior ref {old_short} {e.get('activity_type', 'push')} on {day(ev_t)} "
                                f"delivered commit {s[:10]} claiming author date {day(a_date)} ({lag:,.0f} days earlier); "
                                f"rebases and cherry-picks look the same",
                            )
                old_prior.update(old_added)
            if old_stale and stale_old_hit is None:
                c_date, s, eff_t, ev_k, ev_tip, oshort = min(old_stale, key=lambda x: (x[0], x[1]))
                lag = (eff_t - c_date) / DAY
                where = "" if s == ev_tip else f" (non-tip commit {s[:10]} under tip {ev_tip[:10]})"
                stale_old_hit = (
                    f"B7 prior ref {oshort} {ev_k} on {day(eff_t)} delivered commit {s[:10]}{where} "
                    f"claiming committer date {day(c_date)} (at least {lag:,.0f} days earlier)"
                )
            stale_shas = {x[1] for x in old_stale}
            # Only commits reachable from a read witness (up to the truncation boundary) can be
            # covered; anything in an unread truncated tail after rel_evs[-1] is NOT in witnesses
            # and stays subject to B7 at the creation time.
            ref_covered = set()
            for wsha, wt, we in witnesses:
                ref_covered.update(_reachable(local_graph, wsha, ref_covered))
            valid_covered = set()
            for s in ref_covered:
                if s in stale_shas:
                    continue
                if s in pre_log_present:
                    valid_covered.add(s)
                    continue
                ob_t = min(old_bounds.get(s, when), observed.get(s, when))
                if ob_t - local_graph[s][0] <= STALE_ARRIVAL_DAYS * DAY:
                    valid_covered.add(s)
            if meta_ref.get("truncated"):
                no_data.append(
                    f"prior ref {old_short} activity log truncated after {day(ts(rel_evs[-1]['timestamp']))}: "
                    f"unread deliveries before {branch} creation on {day(when)} receive no coverage"
                )
            if valid_covered:
                covered.update(valid_covered)
                wsha, wt, we = max(witnesses, key=lambda x: x[1])
                matched_records.append(f"prior ref {old_short} {we.get('activity_type', 'push')} {day(wt)} ({wsha[:10]})")
        if matched_records and stale_old_hit is None:
            notes.append(
                f"{branch} creation on {day(when)} re-delivered history already observed on "
                f"{', '.join(matched_records[:2])}"
            )
        return covered, stale_old_hit, cap_old_hit

    def covered_by(anchors, local_graph):
        covered = set()
        for sha in anchors:
            covered.update(_reachable(local_graph, sha, covered))
        return covered

    def published_floor(added, prior):
        """Latest committer date among the published (prior) ancestors of each new commit. A side-branch commit
        dated more than a day before a published commit it descends from cannot be honest old work: its
        object names that published parent, so it was made after it (claude_probe/side_branch_and_rename_check.py)."""
        floor = {}
        for start in added:
            if start in floor:
                continue
            stack = [start]
            while stack:
                sha = stack[-1]
                pending = [p for p in graph[sha][1] if p in added and p not in floor]
                if pending:
                    stack.extend(pending)
                    continue
                stack.pop()
                best = None
                for p in graph[sha][1]:
                    value = graph[p][0] if p in prior and p in graph else floor.get(p)
                    if value is not None and (best is None or value > best):
                        best = value
                floor[sha] = best
        return floor

    def stale(sha, date, when):
        return sha not in inherited and min(when, observed.get(sha, when)) - date > STALE_ARRIVAL_DAYS * DAY

    def report(sha, date, when, kind, tip, field="committer", tag="B7"):
        where = "" if sha == tip else f" (non-tip commit {sha[:10]} under tip {tip[:10]})"
        timing = f"after the state recorded on {day(when)}" if kind == "push interval" else f"on {day(when)}"
        lag = (min(when, observed.get(sha, when)) - date) / DAY
        return (f"{tag} {branch} {kind} {timing} delivered commit {sha[:10]}{where} claiming "
                f"{field} date {day(date)} (at least {lag:,.0f} days earlier)")

    def inspect(tip, when, kind, prior, base=None):
        added = _reachable(graph, tip, prior)
        candidates = {s for s in added if stale(s, graph[s][0], when)}
        author_candidates = {s for s in added if stale(s, _adate(graph[s]), when)}
        if (candidates or author_candidates) and kind == "force_push" and base and base != zero:
            # Round 6 + Round 7 fix: on a date-preserving force-push rewrite (e.g. git filter-repo),
            # a delivered commit whose (committer date, author date, message) matches a commit
            # in `before` takes that original commit's observation so honest rewrites do not
            # become UNSUPPORTED. A re-delivery, even with an identical tree, always
            # caps CORROBORATED. Message lookups are bounded by MAX_PRESERVED_MSG_LOOKUPS;
            # date-matched candidates past the cap also fall back to capping CORROBORATED.
            preserved_map, cap_exceeded = _force_push_preserved(candidates | author_candidates, base, tip)
            if preserved_map or cap_exceeded:
                excused_fp = set()
                for nsha, osha in preserved_map.items():
                    orig_obs = observed.get(osha)
                    # Identical content and both dates were already in the before state.
                    # Judge the original delivery at its own event. Its first observation
                    # can also be a late rename or a branch deletion, neither an arrival here.
                    same_tree = (len(graph[nsha]) >= 4 and len(graph[osha]) >= 4
                                 and graph[nsha][3] and graph[nsha][3] == graph[osha][3])
                    if same_tree or (orig_obs is not None and not stale(osha, graph[nsha][0], orig_obs)):
                        excused_fp.add(nsha)
                    elif ((orig_obs is None or orig_obs == when) and created is not None
                          and created < ACTIVITY_LOG_START and graph[osha][0] < ACTIVITY_LOG_START):
                        excused_fp.add(nsha)
                if cap_exceeded:
                    excused_fp |= cap_exceeded
                    no_data.append(
                        f"B7 force_push preserved-copy message check reached cap ({MAX_PRESERVED_MSG_LOOKUPS} requests); "
                        f"{len(cap_exceeded)} date-matched commit(s) capped rather than flagged"
                    )
                if excused_fp:
                    candidates -= excused_fp
                    author_candidates -= excused_fp
                    oldest_fp = min(excused_fp, key=lambda s: (graph[s][0], s))
                    fp_date = graph[oldest_fp][0]
                    record_cap(
                        fp_date, oldest_fp,
                        f"corroboration withheld: {branch} force_push on {day(when)} rewrote commit {oldest_fp[:10]} "
                        f"with preserved dates ({day(fp_date)}); date-preserving history rewrites cannot be corroborated",
                    )
        prior_stale_hit = None
        anchors_covered = set()
        if (candidates or author_candidates) and kind == "branch_creation":
            anchors = historical_anchor(tip, when, added | prior)
            if anchors:
                # Only history under an earlier server record was re-delivered; the rest still arrives here.
                anchors_covered = covered_by(anchors, graph)
                candidates -= anchors_covered
                author_candidates -= anchors_covered
            if candidates or author_candidates:
                prior_cov, prior_stale_hit, prior_cap_hit = _prior_ref_redelivery(tip, when, added | prior, graph)
                if prior_stale_hit and late is None:
                    return prior_stale_hit
                if prior_cap_hit:
                    record_cap(*prior_cap_hit)
                if prior_cov:
                    candidates -= prior_cov
                    author_candidates -= prior_cov
        if candidates and prior and any(len(graph[s][1]) > 1 for s in added):
            kept = _first_parent_or_new_root(graph, tip, added)
            floor = published_floor(added, prior)
            # Excuse side-branch commits rooted in published history only when they are not dated before it.
            filtered = {s for s in candidates
                        if s in kept or (floor.get(s) is not None and graph[s][0] < floor[s] - DAY)}
            excused = candidates - filtered
            if excused:
                oldest_ex = min(excused, key=lambda s: (graph[s][0], s))
                ex_date = graph[oldest_ex][0]
                lag = (min(when, observed.get(oldest_ex, when)) - ex_date) / DAY
                record_cap(
                    ex_date, oldest_ex,
                    f"corroboration withheld: {branch} {kind} excused side-branch commit {oldest_ex[:10]} claiming "
                    f"committer date {day(ex_date)} ({lag:,.0f} days before delivery); long-lived feature branches look the same",
                )
            candidates = filtered
        if late is not None:
            for sha in candidates:
                late.observe(sha, graph[sha], min(when, observed.get(sha, when)))
        if prior_stale_hit:
            return prior_stale_hit
        if candidates:
            sha = min(candidates, key=lambda s: (graph[s][0], s))
            return report(sha, graph[sha][0], when, kind, tip)
        if author_candidates:
            sha = min(author_candidates, key=lambda s: (_adate(graph[s]), s))
            ad = _adate(graph[sha])
            record_cap(
                ad, sha,
                "corroboration withheld: "
                + report(sha, ad, when, kind, tip, field="author", tag="author-lag")
                + "; rebases and cherry-picks look the same",
            )
        return None

    first_stale = None
    prior, previous, last_time = set(), None, None
    for event in events:
        tip, base, when = event["after"], event.get("before"), ts(event["timestamp"])
        ev_kind = event.get("activity_type")
        creation = ev_kind == "branch_creation"
        if tip not in graph or (base and base != zero and base not in graph) or (creation and unresolved_rename):
            prior, previous, last_time = set(), None, None
            continue
        if not creation and base and base != zero and base != previous and base in graph:
            before = _reachable(graph, base)
            if previous in before:
                hit = inspect(base, last_time, "push interval", prior)
                first_stale = first_stale or hit
            # Mid-stream truncation (Claude round 5): if any delivery stream was truncated
            # at or before `when`, commits that arrived in the unread gap between `previous`
            # and `base` could have arrived as late as `when`. Cap CORROBORATED if any such
            # commit would be >30d stale against `when`.
            if previous is not None and trunc_boundary is not None and when >= trunc_boundary:
                added_gap = _reachable(graph, base, prior)
                maybe_stale = [
                    s for s in added_gap
                    if stale(s, min(graph[s][0], _adate(graph[s])), when)
                ]
                if maybe_stale:
                    oldest_g = min(maybe_stale, key=lambda s: (min(graph[s][0], _adate(graph[s])), s))
                    g_date = min(graph[oldest_g][0], _adate(graph[oldest_g]))
                    no_data.append(
                        f"default-branch delivery log truncated at {day(trunc_boundary)}: "
                        f"{len(maybe_stale)} commit(s) (oldest {oldest_g[:10]} claiming {day(g_date)}) "
                        f"arrived in an unread gap before {day(when)}"
                    )
                    record_cap(
                        g_date, oldest_g,
                        f"corroboration withheld: {branch} delivery log truncated at {day(trunc_boundary)} and "
                        f"{len(maybe_stale)} commit(s) (oldest {oldest_g[:10]} claiming {day(g_date)}) "
                        f"arrived in an unread gap before {day(when)}",
                    )
            prior = before
        # Re-creations need their own evidence, even when the old default ref has disappeared.
        if creation:
            prior = set()
        # For a force_push (E3b part B), commits already reachable from `before` (or `prior`)
        # were already on the default branch (e.g. a genuine reset to an ancestor stays clean),
        # while newly introduced commits not reachable from `before` are checked at `when`.
        if ev_kind == "force_push" and base and base != zero and base in graph:
            prior = prior | _reachable(graph, base)
        hit = inspect(tip, when, ev_kind, prior, base=base if (base and base in graph) else None)
        first_stale = first_stale or hit
        prior.update(_reachable(graph, tip, prior))
        previous, last_time = tip, when
    # Anything reachable now but absent at the last logged state arrived after that state.
    # Use the interval's lower bound. Never assign today's time to a historical delivery.
    if head in graph and previous is not None and head != previous and previous in _reachable(graph, head):
        hit = inspect(head, last_time, "push interval", prior)
        first_stale = first_stale or hit
        if trunc_boundary is not None:
            added_unread = [
                s for s in _reachable(graph, head, prior)
                if s not in inherited and (
                    s not in observed
                    or observed[s] - min(graph[s][0], _adate(graph[s])) > STALE_ARRIVAL_DAYS * DAY
                )
            ]
            if added_unread:
                oldest_un = min(added_unread, key=lambda s: (min(graph[s][0], _adate(graph[s])), s))
                un_date = min(graph[oldest_un][0], _adate(graph[oldest_un]))
                no_data.append(
                    f"default-branch delivery log truncated after {day(last_time)}: "
                    f"{len(added_unread)} later commit(s) (oldest {oldest_un[:10]} claiming {day(un_date)}) "
                    f"fell in the unread window"
                )
                record_cap(
                    un_date, oldest_un,
                    f"corroboration withheld: {branch} delivery log truncated after {day(last_time)} and "
                    f"{len(added_unread)} later commit(s) (oldest {oldest_un[:10]} claiming {day(un_date)}) "
                    f"arrived in the unread window",
                )
    return first_stale, best_cap()



class _SnapshotClaim(NamedTuple):
    date: float
    negative_lag: float
    sha: str
    author: float
    committer: float


class _LateSnapshots:
    def __init__(self):
        self.graph_incomplete = True  # Includes repositories with no logged deliveries.
        self.by_tree = {}
        self.release_dates = {}

    def observe(self, sha, entry, when):
        if len(entry) < 4 or not entry[3]:
            return
        cd, _, ad, tree = entry
        # An earlier conservative content date subsumes a later claim on the same tree.
        row = _SnapshotClaim(max(ad, cd), -(when - cd), sha, ad, cd)
        if tree not in self.by_tree or row < self.by_tree[tree]:
            self.by_tree[tree] = row

    def select(self, existing):
        checked = {}
        for c in existing:
            tree = (c["commit"].get("tree") or {}).get("sha")
            checked[tree] = min(checked.get(tree, float("inf")), max(commit_dates(c)[:2]))
        eligible = {tree: row for tree, row in self.by_tree.items()
                    if row.date < checked.get(tree, float("inf"))}
        if len(eligible) <= MAX_LATE_TREES:
            return sorted(eligible), len(eligible)
        # Dates prioritize two witnesses. Neither dates, tree order, nor caller-supplied
        # commit messages determine the remaining places in the sample.
        rank = {tree: _content_sample_key(tree) for tree in eligible}
        oldest = min(eligible, key=lambda t: (eligible[t].date, rank[t]))
        largest = min(eligible, key=lambda t: (eligible[t].negative_lag, rank[t]))
        selected = list(dict.fromkeys((oldest, largest)))
        # A dense burst of deliveries in one era should not crowd out sparse older
        # work. Reserve a global draw as well, so every remaining tree has a chance.
        years = defaultdict(list)
        for tree, row in eligible.items():
            years[int(row.date // (365.25 * DAY))].append(tree)
        for tree in selected:
            years.pop(int(eligible[tree].date // (365.25 * DAY)), None)
        for year in heapq.nsmallest(MAX_LATE_TREES - len(selected) - 1, years,
                                    key=lambda y: _content_sample_key(str(y))):
            selected.append(min(years[year], key=rank.__getitem__))
        selected.extend(heapq.nsmallest(MAX_LATE_TREES - len(selected), eligible.keys() - set(selected),
                                        key=rank.__getitem__))
        return selected, len(eligible)

    def inspect(self, name, existing, cache, external, out):
        trees, eligible = self.select(existing)
        snapshots = []
        wanted = set()
        for tree in trees:
            claim = self.by_tree[tree]
            sha = claim.sha
            try:
                author = dt.datetime.fromtimestamp(claim.author, dt.timezone.utc).isoformat()
                committer = dt.datetime.fromtimestamp(claim.committer, dt.timezone.utc).isoformat()
            except (ValueError, OverflowError, OSError):
                out["no_data"].append(f"content {sha[:10]}: unrepresentable Git timestamp")
                continue
            listing = api(f"/repos/{name}/git/trees/{tree}?recursive=1")
            if not isinstance(listing, dict) or "tree" not in listing:
                out["no_data"].append(f"content {sha[:10]}: tree unavailable")
                continue
            commit = dict(sha=sha, commit=dict(author=dict(date=author), committer=dict(date=committer),
                                               tree=dict(sha=tree)))
            blobs = (e for e in listing["tree"] if e.get("type") == "blob")
            groups = _content_candidates(blobs, claim.date < iso_ts("2020-06-01"))
            wanted.update(_selected_content(groups))
            snapshots.append((commit, listing))
        if len(snapshots) < eligible:
            out["no_data"].append(f"late snapshot content: read {len(snapshots)} of {eligible} eligible distinct tree listings "
                                  f"(BDSCAN_SAMPLE_KEY={CONTENT_SAMPLE_KEY.hex()})")
        missing = wanted - cache.keys()
        if missing and (api is _github_api or _rewrite_pack is not _github_pack):
            deadline = time.monotonic() + REWRITE_CONTENT_SECONDS
            meter = {"requests": 0, "bytes": 0, "limit": REWRITE_PACK_BYTES}
            try:
                with _bare_pack_reader(name, deadline, meter) as (git, install):
                    install(missing, False)
                    for oid, body in _pack_blob_bodies(git, missing):
                        cache[oid] = body.decode("utf-8", "replace")
            except (OSError, ValueError, http.client.HTTPException, subprocess.SubprocessError) as exc:
                out["no_data"].append(f"late snapshot Git blobs unavailable ({type(exc).__name__}); bounded REST fallback")
        remaining = wanted - cache.keys()
        fallback = set(heapq.nsmallest(MAX_LATE_REST_BLOBS, remaining, key=_content_sample_key))
        _read_content_blobs(name, fallback, cache)
        # Keep the content checker from retrying past the shared fallback budget.
        cache.update(dict.fromkeys(remaining - fallback))
        for c, listing in snapshots:
            hits, notes = check_content_epochs(name, c, check_external=external, no_data=out["no_data"],
                                               blob_cache=cache, tree_data=listing, release_dates=self.release_dates)
            out["contradictions"].extend(hits)
            out["notes"].extend(notes)


def _content_targets(head, oldest, sample):
    """Keep the endpoints and inspect up to two interior snapshots at their own dates."""
    targets = [head]
    if oldest["sha"] != head["sha"] and oldest["commit"].get("tree"):
        targets.append(oldest)
    dated = {c["sha"]: max(commit_dates(c)[:2]) for c in sample if c["commit"].get("tree")}
    lag = {}
    for child in sample:
        for parent in child.get("parents", []):
            oid = parent["sha"]
            if oid in dated and child["sha"] in dated:
                lag[oid] = max(lag.get(oid, 0), dated[child["sha"]] - dated[oid])
    checked = {c["commit"]["tree"]["sha"]: dated[c["sha"]] for c in targets}
    # Prefer the earlier side of the largest observed parent-to-child date gap.
    # For identical trees the earliest conservative claim subsumes all later checks.
    candidates = sorted((c for c in sample if c["sha"] in dated),
                        key=lambda c: (-lag.get(c["sha"], 0), dated[c["sha"]], c["sha"]))
    endpoint_count = len(targets)
    for c in candidates:
        tree = c["commit"]["tree"]["sha"]
        if dated[c["sha"]] < checked.get(tree, float("inf")):
            targets.append(c)
            checked[tree] = dated[c["sha"]]
            if len(targets) == endpoint_count + 2:
                break
    return targets


_PROOF_CLAIM = {
    "C8": "A", "C10": "A", "C12": "A", "C15": "A", "C19": "A",
    "C6": "B", "C7": "B", "C17": "B", "C18": "B",
    "B1": "C", "B1-AUTH": "C", "B2": "C", "B2-AUTH": "C", "B3": "C", "B3-AUTH": "C",
}
_CLAIM_SUBJECT = {"A": "the work", "B": "the commit object", "C": "the history GitHub served"}
_CLAIM_DETAIL = {
    "A": "the snapshot contains content that postdates its claimed date",
    "B": "the recorded date conflicts with evidence about this object",
    "C": "GitHub previously served the same tree and message with later dates",
}


def _label_proofs(out):
    # Classify all distinct proofs before applying the report's ten-line limit.
    proofs = list(dict.fromkeys(out["contradictions"]))
    rules = {line.partition(" ")[0] for line in proofs}
    # A rule missing from the table must never crash a scan: report it, leave its line unlabeled.
    unknown = sorted(rule for rule in rules if rule not in _PROOF_CLAIM)
    if unknown:
        out["no_data"].append("proof claim type unclassified for rule(s): " + ", ".join(unknown))
    established = {_PROOF_CLAIM[rule] for rule in rules if rule in _PROOF_CLAIM}
    claims = [claim for claim in ("A", "B", "C") if claim in established]
    out["claims"] = claims
    if not claims:
        out["contradictions"] = proofs[:10]
        return
    strongest = claims[0]
    summary = f"Proof concerns: {_CLAIM_SUBJECT[strongest]} ({_CLAIM_DETAIL[strongest]})."
    forward = "C17 shows a forward clock, not backdating."
    if "C17" in rules:
        summary += " " + forward
    out["proof_summary"] = summary
    labeled = []
    for line in proofs[:10]:
        rule = line.partition(" ")[0]
        claim = _PROOF_CLAIM.get(rule)
        if claim is None:
            labeled.append(line)
            continue
        suffix = f" [{claim}: {_CLAIM_SUBJECT[claim]}]"
        if rule == "C17":
            suffix += " " + forward
        labeled.append(line + suffix)
    out["contradictions"] = labeled


def scan(name, check_external=True, use_clone=False):
    out = {"repo": name, "contradictions": [], "claims": [], "proof_summary": None, "notes": [], "no_data": []}
    repo = api(f"/repos/{name}")
    if not repo:
        out["verdict"] = "NOT READABLE"
        return out
    created = ts(repo["created_at"])
    default_branch = repo.get("default_branch") or "main"
    is_private = bool(repo.get("private"))
    out["created"] = day(created)
    out["default_branch"] = default_branch

    # ---- Commit sample: newest 100 + true oldest 100 (fixes short last-page bug in Bypass 6)
    newest, h = api(f"/repos/{name}/commits?per_page=100", headers=True)
    if not newest:
        out["verdict"] = "EMPTY"
        return out
    m = re.search(r'[?&]page=(\d+)>; rel="last"', (h.get("Link") or "") if h else "")
    pages = int(m.group(1)) if m else 1
    oldest = []
    if pages > 1:
        # Keep tail pages on the sampled tip while establishing default-branch ancestry.
        pin = f"&sha={newest[0]['sha']}" if repo.get("fork") else ""
        last_page = api(f"/repos/{name}/commits?per_page=100&page={pages}{pin}") or []
        oldest.extend(last_page)
        if len(last_page) < 100 and pages > 2:
            prev_page = api(f"/repos/{name}/commits?per_page=100&page={pages - 1}{pin}") or []
            oldest.extend(prev_page)

    fork_floors, fork_dates, direct_unique = _fork_provenance(
        name, repo, newest[0]["sha"], newest + oldest, out["no_data"],
    )
    sample_map = {c["sha"]: c for c in newest + oldest}
    # Codex Finding #10: only claim whole-history coverage when EVERY page was actually fetched!
    # With pages == 3 and len(last_page) == 100, page 2 was skipped, so whole_history is False.
    fetched_all_pages = (pages <= 2) or (pages == 3 and len(last_page) < 100)
    out["sample_is_whole_history"] = fetched_all_pages

    # Optional --clone mode scans 100% of commit headers across all refs (closes Bypass 6 & 8 completely)
    if use_clone:
        cloned = clone_scan_commits(name)
        if cloned:
            for c in cloned:
                if c["sha"] not in sample_map:
                    sample_map[c["sha"]] = c
            out["sample_is_whole_history"] = True
            out["clone_used"] = True
        else:
            out["no_data"].append("--clone failed; fell back to API sampling")

    sample = list(sample_map.values())
    out["commits_sampled"] = len(sample)

    # Track BOTH author and committer dates (closes Bypass 2)
    all_dates = []
    comm_dates = []
    for c in sample:
        ad, cd, mn = commit_dates(c)
        all_dates.append(mn)
        comm_dates.append(cd)
    all_dates.sort()
    comm_dates.sort()
    claimed_first = all_dates[0]
    claimed_last = max(comm_dates[-1], all_dates[-1])
    out["claimed_first"], out["claimed_last"] = day(claimed_first), day(claimed_last)

    # ---- Class C metadata checks on default branch sample
    for c in sample:
        out["contradictions"].extend(check_commit_metadata(c, notes=out["notes"]))

    # ---- Sample non-default branches (closes Bypass 8 without requiring --clone)
    branches = api(f"/repos/{name}/branches?per_page=30") or []
    extra_branches = [b["name"] for b in branches if b["name"] != default_branch][:MAX_EXTRA_BRANCHES]
    out["extra_branches_checked"] = len(extra_branches)
    for bname in extra_branches:
        bcs = api(f"/repos/{name}/commits?sha={urllib.parse.quote(bname, safe='')}&per_page=30") or []
        for c in bcs:
            if c["sha"] not in sample_map:
                out["contradictions"].extend(check_commit_metadata(c, branch_label=bname, notes=out["notes"]))

    # ---- Class B: /activity checks (force_push + branch_swap + stale push arrival)
    fps, dels, cres, pushes_def, first_logged, act_meta = fetch_activity_prioritized(name, default_branch)
    act_meta = act_meta or {}
    if act_meta.get("fps_def_truncated") or act_meta.get("fps_all_truncated"):
        out["no_data"].append(
            f"force-push activity exceeds {MAX_ACTIVITY_PAGES} pages: only the oldest entries were read"
        )
    if fps is None:
        out["no_data"].append("activity log not readable: B1, B2, B6 not run")
        fps = []
    elif not fps and not dels:
        out["no_data"].append("no force-push or branch deletion in the activity log: B1, B2, B6 had nothing to compare")
    if not first_logged:
        out["no_data"].append("activity log is empty: no server push time for any commit (pre-2023-03-07 or untouched)")

    rewrite_jobs = []
    for a in fps[:MAX_FORCE_PUSHES]:
        rewrite_jobs.append((a["before"], a["after"], a["ref"], a["timestamp"], "force_push"))

    # Pair branch_deletion -> subsequent branch_creation on the SAME ref (closes Bypass 1!)
    cres_by_ref = {}
    for cr in cres:
        cres_by_ref.setdefault(cr["ref"], []).append(cr)
    swap_pairs = []
    for d in dels:
        cand_creates = [
            cr for cr in cres_by_ref.get(d["ref"], [])
            if cr["timestamp"] >= d["timestamp"] and cr["after"] != d["before"]
        ]
        if cand_creates:
            # Pick the earliest creation right after deletion
            cr = min(cand_creates, key=lambda x: x["timestamp"])
            swap_pairs.append((d["before"], cr["after"], d["ref"], cr["timestamp"], "branch_swap"))
    for job in swap_pairs[:MAX_BRANCH_SWAPS]:
        rewrite_jobs.append(job)

    # Build earliest GitHub arrival (`after` of push/branch_creation/force_push/merge) AND
    # earliest presence (`after` or `before`) across all fetched activity events.
    all_act_events = (
        list(fps or []) + list(act_meta.get("raw_def_befores") or [])
        + list(dels or []) + list(cres or []) + list(pushes_def or []) + list(first_logged or [])
    )
    earliest_seen = _build_earliest_seen(all_act_events)
    earliest_present = _ancestor_bounds(sample, _build_earliest_present(all_act_events), earliest_seen)

    # Part (c): C17 mis-dated proof on sampled commits (claims committer date >1d after GitHub held it or future)
    out["contradictions"].extend(_check_future_vs_server(sample, earliest_present))

    content_store = _RewriteContentStore()
    rewrite_graph = _rest_commit_graph(sample)
    attempted_tips = set()

    def fetch_graph(tips):
        attempted_tips.update(tips)
        fetched = _fetch_arrival_graph(name, tips, out["no_data"])
        if fetched:
            rewrite_graph.update(fetched)
        return fetched

    prs = api(f"/repos/{name}/pulls?state=all&sort=created&direction=asc&per_page=5") or []
    releases = api(f"/repos/{name}/releases?per_page=5") or []
    late = _LateSnapshots()
    stale_note, b7_cap_note = _stale_default_arrival(
        name, default_branch, newest[0]["sha"], sample, cres, pushes_def,
        earliest_present, fork_floors, prs, releases, out["notes"], out["no_data"],
        deliveries_truncated=bool(act_meta.get("deliveries_def_truncated")),
        trunc_boundary=act_meta.get("deliveries_trunc_boundary"),
        created=created,
        deletions=dels, fetch_graph=fetch_graph, late=late,
    )
    # Preserve B7's priority for required default-ref tips. Fetch remaining historical
    # refs together, best-effort, without re-fetching the default graph per rewrite.
    if rewrite_jobs and api is _default_api:
        # Tips may be present in the REST sample while their parents are missing.
        # Expand only tips whose ancestry the existing graph does not already cover.
        tips = {oid for job in rewrite_jobs for oid in job[:2]} - attempted_tips
        known = set()
        missing = set()
        for tip in sorted(tips):
            closure = _reachable(rewrite_graph, tip, stop=known)
            if closure.issubset(rewrite_graph):
                known.update(closure)
            else:
                missing.add(tip)
        if missing:
            fetch_graph(missing)
    rewrite_bounds = earliest_present
    if rewrite_graph and (rewrite_jobs or dels or act_meta.get("raw_def_befores")):
        rewrite_bounds = _propagate_bounds({s: entry[1] for s, entry in rewrite_graph.items()}, earliest_present, earliest_seen)
    with ThreadPoolExecutor(6) as pool:
        res = [
            r for r in pool.map(
                lambda j: pair_rewrite(name, *j, earliest_seen=earliest_seen, earliest_present=rewrite_bounds,
                                       default_sample=newest + oldest, graph=rewrite_graph, no_data=out["no_data"], content_store=content_store),
                rewrite_jobs,
            ) if r["readable"]
        ]

    out["force_pushes_checked"] = sum(1 for r in res if r["kind"] == "force_push")
    out["branch_swaps_checked"] = sum(1 for r in res if r["kind"] == "branch_swap")
    if len(fps) > MAX_FORCE_PUSHES:
        skipped = fps[MAX_FORCE_PUSHES:]
        sk_def = sum(1 for a in skipped if a.get("_is_default"))
        out["no_data"].append(
            f"{len(skipped)} newer force-pushes not examined ({sk_def} on the default branch, {len(skipped) - sk_def} on other refs)"
        )

    relocated_targets = []
    content_notes = []
    for r in res:
        if r.get("relocated"):
            moved = r["relocated"]
            relocated_targets.append(moved)
            if not any("directory relocation" in note for note in r["content_notes"]):
                out["notes"].append(f"directory relocation: {r['before'][:10]} and {moved['sha'][:10]} share relocated project content; original date unresolved")
        tag = "B1" if r["kind"] == "force_push" else "B2"
        verb = "force-pushed" if r["kind"] == "force_push" else "deleted & recreated"
        ref_short = r["ref"].split("/")[-1]
        out["contradictions"].extend(r.get("c17_proofs") or [])
        out["notes"].extend(r.get("dir_unknown_notes") or [])
        if r["back_comm"]:
            uniform = max(r["back_comm"]) - min(r["back_comm"]) < 60
            out["contradictions"].append(
                f"{tag} {ref_short} {verb} {r['time'][:10]}: {len(r['back_comm'])} commit(s) with identical tree & message moved "
                f"{'author and committer dates back' if r['back_auth'] else 'the committer date back to before its own author date'}; committer date is "
                f"{-min(r['back_comm'])/DAY:,.0f} days earlier{' (uniform shift)' if uniform and len(r['back_comm']) > 1 else ''}; old tip {r['before'][:10]} still served"
            )
        elif r["back_auth"]:
            uniform = max(r["back_auth"]) - min(r["back_auth"]) < 60
            out["contradictions"].append(
                f"{tag}-AUTH {ref_short} {verb} {r['time'][:10]}: {len(r['back_auth'])} commit(s) with identical tree & message moved author date "
                f"{-min(r['back_auth'])/DAY:,.0f} days earlier{' (uniform shift)' if uniform and len(r['back_auth']) > 1 else ''}; old tip {r['before'][:10]} still served"
            )
        elif r["stale"] and not r["content_notes"]:
            out["notes"].append(
                f"B6 {ref_short} {verb} {r['time'][:10]} delivered commit(s) {r['tip_age']/DAY:,.0f} days old, no twin matched within {PAIR_DEPTH} commits"
            )

        content_notes.extend(r["content_notes"])

    # ---- Roadmap #1: Global dangling-commit pool (OLD_POOL vs NEW_POOL) ----
    # Pairs historical replaced/deleted `before` SHAs across all refs (including cross-ref
    # deletions, multi-step empty-commit laundering, and default-branch floods) against current live commits.
    same_ref_del_befores = {j[0] for j in swap_pairs}
    cross_ref_dels = [d for d in dels if d.get("before") not in same_ref_del_befores]
    # Reserve turns for both sources after filtering reachable SHAs and duplicates.
    reachable_sample = {c["sha"] for c in newest + oldest}
    raw_default = act_meta.get("raw_def_befores") or []
    def eligible_events(events):
        seen = set(reachable_sample)
        for event in events:
            oid = event.get("before")
            if oid and oid != "0" * 40 and oid not in seen:
                seen.add(oid)
                yield event

    dangling_pool = [e for pair in itertools.zip_longest(eligible_events(raw_default), eligible_events(cross_ref_dels))
                     for e in pair if e is not None]
    dangling_pool.extend(fps[MAX_FORCE_PUSHES:])
    out["notes"].extend(content_notes)
    if not out["contradictions"] and dangling_pool:
        b3_proofs, b3_notes = scan_dangling_pool(
            name, dangling_pool, newest, existing_shas=reachable_sample,
            earliest_seen=earliest_seen, earliest_present=rewrite_bounds, no_data=out["no_data"], graph=rewrite_graph, default_sample=sample, content_store=content_store, content_notes=content_notes,
        )
        out["contradictions"].extend(b3_proofs)
        out["notes"].extend(b3_notes)

    stale_arrival_detected = bool(stale_note)
    if stale_note:
        out["notes"].append(stale_note)

    # ---- Roadmap #4: Audit user GPG/SSH signing key upload dates on verified non-GitHub commits ----
    out["notes"].extend(audit_user_signing_keys(sample))

    oldest_commit = min(sample, key=lambda c: commit_dates(c)[2])
    content_targets = _content_targets(newest[0], oldest_commit, sample)
    # A historical relocated snapshot can carry independent format evidence of its own.
    if relocated_targets:
        moved = min(relocated_targets, key=lambda c: max(commit_dates(c)[:2]))
        if all(c["sha"] != moved["sha"] for c in content_targets):
            content_targets.append(moved)
    content_cache = {}
    for target in content_targets:
        c_hits, c_notes = check_content_epochs(name, target, check_external=check_external,
                                               no_data=out["no_data"], blob_cache=content_cache, release_dates=late.release_dates)
        out["contradictions"].extend(c_hits)
        out["notes"].extend(c_notes)


    # ---- Anchors: independent server-clock sightings
    # Codex Finding #4: filter candidate GitHub-signed commits through GraphQL `wasSignedByGitHub`
    # when live so a user-signed commit with display name "GitHub" can never forge a GitHub anchor.
    gh_cand_commits = sorted((c for c in sample if github_signed(c)), key=lambda c: ts(c["commit"]["committer"]["date"]))
    confirmed, _, unavailable = _verify_github_signed_graphql(name, [c["sha"] for c in gh_cand_commits])
    gh_verified_commits = [c for c in gh_cand_commits if c["sha"] in confirmed or c["sha"] in unavailable]
    if unavailable:
        out["no_data"].append(
            f"GraphQL signer identity unavailable for {len(unavailable)} candidate(s); using their REST verification"
        )
    sightings = [("repo created", created)]
    pre_repo_floor = created   # the earliest date this history could have existed on GitHub (fork: upstream's creation)
    if not gh_verified_commits:
        out["no_data"].append("no GitHub-signed commit in the sample: no cryptographic anchor inside history")
    # The anchor sighting is appended below, after the fork block fixes pre_repo_floor: GitHub cannot
    # have signed a commit in a repo that did not exist yet, so a web-flow commit dated before this
    # repo's floor was copied in from somewhere else and must not anchor anything (lab N1b / N11).
    if first_logged:
        sightings.append(("earliest logged push", ts(first_logged[0]["timestamp"])))
    if prs:
        sightings.append(("earliest PR", ts(prs[0]["created_at"])))
        # Check if an existing merged PR's merge commit is now unreachable from HEAD (sign of a history wipe!)
        merged_prs = [p for p in prs if p.get("merged_at") and p.get("merge_commit_sha")]
        for mp in merged_prs[:2]:
            cmp_pr = api(f"/repos/{name}/compare/{mp['merge_commit_sha']}...{newest[0]['sha']}")
            if isinstance(cmp_pr, dict) and cmp_pr.get("status") == "diverged":
                out["notes"].append(
                    f"B8 merged PR #{mp['number']} ({mp['merged_at'][:10]}, {mp['merge_commit_sha'][:10]}) is no longer an ancestor of {default_branch}: history was rewritten"
                )
                break
    if releases:
        # Codex Finding #7: GitHub release `created_at` copies the annotated tagger date (caller-controlled!).
        # Use `published_at` exclusively for the independent server publication timestamp.
        rel_times = [ts(r["published_at"]) for r in releases if r.get("published_at") and not r.get("draft")]
        if rel_times:
            sightings.append(("earliest GitHub release published", min(rel_times)))

    if check_external and not is_private and (created < ACTIVITY_LOG_START or claimed_first < created - 30 * DAY):
        default_shas = {c["sha"] for c in newest}
        def contains_revision(sha):
            return sha in default_shas or compare_ancestry(name, sha, newest[0]["sha"]) in ("ahead", "identical")
        swh_t = check_swh_anchor(name, created, contains_revision)
        if swh_t:
            label = "Software Heritage archived revision in current history" if swh_t < created else "Software Heritage first visit"
            sightings.append((label, swh_t))

    fork_gap = 0
    if repo.get("fork"):
        # A fork-only patch may have been authored before forking. Its committer clock is the claim.
        gaps = [(fork_floors.get(sha, (created, name))[0] - cd, sha, cd) for sha, cd in fork_dates.items()]
        gap_seconds, worst_sha, worst_cd = max(gaps)
        fork_gap = max(0, gap_seconds / DAY)
        if fork_gap > 1:
            floor, origin = fork_floors.get(worst_sha, (created, name))
            if worst_sha in fork_floors:
                provenance = f"is inherited from {origin}"
            elif worst_sha in direct_unique:
                provenance = "is unique to this fork"
            else:
                provenance = "has no verified upstream ancestry"
            out["notes"].append(
                f"fork commit {worst_sha[:10]} {provenance} yet claims {day(worst_cd)}, "
                f"{fork_gap:,.0f} days before its verified repository floor {day(floor)}"
            )
        # Report the relevant origin even when a separate fork-only commit falls inside the 30-day window.
        if fork_floors and fork_gap <= 30:
            floor, origin = min(fork_floors.values())
            sightings.append((f"upstream {origin} created", floor))
            out["notes"].append(f"verified upstream ancestry goes back to {day(floor)} in {origin}")
        pre_repo_floor = fork_floors.get(oldest_commit["sha"], (created, name))[0]

    # A transplanted signature cannot anchor this repository. Apply each SHA's own origin floor.
    anchors, foreign = [], []
    for c in gh_verified_commits:
        signed_at = commit_dates(c)[1]
        floor = fork_floors.get(c["sha"], (created, name))[0]
        (anchors if signed_at >= floor - DAY else foreign).append(signed_at)
    if anchors:
        sightings.append(("earliest GitHub-signed commit in sample", anchors[0]))
    # Codex Finding #9: Also credit an exact-SHA contemporaneous arrival in /activity for the oldest
    # claimed commit (e.g. reelinfinity/exploring-solid: unsigned commit arrived 35s after its commit date!).
    oldest_sha = oldest_commit["sha"]
    oldest_seen = earliest_seen.get(oldest_sha)
    if oldest_seen is not None and oldest_seen >= pre_repo_floor - DAY and -DAY <= oldest_seen - claimed_first <= 30 * DAY:
        if not anchors or oldest_seen < anchors[0]:
            anchors = sorted(anchors + [oldest_seen])
        sightings.append(("earliest exact-SHA arrival in activity log", oldest_seen))
    if foreign:
        # Not a contradiction: mirroring or copying another GitHub repo into a new one carries its
        # web-flow commits along, which is legitimate and looks identical. It just cannot corroborate.
        out["notes"].append(
            f"B9 {len(foreign)} GitHub-signed commit(s) claim dates before their respective repository floors "
            f"(oldest {day(foreign[0])}), earlier than any repo that could hold them, so they are not used as an anchor: "
            f"GitHub did not sign them here. Check /search/commits?q=hash:<sha> for the repo they came from"
        )

    label, first_sighting = min(sightings, key=lambda s: s[1])
    out["first_sighting"] = f"{day(first_sighting)} ({label})"
    if late.graph_incomplete:
        for c in sample:
            ad, cd, _ = commit_dates(c)
            if max(ad, cd) < first_sighting - DAY:
                late.observe(c["sha"], (cd, (), ad, (c["commit"].get("tree") or {}).get("sha")), first_sighting)
    late.inspect(name, content_targets, content_cache, check_external, out)
    _label_proofs(out)
    gap = (first_sighting - claimed_first) / DAY
    repo_gap = (pre_repo_floor - claimed_first) / DAY
    before = sum(d < first_sighting - DAY for d in all_dates)
    if repo.get("fork"):
        before = sum(
            fork_floors.get(c["sha"], (created, name))[0] - commit_dates(c)[1] > DAY for c in sample
        )
    out["unsupported_commits"] = before

    # ---- Verdict logic (fixes Bypass 5 false-CORROBORATED bug!)
    # A repo can ONLY be CORROBORATED if:
    #   1. Zero contradictions;
    #   2. No commits predate repo.created_at by >1 day (a GitHub commit signed today cannot corroborate
    #      claims from before the repo existed!);
    #   3. No stale arrival anomaly (>30d lag on default-branch push/creation);
    #   4. Earliest GitHub-signed commit is within 30 days of claimed_first.
    # Two-sided (Codex round 3 #6): a claim more than a day AFTER GitHub's own record is not corroborated
    # by it (nilo06/ito: dated 2027-02-14, branch created 2026-03-10, shown as "within 0 days").
    # Also withhold CORROBORATED when B7 saw a >30d author-date lag, excused a side-branch commit, or
    # hit a truncated delivery gap (E1/E4/E3c), or a dated content-only rewrite matched.
    would_corroborate = bool(
        anchors and max(repo_gap, fork_gap) <= 1.0 and -DAY <= (anchors[0] - claimed_first) <= 30 * DAY
    )
    metadata_or_license_cap = any(n.startswith(("C1 ", "C14 ")) for n in out["notes"])
    corroboration_capped = bool(b7_cap_note or content_notes or metadata_or_license_cap)
    if out["contradictions"]:
        out["verdict"] = "CONTRADICTED"
    elif gap > 30 or fork_gap > 30 or stale_arrival_detected:
        out["verdict"] = "UNSUPPORTED"
        if gap > 30 and fork_gap <= 30:
            out["notes"].append(
                f"{before} of {len(all_dates)} sampled commits claim dates before any outside record, the oldest by {gap/365.25:.1f} years. Imports and copied history look the same."
            )
    elif would_corroborate and not corroboration_capped:
        out["verdict"] = "CORROBORATED"
        out["notes"].append(
            f"GitHub's own clock dated a commit {day(anchors[0])}, within {abs(anchors[0] - claimed_first) / DAY:.0f} days of the oldest claimed date (and repo existed from {day(created)})"
        )
    else:
        out["verdict"] = "CONSISTENT, NOT CONFIRMED"
        # Round 3 review #1 & #2: append the cap note only when it actually changed the verdict from
        # CORROBORATED, and keep the repo-gap explanation whenever repo_gap > 1.0.
        if would_corroborate and b7_cap_note:
            out["notes"].append(b7_cap_note)
        if would_corroborate and metadata_or_license_cap:
            out["notes"].append("Corroboration withheld because sampled identity or license metadata postdates its claimed date.")
        if repo_gap > 1.0:
            out["notes"].append(
                f"oldest claimed date ({day(claimed_first)}) precedes {day(pre_repo_floor)} (earliest repo that could hold it) by {repo_gap:.0f} days; GitHub-signed commits created later cannot corroborate pre-repo dates"
            )
        elif not (would_corroborate and corroboration_capped):
            out["notes"].append(
                "no date precedes the repo, but nothing on GitHub's clock confirms when the early commits arrived"
            )
    return out


def print_report(r):
    print(f"\n=== {r['repo']}: {r['verdict']}")
    if r.get("proof_summary"):
        print("   ", r["proof_summary"])
    if "claimed_first" in r:
        print(
            f"    claims {r['claimed_first']} to {r['claimed_last']} | repo created {r['created']} | first outside record {r['first_sighting']}"
        )
        print(
            f"    sampled {r['commits_sampled']} commits{'' if r['sample_is_whole_history'] else ' (newest + oldest ~100 only)'}"
            f" | force-pushes: {r['force_pushes_checked']} | branch-swaps: {r['branch_swaps_checked']} | extra branches: {r['extra_branches_checked']}"
        )
    for line in r["contradictions"]:
        print("    PROOF  ", line)
    for line in r["notes"]:
        print("    note   ", line)
    for line in r["no_data"]:
        print("    no data", line)


def main():
    ap = argparse.ArgumentParser(description="Backdated GitHub repository scanner")
    ap.add_argument("repos", nargs="+", help="owner/repo targets")
    ap.add_argument("--json", action="store_true", help="Output JSON array instead of text")
    ap.add_argument("--no-external", action="store_true", help="Skip PyPI/npm/crates/Go/SWH lookups")
    ap.add_argument("--clone", action="store_true", help="Treeless bare clone to scan 100%% of commit headers")
    args = ap.parse_args()

    results = [scan(r, check_external=not args.no_external, use_clone=args.clone) for r in args.repos]
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print_report(r)


if __name__ == "__main__":
    main()
