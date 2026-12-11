"""Regression & false-positive test suite for hardened scan.py.

Covers:
  1. Pure unit tests (parsers, AST syntax epochs, lockfile format epochs, metadata rules).
  2. Live adversarial regression tests against cabibbz/audiokyc + all 6 bypass lab repos.
  3. Live false-positive control sweep (including Infinity-X-Devices and hashicorp/terraform).

Usage:
  GH_TOKEN=$(gh auth token) python test_scan.py [--unit-only]
"""
import argparse
import base64
import datetime as dt
import hashlib
import io
import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
if not os.environ.get("GH_TOKEN"):
    try:
        os.environ["GH_TOKEN"] = subprocess.check_output(["gh", "auth", "token"], text=True).strip()
    except Exception:
        pass

import scan


def _content_note_only(result, *rules):
    """A planted content-only rewrite must be reported and cap the verdict."""
    rules = rules or ("B1-BLOB", "B1-NORM", "B2-BLOB", "B2-NORM", "B3-NORM")
    return (result["verdict"] in ("UNSUPPORTED", "CONSISTENT, NOT CONFIRMED")
            and not result.get("contradictions", result.get("proofs"))
            and any(n.partition(" ")[0] in rules and "not proof" in n for n in result["notes"]))


class _RewriteFixture:
    """Canonical Git objects and a depth-one pack for offline upload-pack tests."""
    def __init__(self):
        self.objects = {}
        self.children = {}
        self.calls = []

    def put(self, kind, body, children=()):
        oid = hashlib.sha1(kind + b" " + str(len(body)).encode() + b"\0" + body).hexdigest()
        self.objects[oid] = (kind, body)
        self.children[oid] = children
        return oid

    def tree(self, files):
        nested = {}
        for path, body in files.items():
            node = nested
            parts = path.split(b"/")
            for part in parts[:-1]:
                node = node.setdefault(part, {})
            node[parts[-1]] = self.put(b"blob", body)
        def build(node):
            rows, children = [], []
            for name, value in sorted(node.items(), key=lambda x: x[0] + (b"/" if isinstance(x[1], dict) else b"")):
                if isinstance(value, dict):
                    oid = build(value)
                    children.append(oid)
                    mode = b"40000"
                else:
                    oid, mode = value, b"100644"
                rows.append(mode + b" " + name + b"\0" + bytes.fromhex(oid))
            return self.put(b"tree", b"".join(rows), children)
        return build(nested)

    def commit(self, tree, message, parents=(), stamps=(1500000000, 1500000000)):
        headers = ["tree " + tree] + ["parent " + p for p in parents]
        headers += [f"{k} Dev <dev@example.org> {t} +0000" for k,t in zip(("author","committer"),stamps)]
        return self.put(b"commit", ("\n".join(headers) + "\n\n" + message + "\n").encode(), [tree])

    def pack(self, name, wants, trees_only, deadline, meter):
        import struct
        import zlib
        selected, stack = set(), list(wants)
        while stack:
            oid = stack.pop()
            if oid not in selected:
                selected.add(oid)
                stack.extend(self.children[oid])
        raw = bytearray(b"PACK" + struct.pack(">II", 2, len(selected)))
        for oid in sorted(selected):
            kind, body = self.objects[oid]
            n = len(body)
            tag = {b"commit": 1, b"tree": 2, b"blob": 3}[kind] << 4 | n & 15
            n >>= 4
            while n:
                raw.append(tag | 128)
                tag, n = n & 127, n >> 7
            raw.append(tag)
            raw.extend(zlib.compress(body))
        self.calls.append((trees_only, len(wants)))
        return raw + hashlib.sha1(raw).digest()


class Round25Tests(unittest.TestCase):
    def interior(self, honest=False, logged=True):
        dates = [f"2018-01-0{i}T00:00:00Z" for i in range(1, 8)] + ["2025-01-01T00:00:00Z"]
        if honest:
            dates[3] = "2020-01-04T00:00:00Z"
        commits = [dict(_commit(str(i), date, f"tree{i}"), parents=[{"sha": str(i-1)}] if i else [])
                   for i, date in enumerate(dates)]
        # The first push already trips B7. The package is introduced in the second.
        events = [dict(ref="refs/heads/main", activity_type="push", before="0" * 40, after="2",
                       timestamp="2024-01-01T00:00:00Z", id=1),
                  dict(ref="refs/heads/main", activity_type="push", before="2", after="7",
                       timestamp=dates[-1], id=2)]
        trees_read = []
        def api(path, headers=False, **kwargs):
            value = []
            if path == "/repos/test/late":
                value = dict(default_branch="main", created_at=dates[-1], private=False)
            elif "/commits?" in path:
                value = list(reversed(commits))
            elif "/git/trees/" in path:
                tree = path.split("/")[-1].split("?")[0]
                trees_read.append(tree)
                value = {"tree": [dict(type="blob", path="requirements.txt", sha="package", size=14)]
                         if tree == "tree3" else []}
            elif "/git/blobs/" in path:
                value = {"content": base64.b64encode(b"example==2.0").decode()}
            return (value, {}) if headers else value
        with patch.object(scan, "api", api), patch.object(scan, "check_swh_anchor", return_value=None), patch.object(
                scan, "_pypi_release_ts", return_value=scan.iso_ts("2019-01-01")), patch.object(
                scan, "fetch_activity_prioritized", return_value=([], [], [], events if logged else [], [], {})):
            result = scan.scan("test/late")
        self.assertIn("tree3", trees_read)
        return result

    def test_late_interior_pin(self):
        r = self.interior()
        self.assertEqual(r["verdict"], "CONTRADICTED")
        self.assertTrue(any(p.startswith("C10 3 ") for p in r["contradictions"]))
        self.assertEqual(r["claims"], ["A"])

    def test_honestly_dated_interior_pin(self):
        self.assertEqual(self.interior(honest=True)["contradictions"], [])

    def test_pre_sighting_without_deliveries(self):
        self.assertEqual(self.interior(logged=False)["claims"], ["A"])

    def test_late_tree_sampling_is_order_independent_and_date_sensitive(self):
        late = scan._LateSnapshots()
        for i in range(40):
            stamp = scan.iso_ts(f"{2000 + i % 6}-01-15") + i
            late.observe(str(i), (stamp, [], stamp, f"tree{i}"), stamp + i * scan.DAY)
        oldest = _commit("other", "2000-01-15T00:00:00Z", "tree0")
        chosen, total = late.select([oldest])
        self.assertEqual(total, 39)
        self.assertNotIn("tree0", chosen)
        self.assertIn("tree6", chosen)   # oldest additional content claim
        self.assertIn("tree39", chosen)  # largest delivery lag
        self.assertEqual(len(set(chosen)), scan.MAX_LATE_TREES)
        late.by_tree = dict(reversed(late.by_tree.items()))
        self.assertEqual(late.select([oldest])[0], chosen)
        oldest["commit"]["committer"]["date"] = "2010-01-15T00:00:00Z"
        self.assertIn("tree0", late.select([oldest])[0])

    def test_late_content_fallback_budget_shared_across_trees(self):
        late = scan._LateSnapshots()
        stamp = scan.iso_ts("2020-01-01")
        for i in range(12):
            late.observe(str(i), (stamp, [], stamp, f"tree{i}"), stamp + 100 * scan.DAY)
        reads = []
        def api(path):
            if "/git/trees/" in path:
                tree = path.split("/")[-1].split("?")[0]
                return dict(tree=[dict(type="blob", path=f"p{j}/requirements.txt", sha=f"{tree}_{j}", size=20)
                                  for j in range(20)])
            reads.append(path)
            return dict(content=base64.b64encode(b"example>=2.0").decode())
        out = dict(contradictions=[], notes=[], no_data=[])
        with patch.object(scan, "api", api):
            late.inspect("o/r", [], {}, False, out)
        self.assertEqual(len(set(reads)), scan.MAX_LATE_REST_BLOBS)
        self.assertEqual(len(reads), len(set(reads)))
        self.assertTrue(any("read 8 of 12" in n for n in out["no_data"]))
        self.assertTrue(any("of 20 eligible distinct blobs" in n for n in out["no_data"]))

    def test_shared_manifest_and_workflow_use_one_git_batch(self):
        pack = _RewriteFixture()
        pin = pack.put(b"blob", b"example==2.0")
        workflow = pack.put(b"blob", b"steps:\n  - uses: actions/checkout@v4")
        late = scan._LateSnapshots()
        date = scan.iso_ts("2020-01-01")
        for tree in ("first", "second"):
            late.observe(tree, (date, [], date, tree), date + 100 * scan.DAY)
        entries = [dict(type="blob", path="requirements.txt", sha=pin, size=12),
                   dict(type="blob", path=".github/workflows/ci.yml", sha=workflow, size=38)]
        out = dict(contradictions=[], notes=[], no_data=[])
        with patch.object(scan, "_rewrite_pack", pack.pack), patch.object(
                scan, "api", return_value={"tree": entries}) as rest, patch.object(
                scan, "_pypi_release_ts", return_value=date + 90 * scan.DAY) as registry:
            late.inspect("o/r", [], {}, True, out)
        self.assertEqual(pack.calls, [(False, 2)])
        self.assertEqual(rest.call_count, 2)
        registry.assert_called_once_with("example", "2.0")
        for sha in ("first", "second"):
            for rule in ("C10", "C19"):
                self.assertTrue(any(p.startswith(f"{rule} {sha} ") for p in out["contradictions"]))


class Round24Tests(unittest.TestCase):
    def test_unknown_rule_prefix_does_not_crash_labeling(self):
        out = {"contradictions": ["Z9 abc dated 2020-01-01 something", "C10 def dated 2020-01-01 pins x"], "notes": [], "no_data": []}
        scan._label_proofs(out)
        self.assertEqual(out["claims"], ["A"])
        self.assertIn("Z9 abc dated 2020-01-01 something", out["contradictions"])
        self.assertTrue(any("Z9" in n for n in out["no_data"]))
        out = {"contradictions": ["Z9 only"], "notes": [], "no_data": []}
        scan._label_proofs(out)
        self.assertEqual(out["claims"], [])
        self.assertEqual(out["contradictions"], ["Z9 only"])

    def test_c10_and_b1_report_strongest_claim(self):
        # Exercise the normal scan and text report with a package-clock witness
        # on a repository that also has a real exact-twin fixture.
        hit = "C10 abc dated 2020-01-01 pins pypi:example==2 in requirements.txt, but that version was published 2022-01-01"
        with patch.object(scan, "check_content_epochs", return_value=([hit], [])):
            result = Round21Tests().scan_topic("exact")
        self.assertEqual(result["claims"], ["A", "C"])
        self.assertTrue(any(p.startswith("B1 topic ") and "[C: " in p for p in result["contradictions"]))
        self.assertTrue(any(p.startswith("C10 ") and "[A: " in p for p in result["contradictions"]))
        self.assertTrue(result["proof_summary"].startswith("Proof concerns: the work"))
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            scan.print_report(result)
        self.assertEqual(output.getvalue().count(result["proof_summary"]), 1)

    def test_c7_object_and_c17_forward_direction(self):
        c = _commit("a" * 40, "2018-01-05T12:00:00Z")
        c["commit"]["verification"]["signature"] = "-----BEGIN SSH SIGNATURE-----"
        hits = scan.check_commit_metadata(c)
        for held, now in [({c["sha"]: scan.iso_ts("2018-01-01")}, "2018-02-01"),
                          ({}, "2018-01-01")]:
            with self.subTest(held=bool(held)):
                forward = scan._check_future_vs_server([c], held, now_ts=scan.iso_ts(now))
                with patch.object(scan, "check_commit_metadata", return_value=hits), patch.object(
                        scan, "_check_future_vs_server", return_value=forward):
                    result = Round21Tests().scan_topic("exact")
                self.assertEqual(result["claims"], ["B", "C"])
                self.assertTrue(any(p.startswith("C7 ") and "[B: " in p for p in result["contradictions"]))
                line = next(p for p in result["contradictions"] if p.startswith("C17 "))
                self.assertIn("[B: ", line)
                self.assertIn("forward clock", line)
                self.assertIn("commit object", result["proof_summary"])
                self.assertIn("forward clock", result["proof_summary"])

    def test_summary_includes_proofs_beyond_display_limit(self):
        hits = [f"C6 sample{i} bot identity" for i in range(10)]
        with patch.object(scan, "check_commit_metadata", return_value=hits), patch.object(
                scan, "_check_future_vs_server", return_value=["C17 sample future committer date"]), patch.object(
                scan, "check_content_epochs", return_value=(["C8 sample lockfile"], [])):
            result = Round21Tests().scan_topic("exact")
        self.assertEqual(len(result["contradictions"]), 10)
        self.assertEqual(result["claims"], ["A", "B", "C"])
        self.assertTrue(result["proof_summary"].startswith("Proof concerns: the work"))
        self.assertIn("forward clock", result["proof_summary"])

    def test_history_only_and_no_proof(self):
        result = Round21Tests().scan_topic("exact")
        self.assertEqual(result["claims"], ["C"])
        self.assertIn("history GitHub served", result["proof_summary"])
        with patch.object(scan, "api", return_value=None):
            unreadable = scan.scan("test/missing")
        for result in (unreadable, Round21Tests().scan_topic("unmodified")):
            self.assertEqual(result["claims"], [])
            self.assertIsNone(result["proof_summary"])


class Round23Tests(unittest.TestCase):
    def anchored_scan(self, date, *, private_field=None, path="README.md", body="sample project"):
        commit = _commit("a" * 40, date)
        commit["commit"]["committer"]["name"] = "GitHub"
        commit["commit"]["verification"] = {"verified": True}
        if private_field:
            commit["commit"][private_field]["email"] = "123+dev@users.noreply.github.com"

        def api(route, headers=False, **kwargs):
            value = []
            if route == "/repos/test/anchored":
                value = dict(created_at=date, default_branch="main", private=False, fork=False)
            elif "/commits?" in route:
                value = [commit]
            elif "/git/trees/" in route:
                value = {"tree": [dict(path=path, type="blob", sha="blob", size=len(body))]}
            elif "/git/blobs/" in route:
                value = {"content": base64.b64encode(body.encode()).decode()}
            return (value, {}) if headers else value

        with patch.object(scan, "api", api), patch.object(
            scan, "_verify_github_signed_graphql", return_value=({commit["sha"]}, set(), set())
        ):
            return scan.scan("test/anchored", check_external=False)

    def test_privacy_identity_withholds_corroboration(self):
        date = "2016-06-01T00:00:00Z"
        self.assertEqual(self.anchored_scan(date)["verdict"], "CORROBORATED")
        for field in ("author", "committer"):
            with self.subTest(field=field):
                r = self.anchored_scan(date, private_field=field)
                self.assertEqual(r["contradictions"], [])
                self.assertEqual(r["verdict"], "CONSISTENT, NOT CONFIRMED")
                self.assertTrue(any(n.startswith("C1 ") and field in n and "privacy" in n for n in r["notes"]))

    def test_copyright_year_withholds_corroboration(self):
        r = self.anchored_scan("2020-01-01T00:00:00Z", path="LICENSE", body="Copyright (c) 2024 Example")
        self.assertEqual(r["contradictions"], [])
        self.assertEqual(r["verdict"], "CONSISTENT, NOT CONFIRMED")
        self.assertTrue(any(n.startswith("C14 ") and "2024" in n for n in r["notes"]))

    def test_runner_label_allows_corroboration(self):
        r = self.anchored_scan("2021-09-01T00:00:00Z", path=".github/workflows/ci.yml",
                               body="jobs:\n  test:\n    runs-on: macos-14")
        self.assertEqual(r["verdict"], "CORROBORATED")
        self.assertTrue(any(n.startswith("C19 ") and "macos-14" in n for n in r["notes"]))

    def test_action_version_proves_even_with_runner_note(self):
        r = self.anchored_scan("2021-09-01T00:00:00Z", path=".github/workflows/ci.yml",
                               body="runs-on: macos-14\nsteps:\n  - uses: actions/checkout@v4")
        self.assertEqual(r["verdict"], "CONTRADICTED")
        self.assertTrue(any(h.startswith("C19 ") and "checkout@v4" in h for h in r["contradictions"]))
        self.assertTrue(any(n.startswith("C19 ") and "macos-14" in n for n in r["notes"]))

    def test_pre_release_signing(self):
        for marker, code, preview, early, boundary in [
            ("SSH", "C7", "2021-08-30", "2016-01-01", "2021-07-04"),
            ("PGP", "C18", "2011-11-13", "2010-01-01", "2011-10-05"),
        ]:
            cutoff = scan.iso_ts(boundary)
            for stamp, expected in [(scan.iso_ts(preview), False), (scan.iso_ts(early), True),
                                    (cutoff, False), (cutoff - 1, True)]:
                date = dt.datetime.fromtimestamp(stamp, dt.timezone.utc).isoformat()
                with self.subTest(marker=marker, date=date):
                    c = _commit("a" * 40, date)
                    c["commit"]["verification"]["signature"] = f"-----BEGIN {marker} SIGNATURE-----"
                    self.assertEqual(any(h.startswith(code + " ") for h in scan.check_commit_metadata(c)), expected)

    def test_bot_account_creation_instant(self):
        for bot, cutoff in [
            ("dependabot-preview[bot]", "2017-04-21T12:03:36Z"),
            ("github-actions[bot]", "2018-07-30T09:30:16Z"),
            ("dependabot[bot]", "2019-04-16T22:34:25Z"),
        ]:
            for seconds in (-1, 0, 1):
                with self.subTest(bot=bot, seconds=seconds):
                    date = dt.datetime.fromtimestamp(scan.ts(cutoff) + seconds, dt.timezone.utc).isoformat()
                    c = _commit("a" * 40, date)
                    c["commit"]["author"]["name"] = bot
                    self.assertEqual(bool(scan.check_commit_metadata(c)), seconds < 0)


class Round21Tests(unittest.TestCase):
    def scan_topic(self, case):
        # The first main commit arrived contemporaneously. Only the topic ref is
        # rewritten so B7 cannot independently account for a lower verdict.
        anchor_date = "2018-01-05T12:00:00Z"
        new_date = "2020-01-01T12:00:00Z"
        old_date = "2024-01-01T12:00:00Z"
        anchor = _commit("anchor", anchor_date, "initial", "start")
        old = _commit("old", old_date, "project", "project snapshot")
        new = _commit("new", new_date, "project", "different message" if case == "content" else "project snapshot")
        if case == "restoration":
            old["commit"]["author"]["date"] = new_date
        for commit in (anchor, old, new):
            commit["parents"] = []
        created = dict(id=1, activity_type="branch_creation", before="0"*40, after="anchor",
                       ref="refs/heads/main", timestamp=anchor_date)
        pushed = dict(id=2, activity_type="force_push", before="old", after="new",
                      ref="refs/heads/topic", timestamp="2024-02-01T12:00:00Z")
        events = [created]
        main = [anchor]
        if case == "dangling":
            # The topic was deleted. Its normalized twin is now reachable from
            # main, which also retains the contemporaneously observed root.
            new["parents"] = [{"sha": "anchor"}]
            new["commit"]["message"] = "import project"
            main = [new, anchor]
            events.insert(0, dict(pushed, activity_type="branch_deletion", after="0"*40))
        elif case == "swap":
            new["commit"]["message"] = "recreated topic"
            events.extend([dict(pushed, activity_type="branch_deletion", after="0"*40),
                           dict(pushed, id=3, activity_type="branch_creation", before="0"*40,
                                timestamp="2024-02-02T12:00:00Z")])
        elif case != "unmodified":
            events.insert(0, pushed)

        def api(path, headers=False, **kwargs):
            route = path.partition("/repos/test/round21")[2]
            result = []
            if not route:
                result = dict(created_at=anchor_date, default_branch="main", private=False, fork=False)
            elif route.startswith("/commits?"):
                pin = scan.urllib.parse.parse_qs(route.partition("?")[2]).get("sha", [None])[0]
                result = main if pin is None or pin == "new" and case == "dangling" else [{"anchor":anchor, "old":old, "new":new}[pin]]
            elif route.startswith("/activity?"):
                query = scan.urllib.parse.parse_qs(route.partition("?")[2])
                result = [e for e in events
                          if e["activity_type"] in query.get("activity_type", [e["activity_type"]])
                          and e["ref"].split("/")[-1] in [r.split("/")[-1] for r in query.get("ref", [e["ref"]])]]
            elif route.startswith("/git/trees/"):
                result = {"tree": [dict(type="blob", path="app.py", sha="blob", size=24)]
                          if "/project?" in route else []}
            elif route.startswith("/compare/"):
                result = {"_orphan": True}
            return (result, {}) if headers else result
        with patch.object(scan, "api", api):
            return scan.scan("test/round21", check_external=False)

    def test_content_note_caps_an_otherwise_corroborated_repository(self):
        self.assertEqual(self.scan_topic("unmodified")["verdict"], "CORROBORATED")
        r = self.scan_topic("content")
        self.assertEqual(r["verdict"], "CONSISTENT, NOT CONFIRMED", r)
        self.assertTrue(_content_note_only(r, "B1-BLOB"), r)
        note = next(n for n in r["notes"] if n.startswith("B1-BLOB "))
        for text in ("1/1", "2024-01-01", "2020-01-01", "1,461.0 days earlier"):
            self.assertIn(text, note)

    def test_dangling_and_branch_swap_notes_each_cap_corroboration(self):
        for case, rule in (("swap", "B2-BLOB"), ("dangling", "B3-NORM")):
            with self.subTest(case=case):
                r = self.scan_topic(case)
                self.assertTrue(_content_note_only(r, rule), r)
                self.assertEqual(r["verdict"], "CONSISTENT, NOT CONFIRMED")
                self.assertFalse(any(n.startswith("B1-") or "B7" in n for n in r["notes"]), r)

    def test_exact_twin_with_backward_author_date(self):
        r = self.scan_topic("exact")
        self.assertEqual(r["verdict"], "CONTRADICTED", r)
        self.assertTrue(any(c.startswith("B1 ") for c in r["contradictions"]))

    def test_exact_twin_with_restored_committer_date(self):
        r = self.scan_topic("restoration")
        self.assertFalse(r["contradictions"])
        self.assertTrue(any("restoring a pre-rebase commit" in n for n in r["notes"]), r)
        self.assertFalse(any(n.startswith("B1-BLOB ") for n in r["notes"]))


class Round20Tests(unittest.TestCase):
    @staticmethod
    def edited_history(*, exact=False, whitespace=False, deep=False, new_author="2024-01-10",
                       original_author="2024-01-10", new_committer="2024-01-11", common_parent=False, author_offset=0):
        """Two files genuinely edited after a root. Only the clocks and the rewrite topology vary."""
        draft = {"a.py": b"def alpha():\n    return 'original code'\n",
                 "b.py": b"def beta():\n    return 'original utility'\n"}
        final = {p: body.replace(b"original",b"revised") for p,body in draft.items()}
        trees = {"base":draft,"edited":final,"restored":{p:b.replace(b"\n",b"\r\n") for p,b in final.items()}}
        bodies = {}
        def commit(s,date,tree,message,parents=()):
            return dict(_commit(s,date+"T00:00:00Z",tree,message),parents=[{"sha":p} for p in parents])
        root=commit("root","2023-01-01","base","base")
        before=commit("before","2024-05-01","edited","publish",["root"])
        before["commit"]["author"]["date"]=original_author+"T00:00:00Z"
        twin=commit("restore",new_committer,"restored" if whitespace else "edited",
                    "publish" if exact else "restore", ["root"] if common_parent else [])
        twin["commit"]["author"]["date"]=(dt.datetime.fromisoformat(new_author) + dt.timedelta(seconds=author_offset)).strftime("%Y-%m-%dT%H:%M:%SZ")
        after=commit("head","2026-01-01","base","later",["restore"]) if deep else twin
        graph=scan._rest_commit_graph([root,before,twin,after])
        def api(path,headers=False,token=None):
            if "/commits?sha=" in path:
                return [before,root] if "sha=before&" in path else [after]
            if "/git/commits/restore" in path:
                return {"sha":"restore","message":twin["commit"]["message"],"tree":twin["commit"]["tree"]}
            if "/git/trees/" in path:
                fs=trees[path.rsplit("/",1)[1].split("?")[0]]
                rows=[]
                for p,b in fs.items():
                    oid=hashlib.sha1(b).hexdigest()
                    bodies[oid]=b
                    rows.append(dict(type="blob",path=p,sha=oid,size=len(b)))
                return {"tree":rows}
            if "/git/blobs/" in path:
                return {"content":base64.b64encode(bodies[path.rsplit("/",1)[1]]).decode()}
            return ({"status":"diverged"} if common_parent else {"_orphan":True}) if "/compare/" in path else []
        ev=dict(activity_type="force_push",before="before",after=after["sha"],ref="refs/heads/main",
                timestamp="2026-03-01T00:00:00Z")
        seen={"before":scan.iso_ts("2024-05-02"),after["sha"]:scan.iso_ts("2026-03-02")}
        gaps=[]
        with patch.object(scan,"api",api):
            pair=scan.pair_rewrite("o/r","before",after["sha"],ev["ref"],ev["timestamp"],
                                   earliest_seen=seen,graph=graph,no_data=gaps)
            proofs,notes=scan.scan_dangling_pool("o/r",[ev],[after],set(),earliest_seen=seen,graph=graph,no_data=gaps)
        return pair,proofs,notes,gaps

    def test_pre_rebase_author_clock_on_all_pairing_routes(self):
        for exact,ws,deep in ((True,False,False),(False,False,False),(False,True,False),
                              (False,True,True),(True,False,True)):
            for author,fire in (("2024-01-10",False),("2023-12-10",True)):
                with self.subTest(exact=exact,ws=ws,deep=deep,author=author):
                    pair,pool,notes,_=self.edited_history(exact=exact,whitespace=ws,deep=deep,new_author=author)
                    hard=pair["back_comm"] or pair["back_auth"]
                    self.assertEqual(bool(hard),exact and fire)
                    self.assertEqual(bool(pool),exact and fire and not deep)
                    if deep and exact and fire:
                        # The live page lacks the twin. B3 only verified normalized content.
                        self.assertTrue(any(n.startswith("B3-NORM ") for n in notes))
                    if not exact and fire:
                        self.assertTrue(pair["content_notes"])
                        self.assertTrue(any(n.startswith("B3-NORM ") for n in notes))
                    if not fire:
                        self.assertTrue(any("author date" in n for n in pair["dir_unknown_notes"]))
                        self.assertTrue(any("author date" in n for n in notes))

    def test_earlier_than_author_is_not_an_undo(self):
        for day in ("2024-01-09", "2024-01-10"):
            pair,pool,_,_=self.edited_history(exact=True,new_committer=day)
            self.assertFalse(pair["back_comm"] or pair["back_auth"] or pool)
            self.assertEqual(any("pre-rebase" in n for n in pair["dir_unknown_notes"]), day == "2024-01-10")

    def test_committer_long_before_its_own_author_stays_proof(self):
        # Owner decision 2026-12-11: an exact copy whose committer date moved back to more than a day before its
        # own unchanged author date is still proof (backdate-lab-b4-flood); undoing a rebase never does that.
        pair,pool,_,_=self.edited_history(exact=True,new_committer="2018-05-01")
        self.assertTrue(pair["back_comm"])
        self.assertFalse(pair["back_auth"])
        self.assertTrue(any(p.startswith("B3 ") and "before its own author date" in p for p in pool), pool)

    def test_author_tolerance_and_author_only_rewrite(self):
        for seconds in (-1, 1, 2):
            pair,pool,_,_=self.edited_history(exact=True,author_offset=seconds)
            self.assertFalse(pair["back_comm"] or pair["back_auth"] or pool)
        pair,pool,_,_=self.edited_history(exact=True,new_committer="2024-05-01",new_author="2023-06-01")
        self.assertFalse(pair["back_comm"])
        self.assertTrue(pair["back_auth"])
        self.assertTrue(any(p.startswith("B3-AUTH") for p in pool))

    def test_two_dated_edits_even_when_first_appearances_differ(self):
        a,b=b"def first(): return 'new application logic'\n",b"def second(): return 'new library logic'\n"
        old_a,old_b=b"def first(): return 'old application logic'\n",b"def second(): return 'old library logic'\n"
        states=[("2019-01-01","",{}),("2024-03-01","",{}),("2024-05-01","",{})]
        tip={"a":a,"b":b}
        for date in ("2024-01-01", "2024-03-15"):
            for deep in (True,False):
                pair,pool,_=Round19Tests.restore(states,date,deep=deep,
                    files=[{"a":old_a,"b":old_b},{"a":a,"b":old_b},tip,tip])
                self.assertFalse(pair["back_comm"] or pair["back_auth"] or pool)
                self.assertEqual(pair["content_before"], "old2")
                self.assertTrue(any("2024-05-01" in n and date in n for n in pair["content_notes"]))

    def test_additions_renames_readds_and_bulk_imports(self):
        tip={"a.py":b"def alpha(): return 'first substantive result'",
             "b.py":b"def beta(): return 'other substantive result'"}
        draft={p:b.replace(b"result",b"draft") for p,b in tip.items()}
        cases=[([{}],tip),([{"old/"+p:b for p,b in tip.items()}],tip),([draft,{}],tip),
               ([{"a.py":tip["b.py"], "b.py":tip["a.py"]}],tip),
               ([draft],dict(tip,**{str(i):b"newly imported project file" for i in range(3)})),
               ([{"a.py":draft["a.py"]}],tip)]
        for prefix,after in cases:
            states=[(f"{2018+i}-01-01","",{}) for i in range(len(prefix))]+[("2026-01-01","",{})]
            pair,pool,_=Round19Tests.restore(states,files=[*prefix,after,after])
            self.assertFalse(pair["back_comm"] or pair["back_auth"] or pool)


class Round19Tests(unittest.TestCase):
    @staticmethod
    def restore(states, candidate_date="2020-06-15", *, exact=False, deep=False, gap=False,
                unread_tree=None, merge=False, files=None):
        """Pinned old and new histories. The parameterized project is also used by the registry control."""
        events = "2026-12-01T12:00:00Z"
        old, trees, bodies = [], {}, {}
        code = {"A": b"def application():\n    return 'the original application'\n",
                "B": b"def application():\n    return 'later feature code'\n"}
        anchor = b"def library(value):\n    return value * 1234\n"

        def tree(blobs):
            rows = []
            for path, body in sorted(blobs.items()):
                oid = hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body).hexdigest()
                bodies[oid] = body
                rows.append(dict(type="blob", path=path, sha=oid, size=len(body)))
            key = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()[:40]
            trees[key] = rows
            return key

        def commit(oid, day, t, msg, parents=()):
            return dict(_commit(oid, day + "T12:00:00Z", t, msg), parents=[{"sha":p} for p in parents])

        for i, (day, state, ignored) in enumerate(states):
            entries = {"app.py": code[state], "lib.py":anchor} if state else {}
            if files is not None:
                entries = dict(files[i])
            if ignored:
                entries.update(ignored)
            parents = [old[-1]["sha"]] if old else []
            if merge == "siblings" and i == 2:
                parents = [old[0]["sha"]]
            if i == len(states)-1 and merge == "siblings":
                parents.append(old[1]["sha"])
            elif i == len(states)-1 and merge:
                parents.append(old[0]["sha"] if merge is True else "unread-parent")
            old.append(commit("old"+str(i), day, tree(entries), "checkpoint "+str(i), parents))
        before = old[-1]
        if files is not None:
            entries = files[-1]
        if not exact:
            entries = {p:b.replace(b"\n",b"\r\n") for p,b in entries.items()}
        twin = commit("restore", candidate_date, tree(entries), before["commit"]["message"] if exact else "restore")
        head = commit("fresh", "2026-12-01", tree({"readme":b"latest"}), "tip", ["restore"]) if deep else twin
        old.reverse()
        event = dict(activity_type="force_push", before=before["sha"], after=head["sha"],
                     ref="refs/heads/main", timestamp=events)
        observed = {before["sha"]:scan.ts(events)-scan.DAY, head["sha"]:scan.ts(events)+100}
        if gap:
            old[-1]["parents"] = [{"sha":"unseen"}]
        graph = scan._rest_commit_graph(old + [twin,head])
        missing_tree = old[-1]["commit"]["tree"]["sha"] if unread_tree else None

        def api(path, headers=False, token=None):
            if "/commits?sha=" in path:
                return old if "sha="+before["sha"]+"&" in path else [head]
            if "/git/trees/" in path:
                t = path.rsplit("/",1)[1].split("?")[0]
                return {"tree":trees[t], "truncated": t == missing_tree}
            if "/git/blobs/" in path:
                return {"content":base64.b64encode(bodies[path.rsplit("/",1)[1]]).decode()}
            return {"_orphan":True} if "/compare/" in path else []

        notes = []
        with patch.object(scan, "api", api):
            pair = scan.pair_rewrite("o/r", before["sha"], head["sha"], event["ref"], events,
                                     earliest_seen=observed, graph=graph, no_data=notes)
            pool, dangling_notes = scan.scan_dangling_pool("o/r", [event], [head], set(), earliest_seen=observed,
                                              graph=graph, no_data=notes)
        return pair, pool, notes + dangling_notes

    def test_old_content_restored_after_cleanup_revert_or_deletion(self):
        for middle in ("A","B",""):
            for ignored in ({}, {"vendor/tool.js":b"updated dependency"}, {".gitignore":b"*.tmp"},
                            {"LICENSE":b"copyright 2026"}, {"__init__.py":b"marker"}):
                states = [("2020-06-01","A",{}),("2024-06-01",middle,{}),("2026-11-01","A",ignored)]
                for deep in (False,True):
                    with self.subTest(middle=middle,ignored=list(ignored),deep=deep):
                        pair, pool, notes = self.restore(states, deep=deep)
                        self.assertFalse(pair["norm_back"] or pair["blob_back"] or pool)

    def test_first_matching_snapshot_dates_shallow_deep_and_dangling_proof(self):
        states = [("2019-01-01","B",{}),("2024-02-01","A",{}),("2026-11-01","A",{"LICENSE":b"year"})]
        for deep in (False,True):
            pair, pool, notes = self.restore(states, deep=deep)
            self.assertEqual(pair["content_before"],"old1")
            self.assertEqual(pair["norm_back"][0][0],scan.iso_ts("2020-06-15")-scan.iso_ts("2024-02-01"))
            self.assertFalse(pool)
            self.assertTrue(any(n.startswith("B3-NORM ") and "old1" in n for n in notes), notes)

    def test_unread_old_tree_or_missing_parent_withholds_proof(self):
        states = [("2020-06-01","B",{}),("2026-11-01","A",{})]
        for opts in ({"gap":True},{"unread_tree":True},{"merge":"missing"}):
            pair, pool, notes = self.restore(states, **opts)
            self.assertFalse(pair["norm_back"] or pair["blob_back"] or pool)
            self.assertTrue(any("first appearance unavailable" in n for n in notes),notes)

    def test_independent_and_shared_introductions_at_a_merge(self):
        for initial, fire in (("A", True), ("B", False)):
            states = [("2020-01-01",initial,{}), ("2021-01-01","A",{}),
                      ("2022-02-02","A",{}), ("2026-11-01","A",{})]
            for exact in (False,True):
                pair, pool, notes = self.restore(states,"2018-06-01",merge="siblings",exact=exact)
                self.assertEqual(bool(pair["back_comm"] or pair["norm_back"] or pair["blob_back"]), fire)
                self.assertEqual(bool(pool),fire and exact)
                if not exact:
                    self.assertEqual(bool(pair["content_notes"]), fire)
                if not fire:
                    self.assertTrue(any("independent introductions" in n for n in notes), notes)

    def test_exact_tree_reused_under_a_new_message(self):
        states = [("2020-06-01","A",{}),("2023-01-01","B",{}),("2026-11-01","A",{})]
        for day, fire in (("2020-06-15",False),("2018-06-01",True)):
            pair, pool, _ = self.restore(states,day,exact=True,merge=True)
            expected = [scan.iso_ts(day)-scan.iso_ts("2020-06-01")] if fire else []
            self.assertEqual(pair["back_comm"],expected)
            self.assertEqual(bool(pool),fire)

    def test_filtered_project_sharing_upstream_files(self):
        common = {"src/parser.py": b"def parse_tree(tokens):\n    return sorted(tokens)\n",
                  "src/format.py": b"def format_tree(tree):\n    return repr(tree)\n"}
        initial = {"main.py": b"print('first application')\n"}
        later = {**common, "main.py": b"print('application after import')\n"}
        # A separate old backup still carries the shared library but has its own main.
        backup = {**common, **initial}
        states = [("2019-01-01","",{}),("2026-11-01","",{})]
        for contents, proves in ((backup,False),(later,True)):
            pair, pool, _ = self.restore(states, files=[initial,later,contents])
            self.assertEqual(bool(pair["norm_back"]),proves)
            self.assertFalse(pool)
            self.assertEqual(bool(pair["content_notes"]), proves)


    def test_tree_and_dates_redelivery_with_late_observation(self):
        day = "2020-06-01T12:00:00Z"
        late = "2026-12-01T12:00:00Z"
        old = dict(_commit("old",day,"source","before cleanup"), parents=[])
        copy = dict(_commit("copy",day,"source","rewritten message"), parents=[])
        event = dict(activity_type="force_push",ref="refs/heads/main",before="old",after="copy",timestamp=late)
        observed = {"old":scan.iso_ts("2025-04-01"),"copy":scan.ts(late)}
        with patch.object(scan,"api",return_value=[]):
            for tree,committer,stale in (("source",day,False),("different",day,True),
                                         ("source","2020-06-08T12:00:00Z",True)):
                copy["commit"]["tree"]["sha"]=tree
                copy["commit"]["committer"]["date"]=committer
                hit,cap=scan._stale_default_arrival("o/r","main","copy",[old,copy],[],[event],observed,
                                                    set(),[],[],[],[],created=scan.iso_ts("2019-01-01"))
                self.assertEqual(bool(hit),stale,(hit,cap))
                if not stale:
                    self.assertIn("preserved dates",cap)
            # A known stale original delivery still fires at the earlier event.
            copy["commit"]["committer"]["date"]=day
            previous=dict(event,activity_type="push",before="0"*40,after="old",timestamp="2025-04-01T12:00:00Z")
            hit,_=scan._stale_default_arrival("o/r","main","copy",[old,copy],[],[previous,event],observed,
                                              set(),[],[],[],[],created=scan.iso_ts("2019-01-01"))
            self.assertIn("old",hit)


    def test_stale_restore_git_and_rest_and_message_only_redelivery(self):
        from pathlib import Path
        from claude_probe.n6_git_content_check import replay_script
        root = Path(__file__).resolve().parent
        source = "stale_tip_restore_check.py"
        for folder in ("open_probe","claude_probe"):
            file = root/folder/source
            if file.exists():
                break
        direct = subprocess.run([sys.executable,"-B",str(file)],capture_output=True,text=True)
        self.assertEqual(direct.returncode,0,direct.stdout+direct.stderr)
        with patch("sys.stdout",new_callable=io.StringIO):
            status, rows = replay_script(source,[])
        self.assertEqual(status,0,rows)
        self.assertTrue(all(r["packs"] for r in rows))
        self.assertFalse(any(r["proofs"] for r in rows))
        self.assertTrue(all(_content_note_only(r) for r in rows[1::2]))
        probe = subprocess.run([sys.executable,"-B",str(root/"claude_probe"/"orphan_message_rewrite_check.py")],
                               capture_output=True,text=True)
        self.assertEqual(probe.returncode,0,probe.stdout+probe.stderr)
        self.assertIn("honest message rewrite CONSISTENT, NOT CONFIRMED",probe.stdout)


class Round18Tests(unittest.TestCase):
    def test_git_content_paths_sizes_and_extra_files(self):
        fixture = _RewriteFixture()
        files = {f"src/{i}.py".encode(): f"print('module {i} only')\n".encode() for i in range(30)}
        files[b"src/a\tline\nbreak space.py"] = b"print('test delimiters')\n"
        changed = {p: b + b" \n" for p, b in files.items()}
        changed[b"extra.py"] = b"# a file introduced after the rewrite\n"
        old, twin = fixture.tree(files), fixture.tree(changed)
        changed[b"src/0.py"] = b"print('unrelated real change')\n"
        edited = fixture.tree(changed)
        del changed[b"src/0.py"]
        deleted = fixture.tree(changed)
        pins = {t: fixture.commit(t, "work") for t in (old, twin, edited, deleted)}
        notes = []
        with patch.object(scan, "_rewrite_pack", fixture.pack):
            trees = scan._read_rewrite_trees("o/r", pins, notes)
        self.assertEqual(notes, [])
        cache = {scan._GIT_TREES: trees}
        self.assertEqual(scan._git_matches(cache, old, twin), (31, 31, 31))
        self.assertEqual(scan._git_matches(cache, old, edited)[0], 30)
        self.assertEqual(scan._git_matches(cache, old, deleted)[0], 30)
        self.assertEqual([x[0] for x in fixture.calls], [True, False])

    def test_closed_delivery_after_gap_uses_its_own_time(self):
        date, late = "2018-03-05T00:00:00Z", "2026-12-01T00:00:00Z"
        base = dict(_commit("base", date), parents=[])
        end = dict(_commit("end", date), parents=[{"sha": "base"}])
        events = [dict(activity_type="push", ref="refs/heads/main", before=b, after=t, timestamp=d)
                  for b,t,d in (("base","missing",date), ("base","end",late))]
        def read(path, headers=False):
            return (None, {}) if headers else None
        with patch.object(scan, "api", read):
            def judge():
                return scan._stale_default_arrival("o/r","main","end",[base,end],[],events,{},set(),[],[],[],[])
            hit, cap = judge()
            self.assertIn("end", hit or "")
            self.assertIn("missing", cap or "")
            end["commit"]["author"]["date"] = end["commit"]["committer"]["date"] = late
            hit, cap = judge()
            self.assertIsNone(hit)
            self.assertIn("missing", cap or "")

    def test_borrowed_metadata_vs_honest_filtered_copy(self):
        earlier = dict(_commit("original", "2018-01-01T00:00:00Z", "first", "update"), parents=[])
        ref = dict(_commit("before", "2026-01-01T00:00:00Z", "ref", "update"), parents=[{"sha":"original"}])
        candidate = dict(_commit("after", "2018-01-01T00:00:00Z", "copy", "update"), parents=[])
        body = {"a": b"print('the whole application')\n", "b": b"print('distinct library code')\n",
                "early": b"print('early edition')\n", "removed": b"print('removed by path filter')\n"}
        body["a-ws"], body["b-ws"] = body["a"] + b"\n", body["b"] + b"\r\n"
        trees = {"ref": ["a","b"], "copy":["a-ws","b-ws"]}
        event = dict(activity_type="force_push", before="before", after="after", ref="refs/heads/main",
                     timestamp="2026-02-01T00:00:00Z")
        seen = {"before": scan.iso_ts("2026-01-02"), "after": scan.iso_ts("2026-02-02")}
        read = []
        def api(path):
            if "/commits?" in path:
                return [ref, earlier] if "sha=before" in path else [candidate]
            if "/git/trees/" in path:
                tree = path.rsplit("/",1)[1].partition("?")[0]
                read.append(tree)
                return {"tree": [dict(type="blob", path=f"m{i}.py", sha=oid, size=len(body[oid]))
                                 for i,oid in enumerate(trees[tree])]}
            if "/git/blobs/" in path:
                return {"content":base64.b64encode(body[path.rsplit("/",1)[1]]).decode()}
            return {"_orphan":True} if "/compare/" in path else None
        with patch.object(scan, "api", api):
            for source, expected in ((["early"], True), (["a","b","removed"], False)):
                trees["first"] = source
                read.clear()
                pair = scan.pair_rewrite("o/r","before","after",event["ref"],event["timestamp"],earliest_seen=seen)
                pool, notes = scan.scan_dangling_pool("o/r",[event],[candidate],set(),earliest_seen=seen)
                with self.subTest(source=source):
                    self.assertEqual(bool(pair["norm_back"]), expected)
                    self.assertFalse(pool)
                    self.assertEqual(any(n.startswith("B3-NORM ") for n in notes), expected)
                    self.assertIn("first", read)

    def test_git_root_binding_and_malformed_oid(self):
        objects = _RewriteFixture()
        tree = objects.tree({b"one":b"one", b"two":b"two"})
        commit = objects.commit(tree, "work")
        with patch.object(scan, "_rewrite_pack", objects.pack):
            self.assertEqual(scan._read_rewrite_trees("o/r", {tree: "-invalid"}, []), {})
            self.assertFalse(objects.calls)
            notes = []
            self.assertEqual(scan._read_rewrite_trees("o/r", {"0"*40: commit}, notes), {})
            self.assertTrue(any("read 0 of 1" in line for line in notes))

    def test_unread_delivery_breaks_the_interval(self):
        early, late = "2018-05-01T12:00:00Z", "2026-03-01T12:00:00Z"
        root = dict(_commit("root",early), parents=[])
        first = dict(_commit("first",early), parents=[{"sha":"root"}])
        gap = dict(_commit("gap","2012-01-01T00:00:00Z"), parents=[{"sha":"first"}])
        last = dict(_commit("last",late), parents=[{"sha":"gap"}])
        rows = [dict(activity_type="push", ref="refs/heads/main", before=b, after=a, timestamp=t)
                for b,a,t in (("root","first",early),("first","missing",early),("gap","last",late))]
        with patch.object(scan, "api", lambda path, headers=False: (None,{}) if headers else None):
            def judge():
                return scan._stale_default_arrival("o/r","main","last",[root,first,gap,last],[],rows,{},set(),[],[],[],[])
            hit, cap = judge()
            self.assertIsNone(hit)
            self.assertIn("missing", cap or "")
            first["commit"]["committer"]["date"] = "2012-01-01T00:00:00Z"
            hit, cap = judge()
            self.assertIn("first", hit or "")
            self.assertIn("missing", cap or "")

    def test_relative_content_after_path_filter(self):
        def entry(path, oid):
            return dict(type="blob", path=path, sha=oid, size=32, norm=oid)
        ref = [entry("app.py","later"), entry("lib.py","shared")]
        original = [entry("app.py","earlier"), entry("lib.py","shared"), entry("removed.py","filtered")]
        for candidate, expected in ((ref, True), (original[:2], False), ([original[1]], False)):
            with self.subTest(candidate=candidate):
                cache = {"r":ref, "c":candidate, "o":original}
                self.assertEqual(scan._reference_closer("o/r","r","c","o",cache,[]),expected)


class Round17Tests(unittest.TestCase):
    def delivery(self, partial):
        start = "2018-01-01T00:00:00Z"
        end = "2026-12-01T00:00:00Z"
        root, middle, tip = [_commit(s, start) for s in ("root", "middle", "tip")]
        root["parents"] = []
        middle["parents"] = [{"sha": "root"}]
        tip["parents"] = [{"sha": "middle"}]
        events = [dict(activity_type="push", before=b, after=a, ref="refs/heads/main", timestamp=t)
                  for b, a, t in (("root", "middle", start), ("middle", "tip", end))]
        def api(path, headers=False):
            rows = [middle] if "root...middle" in path else [tip] if "middle...tip" in path else []
            value = {"status": "ahead", "ahead_by": len(rows), "commits": rows} if "/compare/" in path else []
            return (value, {}) if headers else value
        nd = []
        with patch.object(scan, "api", api):
            if partial:
                tip["parents"] = [{"sha": "unread-parent"}]
            hit, cap = scan._stale_default_arrival("o/r", "main", "tip", [root], [], events, {}, set(), [], [], [], nd)
        return hit, cap, nd

    def test_rest_judges_later_delivery_at_its_own_time(self):
        self.assertIn("tip", self.delivery(False)[0] or "")

    def test_incomplete_rest_delivery_only_caps_and_names_it(self):
        hit, cap, nd = self.delivery(True)
        self.assertIsNone(hit)
        self.assertTrue(cap)
        self.assertTrue(any("tip" in line and "unread" in line for line in nd))

    def test_paginated_rest_and_graph_agree(self):
        date = "2018-01-05T00:00:00Z"
        recent = "2026-11-30T10:00:00Z"
        root = dict(_commit("base", date), parents=[])
        batch = []
        parent = root
        for i in range(311):
            child = dict(_commit(str(i), date), parents=[{"sha": parent["sha"]}])
            batch.append(child)
            parent = child
        events = [dict(activity_type="push", ref="refs/heads/main", before="base", after="310", timestamp=date),
                  dict(activity_type="push", ref="refs/heads/main", before="310", after="tip", timestamp=recent)]
        for claim in (date, recent):
            tip = dict(_commit("tip", claim), parents=[{"sha": "310"}])
            pages = []
            def api(path, headers=False):
                base, _, query = path.partition("?")
                rows = batch if base.endswith("base...310") else [tip] if base.endswith("310...tip") else []
                hdr = {}
                if query:
                    page = int(scan.urllib.parse.parse_qs(query)["page"][0])
                    pages.append(page)
                    if page * 100 < len(rows):
                        hdr["Link"] = f'<https://api.github.com{base}?per_page=100&page={page + 1}>; rel="next"'
                    part = rows[(page - 1) * 100:page * 100]
                else:
                    part = rows[-250:]
                value = {"status": "ahead", "total_commits": len(rows), "commits": part}
                return (value, hdr) if headers else value
            def judge(commits):
                return scan._stale_default_arrival("o/r", "main", "tip", commits, [], events, {}, set(), [], [], [], [])
            with patch.object(scan, "api", api):
                expected = judge([root, *batch, tip])
                self.assertEqual(judge([root]), expected)
                self.assertEqual(pages, [1, 2, 3, 4])
                self.assertEqual(bool(expected[0]), claim == date)
                self.assertIsNone(expected[1])

    def deep_pair(self, changed=False, decoys=11, earlier_message=None, earlier_content=False):
        old = _commit("old", "2026-12-01T00:00:00Z", tree="original")
        head = _commit("head", "2026-12-02T00:00:00Z", tree="latest")
        early = scan.iso_ts("2018-01-01")
        current = scan.iso_ts("2026-12-01")
        graph = {"old": (current, [], current, "original"), "twin": (early, [], early, "edited")}
        if earlier_message:
            old["parents"] = [{"sha": "previous"}]
            graph["old"] = (current, ["previous"], current, "original")
            graph["previous"] = (early, [], early, "previous-tree")
        parent = "twin"
        for i in range(decoys):
            sha = f"d{i}"
            graph[sha] = (early - i - 10, [parent], early, sha)
            parent = sha
        for i in range(171):
            sha = f"pad{i}"
            graph[sha] = (current, [parent], current, "latest")
            parent = sha
        graph["head"] = (current, [parent], current, "latest")
        paths = ("app.py", "lib.py")
        tree_reads = []
        def api(path):
            oid = path.rsplit("/", 1)[-1].partition("?")[0]
            if "/git/commits/" in path:
                return {"sha": oid, "message": earlier_message if oid == "previous" else "carry project"}
            if "/commits?" in path:
                return [old] if "sha=old" in path else [head]
            if "/git/trees/" in path:
                tree_reads.append(oid)
                if oid == "previous-tree" and earlier_content:
                    oid = "edited"
                return {"tree": [dict(type="blob", sha=oid + p, path=p, size=40)
                                 for p in (paths if oid in ("original", "edited") else ["README"])]}
            if "/git/blobs/" in path:
                content = oid.removeprefix("original").removeprefix("edited").encode() * 4
                if oid.startswith("edited"):
                    content += b"\n\n"
                    if changed and oid.endswith("lib.py"):
                        content += b"changed"
                return {"content": base64.b64encode(content).decode()}
            return {"_orphan": True} if "/compare/" in path else None
        gaps = []
        with patch.object(scan, "api", api):
            result = scan.pair_rewrite("o/r", "old", "head", "refs/heads/main", "2026-12-02T12:00:00Z",
                                       graph=graph, no_data=gaps)
        self.assertFalse(result["back_comm"] or result["back_auth"])
        self.assertEqual(bool(result["content_notes"]), bool(result["norm_back"]))
        return result["norm_back"], tree_reads, gaps

    def test_deep_content_ranks_twin_over_earlier_decoys(self):
        matches, _, _ = self.deep_pair()
        self.assertEqual([row[3] for row in matches], ["twin"])

    def test_one_different_file_prevents_deep_proof(self):
        matches, tree_reads, _ = self.deep_pair(changed=True)
        self.assertIn("edited", tree_reads)
        self.assertFalse(matches)

    def test_deep_copy_requires_message_as_well_as_dates(self):
        matches, _, _ = self.deep_pair(earlier_message="a different change")
        self.assertEqual([row[3] for row in matches], ["twin"])
        matches, reads, _ = self.deep_pair(earlier_message="carry project", earlier_content=True)
        self.assertIn("edited", reads)
        self.assertFalse(matches)

    def test_deep_tree_budget_counts_distinct_snapshots(self):
        _, reads, gaps = self.deep_pair(changed=True, decoys=49)
        self.assertLessEqual(len(set(reads) - {"original"}), 32)
        self.assertTrue(any("read 32 of 50" in line for line in gaps))


class Round16Tests(unittest.TestCase):
    def test_multistep_cleanup_and_incomplete_tree(self):
        old = [_commit(str(i), "2025-01-01T00:00:00Z", tree=f"t{i}", msg="change") for i in range(5)]
        for child, parent in zip(old, old[1:]):
            child["parents"] = [{"sha": parent["sha"]}]
        tiny = [{"type": "blob", "path": "README.md", "sha": "x", "size": 2}]
        files = [dict(type="blob", path=p, sha=p, size=50) for p in ("a.py", "b.py")]
        trees = {f"t{i}": {"tree": tiny} for i in range(4)}
        trees["t4"] = {"tree": files}
        with patch.object(scan, "api", lambda path: trees[path.split("/")[-1].split("?")[0]]):
            notes = []
            self.assertEqual(scan._substantive_snapshot("x/y", old, {}, notes), old[-1])
            trees["t2"]["truncated"] = True
            self.assertIsNone(scan._substantive_snapshot("x/y", old, {}, notes))
            self.assertTrue(notes)

    def test_cleanup_parent_beyond_rest_page(self):
        tip = _commit("c", "2025-01-01T00:00:00Z", tree="tiny")
        parent = _commit("p", "2024-12-01T00:00:00Z", tree="project")
        tip["parents"] = [{"sha":"p"}]
        data = {"/repos/o/r/git/trees/tiny?recursive=1":{"tree":[]},
                "/repos/o/r/commits?sha=p&per_page=1":[parent],
                "/repos/o/r/git/trees/project?recursive=1":{"tree":[
                    dict(type="blob",path=p,sha=p,size=30) for p in ("a.py","b.py")]}}
        with patch.object(scan, "api", data.get):
            self.assertEqual(scan._substantive_snapshot("o/r", [tip], {}, []), parent)
            data["/repos/o/r/commits?sha=p&per_page=1"] = [tip]
            warnings = []
            self.assertIsNone(scan._substantive_snapshot("o/r",[tip],{},warnings))
            self.assertTrue(warnings)

    def test_graph_twins_require_messages_and_removed_objects(self):
        # Both matching objects are outside the REST pages. The shared base has the same tree.
        a, b, base, tip, tree, other = [f"{i:040x}" for i in range(1, 7)]
        graph = {a: (12*scan.DAY,[base],12*scan.DAY,tree), b:(2*scan.DAY,[base],2*scan.DAY,tree),
                 base:(0,[],0,tree), tip:(13*scan.DAY,[b],13*scan.DAY,other)}
        messages = {a:"work", b:"work"}
        def api(path):
            oid = path.split("/")[-1]
            return dict(sha=oid, message=messages[oid], tree={"sha":tree})
        with patch.object(scan, "api", api):
            def pairs():
                return scan._graph_twin_shifts("x/y", a, tip, graph, [], [])
            self.assertEqual(pairs(), [(a,b,-10*scan.DAY,-10*scan.DAY)])
            messages[b] = "different change"
            self.assertEqual(pairs(), [])
            graph[tip] = (13*scan.DAY,[b,a],13*scan.DAY,other)
            messages[b] = "work"
            self.assertEqual(pairs(), [])

    def test_graph_pair_rewrite_beyond_both_rest_samples(self):
        # Only the two event tips are on REST page one; the matching states occur under both.
        a, b, before, after, root, tree, ta, tb, tr = [f"{i:040x}" for i in range(1, 10)]
        epoch = int(scan.iso_ts("2018-01-01"))
        late = epoch + 90*scan.DAY
        graph = {root:(epoch,[],epoch,tr), a:(late,[root],late,tree), b:(epoch,[root],epoch,tree),
                 before:(late,[a],late,ta), after:(late,[b],late,tb)}
        old = _commit(before, "2018-04-01T00:00:00Z", ta, "old tip")
        new = _commit(after, "2018-04-01T00:00:00Z", tb, "new tip")
        messages = {a:"work", b:"work"}
        reads = []
        def api(path):
            if "/git/commits/" in path:
                oid = path.rsplit("/", 1)[1]
                reads.append(oid)
                return {"sha":oid, "tree":{"sha":tree}, "message":messages[oid]}
            if "/commits?sha=" in path:
                return [old] if before in path else [new]
            return {}
        with patch.object(scan, "api", api):
            def run(**opts):
                return scan.pair_rewrite("o/r", before, after, "refs/heads/main", "2018-05-01", graph=graph, **opts)
            self.assertEqual(run()["back_comm"], [-90*scan.DAY])
            self.assertEqual(set(reads), {a,b})
            messages[b] = "other work"
            self.assertFalse(run()["back_comm"])
            messages[b] = "work"
            reads.clear()
            warnings = []
            with patch.object(scan, "MAX_TWIN_MESSAGE_READS", 1):
                self.assertFalse(run(no_data=warnings)["back_comm"])
            self.assertLessEqual(len(reads), 1)
            self.assertTrue(warnings)
            self.assertFalse(run(earliest_seen={b:epoch, a:late})["back_comm"])

    def test_same_tree_fresh_history_does_not_consume_confirmation_budget(self):
        old, new, tree = [f"{i:040x}" for i in range(1, 4)]
        graph = {old:(10*scan.DAY, [], 10*scan.DAY, tree), new:(0, [], 0, tree)}
        tip = new
        for i in range(20, 70):
            oid = f"{i:040x}"
            graph[oid] = (11*scan.DAY, [tip], 11*scan.DAY, tree)
            tip = oid
        def read(path):
            sha = path.rsplit("/", 1)[1]
            self.assertIn(sha, (old, new))
            return {"sha":sha,"message":"project","tree":{"sha":tree}}
        with patch.object(scan, "api", side_effect=read) as api:
            self.assertEqual(scan._graph_twin_shifts("o/r", old, tip, graph, [], []),
                             [(old, new, -10*scan.DAY, -10*scan.DAY)])
            self.assertEqual(api.call_count, 2)

    def test_dangling_cleanup_requires_complete_orphan_match(self):
        date = "2025-01-01T00:00:00Z"
        cleanup = _commit("c", date, "tiny", "cleanup")
        parent = _commit("p", date, "prior", "old project")
        cleanup["parents"] = [{"sha":"p"}]
        live = _commit("n", "2018-01-01T00:00:00Z", "new", "import")
        ev = {"ref":"refs/heads/main","activity_type":"force_push","before":"c","timestamp":"2025-01-02T00:00:00Z"}
        contents = {"a":b"def a(): return 1234", "b":b"def b(): return 5678"}
        def entry(path, sha, size):
            return {"type":"blob","path":path,"sha":sha,"size":size}
        source = [entry("a.py","a",20),entry("b.py","b",20)]
        target = [entry("a.py","A",21),entry("b.py","B",21)]
        trees = {"tiny":[entry("README.md","r",2)],"prior":source,"new":target}
        def api(path):
            if "/commits?" in path:
                return [cleanup, parent]
            if "/git/trees/" in path:
                return {"tree":trees[path.split("/")[-1].split("?")[0]]}
            if "/git/blobs/" in path:
                oid = path.rsplit("/",1)[1]
                raw = contents[oid.lower()] + (b" " if oid.isupper() else b"")
                return {"content":base64.b64encode(raw).decode()}
            return {"_orphan":True}
        seen = {"c":scan.iso_ts("2025-01-01"),"n":scan.iso_ts("2025-01-03")}
        with patch.object(scan, "api", api):
            def inspect():
                proofs, notes = scan.scan_dangling_pool("o/r",[ev],[live],set(),earliest_seen=seen)
                self.assertFalse(proofs)
                return [n for n in notes if n.startswith("B3-NORM ")]
            self.assertTrue(inspect())
            target.append(entry("added.py","extra",30))
            self.assertFalse(inspect())

    def test_cleanup_walk_bound_reports_missing_coverage(self):
        old = [_commit(str(i), "2025-01-01T00:00:00Z", tree="same-tiny-tree") for i in range(4)]
        for child, parent in zip(old, old[1:]):
            child["parents"] = [{"sha": parent["sha"]}]
        with patch.object(scan, "MAX_CLEANUP_SNAPSHOTS", 2), patch.object(scan, "api", return_value={"tree":[]}) as api:
            warnings = []
            self.assertIsNone(scan._substantive_snapshot("o/r", old, {}, warnings))
            self.assertTrue(any("limited to 2" in w for w in warnings))
            api.assert_called_once()


class Round15Tests(unittest.TestCase):
    # Load the existing offline regressions from either fixture directory, including after review.
    def probe(self, stem, case, flag):
        import importlib.util
        from pathlib import Path
        root = Path(__file__).resolve().parent
        path = next(path for folder in ("hermes_probe", "claude_probe")
                    if (path := root / folder / (stem + ".py")).is_file())
        spec = importlib.util.spec_from_file_location(stem, path)
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        fixture.scan = scan
        return getattr(fixture, case)(flag)

    def check_pair(self, stem, case, code):
        forged = self.probe(stem, case, True)
        honest = self.probe(stem, case, False)
        self.assertFalse(honest["contradictions"], honest)
        if code == "B1-NORM":
            self.assertTrue(_content_note_only(forged, code), forged)
        else:
            self.assertTrue(any(c.startswith(code) for c in forged["contradictions"]), forged)

    def test_middle_commit_content(self):
        self.check_pair("e2_middle_commit_content_check", "run_case", "C8")

    def test_empty_tree_parent(self):
        self.check_pair("e5_rewrite_pairing_bypasses_check", "case_e5a_pre_empty_commit", "B1-NORM")

    def test_moved_project_and_honest_restoration(self):
        case = "case_e5b_git_mv"
        old_date = self.probe("e5_rewrite_pairing_bypasses_check", case, True)
        same_date = self.probe("e5_rewrite_pairing_bypasses_check", case, False)
        self.assertFalse(same_date["contradictions"])
        self.assertFalse(old_date["contradictions"])  # An honest import of a pre-existing root has the same observations.
        self.assertTrue(any("relocation" in note for note in old_date["notes"]))
        self.assertFalse(any("relocation" in note for note in same_date["notes"]))

    def test_deep_exact_twin(self):
        self.check_pair("e5_rewrite_pairing_bypasses_check", "case_e5c_100_commit_padding", "B1 ")

    def test_competing_dangling_tips(self):
        self.check_pair("e5_rewrite_pairing_bypasses_check", "case_e5d_dangling_eviction", "B3 ")

    def test_relocation_excludes_boilerplate_vendor_and_empty_blobs(self):
        empty = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
        for files, prefix in [
            ({("LICENSE", "x"), ("__init__.py", empty), ("vendor/app.py", "y")}, "src/"),
            ({("app.py", "x"), ("core.py", "y")}, "third_party/pkg/"),
            ({("app.py", "x"), ("copy.py", "x")}, "src/"),
        ]:
            self.assertFalse(scan._relocated_project(files, {(prefix + p, h) for p, h in files}))

    def test_relocation_independent_content_evidence(self):
        # The historical moved tip is no longer HEAD. Its blob is either a dated
        # citation or plain text. All rewrite, path and date metadata are identical.
        native = scan.scan
        def run(body):
            def historic(name, **kwargs):
                raw = scan.api
                def projected(path, headers=False, token=None):
                    value, hdr = raw(path, headers=True)
                    if "/commits?per_page=100" in path:
                        c = _commit("7" * 40, "2026-12-09T12:00:00Z", tree="t_head", msg="New head")
                        value = [c]
                    elif "/git/trees/" in path and isinstance(value, dict) and "tree" in value:
                        value = dict(value, tree=[dict(e, path=e["path"].replace("app.py", "paper.md"))
                                                  for e in value["tree"]])
                    elif path.endswith("/git/blobs/b_app_unique"):
                        value = {"content": base64.b64encode(body).decode()}
                    return (value, hdr) if headers else value
                with patch.object(scan, "api", projected):
                    return native(name, **kwargs)
            with patch.object(scan, "scan", historic):
                return self.probe("e5_rewrite_pairing_bypasses_check", "case_e5b_git_mv", True)
        self.assertFalse(run(b"# Project documentation")["contradictions"])
        self.assertTrue(any(p.startswith("C12") for p in run(b"See arXiv:2402.18085")["contradictions"]))

    def test_unrelated_empty_roots_do_not_pair(self):
        tree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
        old = _commit("a" * 40, "2026-01-01T00:00:00Z", tree=tree, msg="Initial commit")
        new = _commit("b" * 40, "2018-01-01T00:00:00Z", tree=tree, msg="Initial commit")
        def api(path):
            if "sha=" + old["sha"] in path:
                return [old]
            if "sha=" + new["sha"] in path:
                return [new]
            return {}
        with patch.object(scan, "api", api):
            result = scan.pair_rewrite("o/r", old["sha"], new["sha"], "refs/heads/main", "2026-02-01T00:00:00Z")
            self.assertFalse(result["back_comm"] or result["back_auth"])

    def test_compare_requires_no_common_ancestor_response(self):
        for msg, expected in [("Not Found", "unknown"), ("No common ancestor between a and b.", "orphan")]:
            error = scan.urllib.error.HTTPError("https://api.github.com/repos/o/r/compare/a...b", 404,
                                                "Not Found", {}, io.BytesIO(json.dumps({"message": msg}).encode()))
            with patch.object(scan.urllib.request, "urlopen", side_effect=error):
                self.assertEqual(scan.compare_ancestry("o/r", "a", "b"), expected)


class ContentSelectionTests(unittest.TestCase):
    def check(self, files, **options):
        entries, contents, reads = [], {}, []
        for path, body in files:
            raw = body.encode()
            oid = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            entries.append(dict(type="blob", sha=oid, path=path, size=len(raw)))
            contents[oid] = base64.b64encode(raw).decode()

        def api(route):
            if "/git/trees/" in route:
                return {"tree": entries}
            oid = route.rsplit("/", 1)[1]
            reads.append(oid)
            return {"content": contents[oid]}

        date = {"date": "2019-03-01T00:00:00Z"}
        commit = {"sha": "tip", "commit": {"tree": {"sha": "tree"}, "author": date, "committer": date}}
        with patch.object(scan, "api", api):
            hits, notes = scan.check_content_epochs("org/project", commit, check_external=False, **options)
        return hits, notes, reads

    def test_duplicate_workflows_leave_room_for_distinct_evidence(self):
        files = [(f".github/workflows/a{i:02}.yml", "name: ordinary job") for i in range(20)]
        files.append((".github/workflows/z.yml", "runs-on: ubuntu-24.04"))
        hits, notes, reads = self.check(files)
        self.assertFalse(any(h.startswith("C19") for h in hits))
        self.assertTrue(any(n.startswith("C19") for n in notes))
        self.assertEqual(len(reads), 2)

    def test_same_blob_across_paths_and_classes_keeps_path_rules(self):
        files = [(p, "# arXiv:2301.12345") for p in ("tests/ref.py", "ref.py", "README.md")]
        hits, notes, reads = self.check(files)
        self.assertTrue(any(h.startswith("C12") and "ref.py" in h for h in hits))
        self.assertTrue(any(h.startswith("C12") and "tests/ref.py" in h for h in notes))
        self.assertEqual(len(reads), 1)

    def test_trivial_blobs_keep_path_only_rules(self):
        hits, _, reads = self.check([("uv.lock", ""), ("one.md", "a"), ("two.py", "\n")])
        self.assertTrue(any(h.startswith("C8") and "uv.lock" in h for h in hits))
        self.assertEqual(reads, [])

    def test_partial_workflow_counts_and_path_order(self):
        files = [(f".github/workflows/{i:03}.yml", f"name: ordinary job {i}") for i in range(60)]
        missing = []
        _, _, reads = self.check(files, no_data=missing)
        self.assertEqual(len(set(reads)), 12)
        self.assertTrue(any("workflows" in n and "12 of 60" in n for n in missing), missing)
        _, _, renamed_reads = self.check([(p, b) for (p, _), (_, b) in zip(files, reversed(files))])
        self.assertEqual(set(reads), set(renamed_reads))

    def test_file_family_and_size_band_survive_a_crowded_tree(self):
        files = [(f"mod{i}/requirements.txt", f"pkg{i}==1") for i in range(80)]
        files.append(("z/Cargo.lock", "version = 4"))
        files.extend((f".github/workflows/{i}.yml", f"name: ordinary job {i}") for i in range(80))
        files.append((".github/workflows/z.yml", "#" * 300 + "\nruns-on: ubuntu-24.04"))
        findings, notes, _ = self.check(files)
        self.assertTrue(any("Cargo.lock format v4" in h for h in findings))
        self.assertFalse(any(h.startswith("C19") for h in findings))
        self.assertTrue(any(n.startswith("C19") for n in notes))

    def test_tree_budget_and_shared_cache(self):
        files = []
        for i in range(80):
            files.extend([(f"m{i}/requirements.txt", f"library{i}==1"), (f"p{i}.py", f"CODE = {i}"),
                          (f".github/workflows/{i}.yml", f"name: ordinary job {i}"), (f"d{i}.md", f"doc {i}")])
        cache = {}
        _, _, reads = self.check(files, blob_cache=cache)
        self.assertEqual(len(reads), len(set(reads)))
        self.assertLessEqual(len(reads), sum(scan.CONTENT_LIMITS.values()))
        _, _, second_reads = self.check(files, blob_cache=cache)
        self.assertEqual(second_reads, [])


class UnitTests(unittest.TestCase):
    def test_parse_pinned_deps_requirements(self):
        txt = """
        # comment
        torch==2.5.1
        anyio==4.16.0  # inline
        requests>=2.0
        """
        deps = scan.parse_pinned_deps("requirements.lock.txt", txt)
        self.assertEqual(deps, [("pypi", "torch", "2.5.1"), ("pypi", "anyio", "4.16.0")])

    def test_parse_pinned_deps_package_lock(self):
        txt = (
            '{"lockfileVersion": 3, "packages": {'
            '"": {"name": "app", "version": "1.0.0"}, '
            '"packages/my-lib": {"version": "2.0.0"}, '
            '"node_modules/my-lib": {"resolved": "packages/my-lib", "link": true, "version": "2.0.0"}, '
            '"node_modules/next": {"version": "15.0.0", "resolved": "https://registry.npmjs.org/next/-/next-15.0.0.tgz"}'
            '}}'
        )
        deps = scan.parse_pinned_deps("package-lock.json", txt)
        # Local workspace packages & symlinks must be excluded; registry package included
        self.assertEqual(deps, [("npm", "next", "15.0.0")])

    def test_parse_pinned_deps_uv_lock_skips_local_editable(self):
        txt = (
            '[[package]]\nname = "my-local-pkg"\nversion = "0.1.0"\nsource = { editable = "." }\n\n'
            '[[package]]\nname = "anyio"\nversion = "4.16.0"\nsource = { registry = "https://pypi.org/simple" }\n'
        )
        self.assertEqual(scan.parse_pinned_deps("uv.lock", txt), [("pypi", "anyio", "4.16.0")])

    def test_parse_pinned_deps_cargo_lock(self):
        txt = (
            'version = 4\n\n'
            '[[package]]\nname = "ripgrep"\nversion = "0.1.0"\n\n'
            '[[package]]\nname = "serde"\nversion = "1.0.210"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        )
        deps = scan.parse_pinned_deps("Cargo.lock", txt)
        # Local workspace package (ripgrep, no source) must be excluded; registry package included (Codex #3)
        self.assertEqual(deps, [("crates", "serde", "1.0.210")])

    def test_parse_pinned_deps_go_mod(self):
        txt = "module example.com/app\nrequire (\n\tgolang.org/x/sync v0.8.0\n)\n"
        deps = scan.parse_pinned_deps("go.mod", txt)
        self.assertEqual(deps, [("go", "golang.org/x/sync", "v0.8.0")])

    def test_lockfile_format_epochs(self):
        t2018 = scan.iso_ts("2018-01-01")
        t2025 = scan.iso_ts("2025-01-01")
        self.assertTrue(scan.check_lockfile_format_epochs("package-lock.json", '{"lockfileVersion": 3}', t2018))
        self.assertFalse(scan.check_lockfile_format_epochs("package-lock.json", '{"lockfileVersion": 3}', t2025))
        self.assertTrue(scan.check_lockfile_format_epochs("Cargo.lock", "version = 4\n", t2018))
        self.assertFalse(scan.check_lockfile_format_epochs("Cargo.lock", "version = 4\n", t2025))

    def test_python_syntax_epochs(self):
        src = "from __future__ import annotations\ndef f(x: int | str) -> int:\n    if (n := len(str(x))) > 0:\n        match n:\n            case 1: return 1\n    return 0\n"
        epochs = dict(scan.check_python_syntax_epochs(src))
        # Codex #1: conservative PEP-draft dates (not final releases) and NO BitOr annotation flag
        self.assertEqual(epochs["Py3.7 from __future__ import annotations (PEP 563 draft 2017-09)"], "2017-09-01")
        self.assertEqual(epochs["Py3.8 walrus operator (:=) (PEP 572 draft 2018-02)"], "2018-02-01")
        self.assertEqual(epochs["Py3.10 match/case (PEP 622 draft 2020-06)"], "2020-06-01")
        self.assertNotIn("Py3.10 PEP604 X | Y type annotation", epochs)

    def test_python_bitor_outside_annotation_not_flagged(self):
        # Bitwise OR in normal expression OR annotation (`def f(x: 1 | 2)`) existed since Python 3.0 — must NOT flag!
        self.assertEqual(scan.check_python_syntax_epochs("flags = 1 | 2\n"), [])
        self.assertEqual(scan.check_python_syntax_epochs("def f(x: 1 | 2) -> int:\n    return 0\n"), [])

    def test_c7_ssh_uses_committer_date_not_author_date(self):
        # Codex #2: OpenSSH PR #262 — contributor authored 2021-09-01, maintainer signed & committed 2024-07-20
        openssh_pr262 = {
            "sha": "c276672fc0e9" + "0" * 28,
            "commit": {
                "author": {"name": "Contrib", "email": "c@example.com", "date": "2021-09-01T12:00:00Z"},
                "committer": {"name": "Maintainer", "email": "m@example.com", "date": "2024-07-20T12:00:00Z"},
                "verification": {"verified": True, "signature": "-----BEGIN SSH SIGNATURE-----\nabc\n-----END SSH SIGNATURE-----"},
            },
        }
        self.assertEqual(scan.check_commit_metadata(openssh_pr262), [])

    def test_metadata_c1_c6_c7(self):
        fake = {
            "sha": "a" * 40,
            "commit": {
                "author": {"name": "dependabot[bot]", "email": "12345+bot@users.noreply.github.com", "date": "2016-01-01T00:00:00Z"},
                "committer": {"name": "Dev", "email": "dev@example.com", "date": "2016-01-01T00:00:00Z"},
                "verification": {"signature": "-----BEGIN SSH SIGNATURE-----\nabc\n-----END SSH SIGNATURE-----"},
            },
        }
        notes = []
        hits = scan.check_commit_metadata(fake, notes=notes)
        codes = {h.split()[0] for h in hits}
        self.assertEqual(codes, {"C6", "C7"})
        self.assertTrue(any(n.startswith("C1 ") for n in notes))

    def test_collapse_force_push_chains(self):
        events = [
            {"id": 1, "ref": "refs/heads/main", "before": "a" * 40, "after": "b" * 40, "timestamp": "2026-12-09T00:01:00Z"},
            {"id": 2, "ref": "refs/heads/main", "before": "b" * 40, "after": "c" * 40, "timestamp": "2026-12-09T00:02:00Z"},
            {"id": 3, "ref": "refs/heads/main", "before": "c" * 40, "after": "d" * 40, "timestamp": "2026-12-09T00:03:00Z"},
        ]
        out = scan.collapse_force_push_chains(events)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["before"], "a" * 40)
        self.assertEqual(out[0]["after"], "d" * 40)
        self.assertEqual(out[0]["chain_len"], 3)

    def test_norm_blob_hash_ignores_trailing_whitespace(self):
        h1 = scan._norm_blob_hash(b'print("hello")\n')
        h2 = scan._norm_blob_hash(b'print("hello") \r\n\n')
        h3 = scan._norm_blob_hash(b'print("world")\n')
        self.assertEqual(h1, h2)
        self.assertNotEqual(h1, h3)

    def test_c18_pgp_sig_ctime_must_fire_and_must_not_fire(self):
        import base64
        def _make_v4_pgp_sig(unix_ts):
            # Minimal valid OpenPGP v4 signature packet (old format tag 2, 1-byte len):
            # body = ver(4), sigtype(0), pubalg(1), hashalg(8), hashed_len(6), subpacket(len=5, type=2, ts=4B)
            sub = bytes([5, 2]) + int(unix_ts).to_bytes(4, "big")
            body = bytes([4, 0, 1, 8, 0, len(sub)]) + sub + bytes([0, 0, 0, 0])
            pkt = bytes([0x88, len(body)]) + body
            b64 = base64.b64encode(pkt).decode()
            return f"-----BEGIN PGP SIGNATURE-----\n\n{b64}\n-----END PGP SIGNATURE-----"

        # Signed long after the date it claims: a NOTE, never proof. Retroactive re-signing with preserved
        # dates (`git rebase --committer-date-is-author-date --gpg-sign`) produces exactly this shape
        # (claude_probe/c18_resign_check.py uses a real signature).
        sig_2026 = _make_v4_pgp_sig(int(scan.ts("2026-12-09T12:00:00Z")))
        self.assertEqual(scan.parse_pgp_sig_ctime(sig_2026), int(scan.ts("2026-12-09T12:00:00Z")))
        bad_c = {
            "sha": "a" * 40,
            "commit": {
                "author": {"name": "Dev", "email": "dev@example.com", "date": "2018-01-01T12:00:00Z"},
                "committer": {"name": "Dev", "email": "dev@example.com", "date": "2018-01-01T12:00:00Z"},
                "verification": {"signature": sig_2026},
            },
        }
        late_notes = []
        hits = scan.check_commit_metadata(bad_c, notes=late_notes)
        self.assertFalse(any(h.startswith("C18 ") for h in hits), hits)
        self.assertTrue(any(n.startswith("C18 ") and "2026-12-09" in n for n in late_notes), late_notes)

        # Must-fire: PGP commit signature claimed well before the public signing patch.
        pre_git_sig = {
            "sha": "b" * 40,
            "commit": {
                "author": {"name": "Dev", "email": "dev@example.com", "date": "2010-05-01T12:00:00Z"},
                "committer": {"name": "Dev", "email": "dev@example.com", "date": "2010-05-01T12:00:00Z"},
                "verification": {"signature": _make_v4_pgp_sig(int(scan.ts("2010-05-01T12:00:00Z")))},
            },
        }
        hits_pre = scan.check_commit_metadata(pre_git_sig)
        self.assertTrue(any(h.startswith("C18 ") and "2011-10-06" in h for h in hits_pre), hits_pre)

        # Must-not-fire: honest commit signed within seconds of committer date (even if author date is 2018!)
        ok_c = {
            "sha": "c" * 40,
            "commit": {
                "author": {"name": "Contrib", "email": "c@example.com", "date": "2018-01-01T12:00:00Z"},
                "committer": {"name": "Maint", "email": "m@example.com", "date": "2026-12-09T11:59:50Z"},
                "verification": {"signature": sig_2026},
            },
        }
        self.assertEqual(scan.check_commit_metadata(ok_c), [])

    def test_c19_workflow_and_expanded_lockfile_epochs_must_and_must_not_fire(self):
        t2020 = scan.iso_ts("2020-01-01")
        t2025 = scan.iso_ts("2025-06-01")
        wf = "jobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v4\n"
        # Must-fire on 2020 commit
        hits = scan.check_workflow_epochs(".github/workflows/ci.yml", wf, t2020)
        self.assertTrue(any(c == "C19" for c, _, _ in hits), hits)
        # Must-not-fire on 2025 commit OR on non-workflow file
        self.assertEqual(scan.check_workflow_epochs(".github/workflows/ci.yml", wf, t2025), [])
        self.assertEqual(scan.check_workflow_epochs("docs/example.yml", wf, t2020), [])

        # Cargo.toml edition, pnpm-lock.yaml, poetry.lock: must-fire on 2020, must-not-fire on 2025
        self.assertTrue(scan.check_lockfile_format_epochs("Cargo.toml", '[package]\nedition = "2021"\n', t2020))
        self.assertFalse(scan.check_lockfile_format_epochs("Cargo.toml", '[package]\nedition = "2021"\n', t2025))
        self.assertTrue(scan.check_lockfile_format_epochs("pnpm-lock.yaml", "lockfileVersion: '9.0'\n", t2020))
        self.assertFalse(scan.check_lockfile_format_epochs("pnpm-lock.yaml", "lockfileVersion: '9.0'\n", t2025))
        self.assertTrue(scan.check_lockfile_format_epochs("poetry.lock", 'lock-version = "2.0"\n', t2020))
        self.assertFalse(scan.check_lockfile_format_epochs("poetry.lock", 'lock-version = "2.0"\n', t2025))

    def test_b7_fast_forward_push_padded_with_fresh_tip_must_and_must_not_fire(self):
        """Must-fire: dormant 2017 repo receives fast-forward push in 2026 containing a 2017 commit
        hidden under 1 fresh 2026 tip commit. Must-not-fire: ordinary push with only fresh commits."""
        repo = "dormant/ffpad"
        base_sha, stale_sha, tip_sha = "0" * 39 + "1", "1" * 40, "2" * 40
        c_stale = _commit(stale_sha, "2017-06-01T12:00:00Z", tree="t1", msg="fake 2017")
        c_tip = _commit(tip_sha, "2026-12-09T12:00:00Z", tree="t2", msg="fresh tip")

        def run_ff(introduced_commits):
            base = dict(_commit(base_sha, "2017-01-01T00:00:00Z"), parents=[])
            for child, parent in zip(introduced_commits, [base] + introduced_commits):
                child["parents"] = [{"sha": parent["sha"]}]
            def fake_api(path, headers=False, token=None):
                if path.startswith(f"/repos/{repo}/commits?sha={base_sha}"):
                    return ([base], {}) if headers else [base]
                if path == f"/repos/{repo}":
                    return {"created_at": "2017-01-01T00:00:00Z", "default_branch": "main", "private": True}
                if path.startswith(f"/repos/{repo}/commits?per_page=100"):
                    return (list(reversed(introduced_commits)), {"Link": ""}) if headers else list(reversed(introduced_commits))
                if path.startswith(f"/repos/{repo}/activity?activity_type=push"):
                    evs = [{"id": 1, "activity_type": "push", "ref": "refs/heads/main", "before": base_sha, "after": tip_sha, "timestamp": "2026-12-09T12:01:00Z"}]
                    return (evs, {}) if headers else evs
                if path == f"/repos/{repo}/compare/{base_sha}...{tip_sha}":
                    return {"status": "ahead", "commits": introduced_commits}
                if "/activity?" in path:
                    return ([], {}) if headers else []
                return []

            orig = scan.api
            scan.api = fake_api
            try:
                return scan.scan(repo, check_external=False)
            finally:
                scan.api = orig

        # Must-fire: stale 2017 commit buried under fresh 2026 tip in a fast-forward push
        r_bad = run_ff([c_stale, c_tip])
        self.assertEqual(r_bad["verdict"], "UNSUPPORTED", r_bad)
        self.assertTrue(any("B7 main push" in n and "non-tip commit" in n for n in r_bad["notes"]), r_bad["notes"])

        # Must-not-fire: fast-forward push introducing only fresh 2026 commit (exact-SHA arrival corroborates it, zero B7!)
        r_ok = run_ff([c_tip])
        self.assertEqual(r_ok["verdict"], "CORROBORATED", r_ok)
        self.assertFalse(any(n.startswith("B7 ") for n in r_ok["notes"]), r_ok["notes"])

    def test_norm_blob_hash_keeps_field_boundaries(self):
        # Must not match (Codex round 3 #5): different TSV measurements that only differ in where the tab is.
        self.assertNotEqual(scan._norm_blob_hash(b"1\t23\n"), scan._norm_blob_hash(b"12\t3\n"))
        # Must still match: the N6 perturbations (extra newline, trailing space, CRLF).
        self.assertEqual(scan._norm_blob_hash(b'print("real app")\n'), scan._norm_blob_hash(b'print("real app")  \r\n\r\n'))

    def test_codex_r3_reset_to_parent_and_tied_arrivals_must_not_accuse(self):
        # Codex round 3 #3 and #4 (codex_probe/round3/direction_controls.py), as must-not-fire cases.
        from unittest.mock import patch
        def mk(sha, date, tree, msg, parents=()):
            ident = dict(date=date + "T00:00:00Z", name="Developer", email="dev@example.org")
            return dict(sha=sha, parents=[dict(sha=x) for x in parents],
                        commit=dict(author=ident, committer=ident, message=msg, tree={"sha": tree}, verification={}))
        a = mk("a" * 40, "2020-01-01", "tree", "CI checkpoint")
        b = mk("b" * 40, "2020-05-01", "tree", "CI checkpoint", [a["sha"]])
        t1, t2 = "2020-05-02T00:00:00Z", "2020-05-15T00:00:00Z"
        # #3: one push carried both checkpoints; later the branch is reset from b back to its own parent a.
        def logs(path, *args, **kw):
            if "sha=" + b["sha"] in path:
                return [b, a]
            if "sha=" + a["sha"] in path:
                return [a]
            if "/compare/" in path:
                return dict(status="ahead")
            return []
        with patch.object(scan, "api", logs):
            r = scan.pair_rewrite("example/test", b["sha"], a["sha"], "refs/heads/main", t2,
                                  earliest_seen={b["sha"]: scan.ts(t1), a["sha"]: scan.ts(t2)})
        self.assertEqual(r.get("back_comm"), [], r)
        # #4: main and a release backport first uploaded in the same second; the release branch is deleted later.
        twin = mk("c" * 40, "2020-05-01", "tree", "CI checkpoint")
        def refs(path, *args, **kw):
            if "sha=" + twin["sha"] in path:
                return [twin]
            return []
        with patch.object(scan, "api", refs):
            proofs, notes = scan.scan_dangling_pool(
                "example/test",
                [dict(before=twin["sha"], ref="refs/heads/release", activity_type="branch_deletion", timestamp=t2)],
                [a], set(), {twin["sha"]: scan.ts(t1), a["sha"]: scan.ts(t1)})
        self.assertFalse(any(p.startswith("B3 ") for p in proofs), proofs)
        self.assertTrue(any("direction unknown" in n for n in notes), notes)  # kept as a lead, not dropped

    def test_text_gate_result_does_not_depend_on_scan_date(self):
        # Codex round 3 #11: same commit bytes citing arXiv:1706.03762 (submitted 2017-06-12), commit dated
        # 2017-05-01. Scanned on 2017-06-29 and on 2017-07-01 the verdict must be identical (here: C12 both times).
        claim = scan.iso_ts("2017-05-01")
        for scan_day in ("2017-06-29", "2017-07-01"):
            as_of = dt.datetime.fromisoformat(scan_day).replace(tzinfo=dt.timezone.utc)
            with patch.object(scan.dt, "datetime", wraps=dt.datetime) as clock:
                clock.now.return_value = as_of
                hard, _ = _content("PLAN.md", "See arXiv:1706.03762.", claim)
            self.assertTrue(any(hit.startswith("C12 ") for hit in hard), scan_day)

    def test_claude_probe_checks_all_pass(self):
        # Attack and false-accusation reproductions kept in claude_probe/; each exits 0 when the scanner is right.
        import subprocess
        here = os.path.dirname(os.path.abspath(__file__))
        for probe in sorted(f for f in os.listdir(os.path.join(here, "claude_probe")) if f.endswith(".py")):
            p = subprocess.run([sys.executable, os.path.join(here, "claude_probe", probe)], capture_output=True, text=True, cwd=here)
            self.assertEqual(p.returncode, 0, probe + ": " + p.stdout + p.stderr)

    def test_text_artifact_epochs_c12_c13_c14_c15(self):
        t2017 = scan.iso_ts("2017-01-01")
        t2026 = scan.iso_ts("2026-12-09")
        # C12 arXiv
        h_arxiv = scan.check_text_artifact_epochs("PLAN.md", "See arXiv:2402.18085 for details.", t2017)
        self.assertTrue(any(c == "C12" for c, _, _ in h_arxiv), h_arxiv)
        self.assertEqual(scan.check_text_artifact_epochs("PLAN.md", "See arXiv:2402.18085 for details.", t2026), [])
        # C13 CVE (placeholder ignored, real CVE caught)
        self.assertEqual(scan.check_text_artifact_epochs("README.md", "Example CVE-2024-1234", t2017), [])
        h_cve = scan.check_text_artifact_epochs("SECURITY.md", "Mitigates CVE-2024-3094.", t2017)
        self.assertTrue(any(c == "C13" for c, _, _ in h_cve), h_cve)
        # C14 LICENSE copyright year
        h_lic = scan.check_text_artifact_epochs("LICENSE.aasist", "Copyright (c) 2021 Naver Corp.", t2017)
        self.assertTrue(any(c == "C14" for c, _, _ in h_lic), h_lic)
        # C15 Dockerfile base image
        h_dock = scan.check_text_artifact_epochs("Dockerfile", "FROM python:3.11-slim\nRUN pip install x\n", t2017)
        self.assertTrue(any(c == "C15" for c, _, _ in h_dock), h_dock)
        self.assertEqual(scan.check_text_artifact_epochs("Dockerfile", "FROM python:3.11-slim\n", t2026), [])


class Phase2HardeningTests(unittest.TestCase):
    """Offline tests for Phase 2 roadmap items:
    - Roadmap #1: Global dangling-commit pool (N3 cross-ref branch-swap, N4 2-step laundering, N5 flood)
    - Roadmap #2: Whitespace-normalized orphan blob match (N6)
    - Roadmap #3b: B7 across all commits delivered by branch_creation (N11)
    - Roadmap #4: User GPG/SSH signing key upload-date audit (N2d)
    """

    def test_attack_future_dated_original_c17_and_direction_unknown(self):
        """Step 1 regression: future-dated original commit cannot suppress B3 via committer-date exemption.
        Tests BOTH:
          (a) C17 fires CONTRADICTED when a deleted/dangling or live commit claims a date >1d after GitHub held it
              (exact shape of claude_probe/attack_future_dated_original.py);
          (b) When GitHub has arrival order for BOTH SHAs (main created before trunk), B3 fires even if old is 2031;
          (c) When GitHub lacks old's arrival (only deletion logged), a non-future match emits 'rewrite, direction unknown'
              note instead of silently skipping."""
        repo = "attacker/future_orig"
        old_sha, new_sha = "1" * 40, "2" * 40

        def run_case(old_date, include_old_arrival):
            old_c = _commit(old_sha, old_date, tree="t_same", msg="init")
            new_c = _commit(new_sha, "2018-05-01T10:00:00Z", tree="t_same", msg="init")

            def fake_api(path, headers=False, token=None):
                if path == f"/repos/{repo}":
                    return {"created_at": "2026-12-09T09:00:00Z", "default_branch": "trunk", "private": False, "fork": False}
                if path.startswith(f"/repos/{repo}/commits?per_page=100"):
                    return ([new_c], {"Link": ""}) if headers else [new_c]
                if path.startswith(f"/repos/{repo}/activity?activity_type=branch_deletion"):
                    evs = [{"id": 10, "activity_type": "branch_deletion", "ref": "refs/heads/main", "before": old_sha, "after": "0" * 40, "timestamp": "2026-12-09T10:05:00Z"}]
                    return (evs, {}) if headers else evs
                if path.startswith(f"/repos/{repo}/activity?activity_type=branch_creation"):
                    evs = []
                    if include_old_arrival:
                        evs.append({"id": 9, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": "0" * 40, "after": old_sha, "timestamp": "2026-12-09T10:00:00Z"})
                    evs.append({"id": 11, "activity_type": "branch_creation", "ref": "refs/heads/trunk", "before": "0" * 40, "after": new_sha, "timestamp": "2026-12-09T10:04:00Z"})
                    return (evs, {}) if headers else evs
                if path.startswith(f"/repos/{repo}/commits?sha={old_sha}"):
                    return [old_c]
                if path.startswith(f"/repos/{repo}/commits?sha={new_sha}"):
                    return [new_c]
                if "/activity?" in path:
                    return ([], {}) if headers else []
                return []

            orig = scan.api
            scan.api = fake_api
            try:
                return scan.scan(repo, check_external=False)
            finally:
                scan.api = orig

        # (a) Exact attack_future_dated_original shape (no main arrival logged, old dated 2031):
        # MUST be CONTRADICTED via C17 AND emit B3-DIR "rewrite, direction unknown" note (never skip silently!)
        r_attack = run_case("2031-01-01T10:00:00Z", include_old_arrival=False)
        self.assertEqual(r_attack["verdict"], "CONTRADICTED", r_attack)
        self.assertTrue(any(c.startswith("C17 ") for c in r_attack["contradictions"]), r_attack["contradictions"])
        self.assertTrue(any("rewrite, direction unknown" in n for n in r_attack["notes"]), r_attack["notes"])

        # (b) With main arrival logged before trunk, BOTH C17 and B3 fire on 2031 original!
        r_both = run_case("2031-01-01T10:00:00Z", include_old_arrival=True)
        self.assertEqual(r_both["verdict"], "CONTRADICTED", r_both)
        self.assertTrue(any(c.startswith("C17 ") for c in r_both["contradictions"]), r_both["contradictions"])
        self.assertTrue(any(c.startswith("B3 ") for c in r_both["contradictions"]), r_both["contradictions"])

        # (c) Missing old arrival + non-future original: MUST emit 'rewrite, direction unknown' note (no false B3, no silent skip)
        r_unk = run_case("2026-12-09T10:00:00Z", include_old_arrival=False)
        self.assertEqual(r_unk["contradictions"], [], r_unk["contradictions"])
        self.assertTrue(any("rewrite, direction unknown" in n for n in r_unk["notes"]), r_unk["notes"])

    def test_c17_must_not_fire_on_normal_commit(self):
        # Must-not-fire companion for C17: commit dated 1h before GitHub held it is completely normal
        c_ok = _commit("a" * 40, "2026-12-09T09:00:00Z")
        held = {"a" * 40: scan.ts("2026-12-09T10:00:00Z")}
        self.assertEqual(scan._check_future_vs_server([c_ok], held, now_ts=scan.ts("2026-12-09T12:00:00Z")), [])
        # Small clock skew (+12 hours) within 1-day tolerance must NOT fire
        c_skew = _commit("b" * 40, "2026-12-09T22:00:00Z")
        held["b" * 40] = scan.ts("2026-12-09T10:00:00Z")
        self.assertEqual(scan._check_future_vs_server([c_skew], held, now_ts=scan.ts("2026-12-09T12:00:00Z")), [])

    def test_n3_crossref_branch_swap_caught_by_dangling_pool(self):
        repo = "attacker/crossref"
        old_sha, new_sha = "1" * 40, "2" * 40
        old_c = _commit(old_sha, "2026-12-09T10:00:00Z", tree="t_same", msg="init")
        new_c = _commit(new_sha, "2018-05-01T10:00:00Z", tree="t_same", msg="init")

        def fake_api(path, headers=False, token=None):
            if path == f"/repos/{repo}":
                return {"created_at": "2026-12-09T09:00:00Z", "default_branch": "trunk", "private": False, "fork": False}
            if path.startswith(f"/repos/{repo}/commits?per_page=100"):
                return ([new_c], {"Link": ""}) if headers else [new_c]
            if path.startswith(f"/repos/{repo}/activity?activity_type=branch_deletion"):
                evs = [{"id": 10, "activity_type": "branch_deletion", "ref": "refs/heads/main", "before": old_sha, "after": "0" * 40, "timestamp": "2026-12-09T10:05:00Z"}]
                return (evs, {}) if headers else evs
            if path.startswith(f"/repos/{repo}/activity?activity_type=branch_creation"):
                evs = [
                    {"id": 9, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": "0" * 40, "after": old_sha, "timestamp": "2026-12-09T10:00:00Z"},
                    {"id": 11, "activity_type": "branch_creation", "ref": "refs/heads/trunk", "before": "0" * 40, "after": new_sha, "timestamp": "2026-12-09T10:04:00Z"},
                ]
                return (evs, {}) if headers else evs
            if path.startswith(f"/repos/{repo}/commits?sha={old_sha}"):
                return [old_c]
            if path.startswith(f"/repos/{repo}/commits?sha={new_sha}"):
                return [new_c]
            if "/activity?" in path:
                return ([], {}) if headers else []
            return []

        orig = scan.api
        scan.api = fake_api
        try:
            r = scan.scan(repo, check_external=False)
        finally:
            scan.api = orig
        self.assertEqual(r["verdict"], "CONTRADICTED")
        self.assertTrue(any(c.startswith("B3 ") for c in r["contradictions"]), r["contradictions"])

    def test_n4_two_step_laundering_caught_by_dangling_pool(self):
        repo = "attacker/launder"
        real26, blank26, fake18, fresh26 = "1" * 40, "2" * 40, "3" * 40, "4" * 40
        c_real26 = _commit(real26, "2026-12-09T10:00:00Z", tree="t_app", msg="initial commit")
        c_blank26 = _commit(blank26, "2026-12-09T10:01:00Z", tree="t_empty", msg="wip")
        c_fake18 = _commit(fake18, "2018-05-01T10:00:00Z", tree="t_app", msg="initial commit")
        c_fresh26 = _commit(fresh26, "2026-12-09T10:02:00Z", tree="t_readme", msg="readme")

        def fake_api(path, headers=False, token=None):
            if path == f"/repos/{repo}":
                return {"created_at": "2026-12-09T09:00:00Z", "default_branch": "main", "private": False, "fork": False}
            if path.startswith(f"/repos/{repo}/commits?per_page=100"):
                return ([c_fresh26, c_fake18], {"Link": ""}) if headers else [c_fresh26, c_fake18]
            if path.startswith(f"/repos/{repo}/activity?activity_type=force_push"):
                evs = [
                    {"id": 1, "activity_type": "force_push", "ref": "refs/heads/main", "before": real26, "after": blank26, "timestamp": "2026-12-09T10:01:00Z"},
                    {"id": 2, "activity_type": "force_push", "ref": "refs/heads/main", "before": blank26, "after": fresh26, "timestamp": "2026-12-09T10:02:00Z"},
                ]
                return (evs, {}) if headers else evs
            if path.startswith(f"/repos/{repo}/commits?sha={real26}"):
                return [c_real26]
            if path.startswith(f"/repos/{repo}/commits?sha={blank26}"):
                return [c_blank26]
            if path.startswith(f"/repos/{repo}/commits?sha={fresh26}"):
                return [c_fresh26, c_fake18]
            if "/activity?" in path:
                return ([], {}) if headers else []
            return []

        orig = scan.api
        scan.api = fake_api
        try:
            r = scan.scan(repo, check_external=False)
        finally:
            scan.api = orig
        self.assertEqual(r["verdict"], "CONTRADICTED")
        self.assertTrue(any(c.startswith("B3 ") for c in r["contradictions"]), r["contradictions"])

    def test_n6_whitespace_perturbation_caught_by_b1_norm(self):
        import base64
        repo = "attacker/ws"
        old_sha, fake18, fresh26 = "1" * 40, "2" * 40, "3" * 40
        c_old = _commit(old_sha, "2026-12-09T10:00:00Z", tree="t_old", msg="init")
        c_fake = _commit(fake18, "2018-05-01T10:00:00Z", tree="t_new", msg="init.")
        c_fresh = _commit(fresh26, "2026-12-09T10:02:00Z", tree="t_top", msg="readme")

        def fake_api(path, headers=False, token=None):
            if path == f"/repos/{repo}":
                return {"created_at": "2026-12-09T09:00:00Z", "default_branch": "main", "private": False, "fork": False}
            if path.startswith(f"/repos/{repo}/commits?per_page=100"):
                return ([c_fresh, c_fake], {"Link": ""}) if headers else [c_fresh, c_fake]
            if path.startswith(f"/repos/{repo}/activity?activity_type=force_push"):
                evs = [{"id": 1, "activity_type": "force_push", "ref": "refs/heads/main", "before": old_sha, "after": fresh26, "timestamp": "2026-12-09T10:02:00Z"}]
                return (evs, {}) if headers else evs
            if path.startswith(f"/repos/{repo}/commits?sha={old_sha}"):
                return [c_old]
            if path.startswith(f"/repos/{repo}/commits?sha={fresh26}"):
                return [c_fresh, c_fake]
            if path.startswith(f"/repos/{repo}/git/trees/t_old"):
                return {"tree": [{"type": "blob", "path": "app.py", "sha": "b_old", "size": 20}]}
            if path.startswith(f"/repos/{repo}/git/trees/t_new"):
                return {"tree": [{"type": "blob", "path": "app.py", "sha": "b_new", "size": 22}]}
            if path == f"/repos/{repo}/git/blobs/b_old":
                return {"content": base64.b64encode(b'print("real app")\n').decode()}
            if path == f"/repos/{repo}/git/blobs/b_new":
                return {"content": base64.b64encode(b'print("real app")\n\n').decode()}
            if "/compare/" in path:
                return {"_orphan": True}  # confirmed 404 orphan rewrite
            if "/activity?" in path:
                return ([], {}) if headers else []
            return []

        orig = scan.api
        scan.api = fake_api
        try:
            r = scan.scan(repo, check_external=False)
        finally:
            scan.api = orig
        self.assertTrue(_content_note_only(r, "B1-NORM"), r)

    def test_n11_b7_walks_non_tip_branch_creation_commits(self):
        repo = "attacker/n11"
        stale_sha, tip_sha = "1" * 40, "2" * 40
        c_stale = _commit(stale_sha, "2024-05-23T12:00:00Z", tree="t1", msg="fake 2024")
        c_tip = _commit(tip_sha, "2026-12-09T12:00:00Z", tree="t2", msg="fresh tip")

        c_stale["parents"] = []
        c_tip["parents"] = [{"sha": stale_sha}]

        def fake_api(path, headers=False, token=None):
            if path == f"/repos/{repo}":
                return {"created_at": "2026-12-09T09:00:00Z", "default_branch": "main", "private": False, "fork": False}
            if path.startswith(f"/repos/{repo}/commits?per_page=100"):
                return ([c_tip, c_stale], {"Link": ""}) if headers else [c_tip, c_stale]
            if path.startswith(f"/repos/{repo}/activity?activity_type=branch_creation"):
                evs = [{"id": 1, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": "0" * 40, "after": tip_sha, "timestamp": "2026-12-09T12:01:00Z"}]
                return (evs, {}) if headers else evs
            if path.startswith(f"/repos/{repo}/commits?sha={tip_sha}"):
                return [c_tip, c_stale]
            if "/activity?" in path:
                return ([], {}) if headers else []
            return []

        orig = scan.api
        scan.api = fake_api
        try:
            r = scan.scan(repo, check_external=False)
        finally:
            scan.api = orig
        self.assertEqual(r["verdict"], "UNSUPPORTED")
        self.assertTrue(any("B7 main branch_creation" in n and "non-tip commit" in n for n in r["notes"]), r["notes"])

    def test_roadmap4_user_gpg_key_upload_audit(self):
        c_signed = {
            "sha": "9" * 40,
            "committer": {"login": "forger"},
            "commit": {
                "author": {"name": "Forger", "email": "f@example.com", "date": "2017-01-01T12:00:00Z"},
                "committer": {"name": "Forger", "email": "f@example.com", "date": "2017-01-01T12:00:00Z"},
                "verification": {"verified": True, "signature": "-----BEGIN PGP SIGNATURE-----\nxxx\n-----END PGP SIGNATURE-----"},
            },
        }

        def fake_api(path, headers=False, token=None):
            if path == "/users/forger/gpg_keys":
                return [{"id": 1, "key_id": "ABCD", "created_at": "2026-12-09T12:00:00Z"}]
            return []

        orig = scan.api
        scan.api = fake_api
        try:
            notes = scan.audit_user_signing_keys([c_signed])
        finally:
            scan.api = orig
        self.assertEqual(len(notes), 1)
        self.assertIn("C16 verified GPG-signed commit", notes[0])
        self.assertIn("2026-12-09", notes[0])

    def test_sample_is_whole_history_false_on_exact_300_commits(self):
        # Codex #10: 3 pages of 100 commits -> pages 1 and 3 fetched (page 2 skipped!), so sample_is_whole_history MUST be False.
        repo = "ex/exact300"
        p1 = [_commit(f"a{i:039d}", "2025-01-02T00:00:00Z") for i in range(100)]
        p3 = [_commit(f"c{i:039d}", "2025-01-01T00:00:00Z") for i in range(100)]

        def fake_api(path, headers=False, token=None):
            if path == f"/repos/{repo}":
                return {"created_at": "2025-01-01T00:00:00Z", "default_branch": "main", "private": True}
            if path == f"/repos/{repo}/commits?per_page=100":
                return (p1, {"Link": '<https://api.github.com/repos/ex/exact300/commits?per_page=100&page=3>; rel="last"'}) if headers else p1
            if path == f"/repos/{repo}/commits?per_page=100&page=3":
                return p3
            if "/activity?" in path:
                return ([], {}) if headers else []
            return []

        orig = scan.api
        scan.api = fake_api
        try:
            r = scan.scan(repo, check_external=False)
        finally:
            scan.api = orig
        self.assertFalse(r["sample_is_whole_history"])

    def test_release_uses_published_at_not_tagger_created_at(self):
        # Codex #7: Release created_at copies annotated tagger date (caller-controlled!); must use published_at.
        repo = "ex/rel"
        c0 = _commit("1" * 40, "2024-11-26T00:00:00Z")

        def fake_api(path, headers=False, token=None):
            if path == f"/repos/{repo}":
                return {"created_at": "2025-01-14T00:00:00Z", "default_branch": "main", "private": True}
            if path.startswith(f"/repos/{repo}/commits?per_page=100"):
                return ([c0], {"Link": ""}) if headers else [c0]
            if path.startswith(f"/repos/{repo}/releases"):
                return [{"created_at": "2024-11-27T12:38:15Z", "published_at": "2025-01-14T12:00:00Z", "draft": False}]
            if "/activity?" in path:
                return ([], {}) if headers else []
            return []

        orig = scan.api
        scan.api = fake_api
        try:
            r = scan.scan(repo, check_external=False)
        finally:
            scan.api = orig
        # Must NOT anchor to tagger-copied 2024-11-27 created_at -> remains UNSUPPORTED against 2025-01-14!
        self.assertEqual(r["verdict"], "UNSUPPORTED")
        self.assertTrue(r["first_sighting"].startswith("2025-01-14"), r["first_sighting"])

    def test_codex_negative_replays_zero_false_positives(self):
        """Negative should-not-fire tests covering Codex Review findings #5, #6, #9, #10, #11."""
        # 1. Release-branch backport deletion & restoring original SHA must NOT produce CONTRADICTED (Codex #5)
        a = _commit("orig" + "0" * 36, "2024-05-01T12:00:00Z", tree="same", msg="Doc default")
        b = _commit("back" + "0" * 36, "2024-08-15T12:00:00Z", tree="same", msg="Doc default")
        b["commit"]["author"]["date"] = "2024-05-01T12:00:00Z"
        a["parents"], b["parents"] = [], []
        hist = {a["sha"]: [a], b["sha"]: [b]}
        arrival = {"id": 1, "activity_type": "push", "ref": "refs/heads/main", "before": "0" * 40, "after": a["sha"], "timestamp": "2024-05-01T12:00:00Z"}

        def run_replay(head, acts, trees=None, created="2014-01-01"):
            from urllib.parse import parse_qs
            def fake_api(path, headers=False, token=None):
                p, _, q_str = path.partition("?")
                q = parse_qs(q_str)
                if p == "/repos/ex/p":
                    return {"created_at": created + "T00:00:00Z", "default_branch": "main", "private": True}
                if p.endswith("/activity"):
                    v = [e for e in acts if e["activity_type"] in q.get("activity_type", [e["activity_type"]]) and e["ref"].split("/")[-1] in q.get("ref", [e["ref"].split("/")[-1]])]
                elif p.endswith("/commits") and not q.get("sha"):
                    v = [head]
                elif p.endswith("/commits"):
                    v = hist.get(q["sha"][0], [])
                elif "/git/commits/" in p:
                    v = (hist.get(p.rsplit("/", 1)[1]) or [{}])[0].get("commit")
                elif "/git/trees/" in p:
                    v = {"tree": (trees or {}).get(p.rsplit("/", 1)[1], [])}
                elif "/compare/" in p:
                    v = None  # unavailable compare must be treated as 'unknown', NOT 'orphan'
                else:
                    v = []
                return (v, {}) if headers else v
            orig = scan.api
            scan.api = fake_api
            try:
                return scan.scan("ex/p", check_external=False)
            finally:
                scan.api = orig

        r_del = run_replay(a, [arrival, {"id": 2, "activity_type": "branch_deletion", "ref": "refs/heads/release", "before": b["sha"], "after": "0" * 40, "timestamp": "2024-09-05T12:00:00Z"}])
        self.assertEqual(r_del["contradictions"], [], r_del)
        self.assertEqual(r_del["verdict"], "CORROBORATED")

        r_rst = run_replay(a, [arrival, {"id": 2, "activity_type": "force_push", "ref": "refs/heads/main", "before": b["sha"], "after": a["sha"], "timestamp": "2024-09-05T12:00:00Z"}])
        self.assertEqual(r_rst["contradictions"], [], r_rst)
        self.assertEqual(r_rst["verdict"], "CORROBORATED")

        # 2. Boilerplate LICENSE-only match + unavailable compare must NOT produce CONTRADICTED (Codex #6)
        left = _commit("l" * 40, "2024-10-01T12:00:00Z", tree="t_l", msg="tool")
        right = _commit("r" * 40, "2024-01-01T12:00:00Z", tree="t_r", msg="game")
        hist[left["sha"]] = [left]
        hist[right["sha"]] = [right]
        trees = {
            "t_l": [{"type": "blob", "path": "LICENSE", "sha": "lic"}, {"type": "blob", "path": "engine.c", "sha": "s1"}],
            "t_r": [{"type": "blob", "path": "LICENSE", "sha": "lic"}, {"type": "blob", "path": "game.rs", "sha": "s2"}],
        }
        r_lic = run_replay(right, [{"id": 1, "activity_type": "force_push", "ref": "refs/heads/main", "before": left["sha"], "after": right["sha"], "timestamp": "2024-10-10T12:00:00Z"}], trees=trees)
        self.assertEqual(r_lic["contradictions"], [], r_lic)
        self.assertNotEqual(r_lic["verdict"], "CONTRADICTED")

        # 3. Re-delivering an already-observed SHA on later branch_creation must NOT demote CORROBORATED -> UNSUPPORTED (Codex #9)
        r_redel = run_replay(a, [
            {"id": 1, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": "0" * 40, "after": a["sha"], "timestamp": "2024-05-01T12:00:35Z"},
            {"id": 2, "activity_type": "branch_deletion", "ref": "refs/heads/main", "before": a["sha"], "after": "0" * 40, "timestamp": "2025-02-01T12:00:00Z"},
            {"id": 3, "activity_type": "branch_creation", "ref": "refs/heads/main", "before": "0" * 40, "after": a["sha"], "timestamp": "2025-03-01T12:00:00Z"},
        ])
        self.assertEqual(r_redel["verdict"], "CORROBORATED", r_redel)

        # 4. Future-date test literals in test files must NOT fire C13/C14 (Codex #11)
        t2019 = scan.iso_ts("2019-01-05")
        self.assertEqual(scan.check_text_artifact_epochs("tests/test_cve_dates.py", "assert reject_future('CVE-2024-56789', year=2019)", t2019), [])
        self.assertEqual(scan.check_text_artifact_epochs("tests/test_license_year.py", "assert is_future('Copyright (c) 2024', year=2019)", t2019), [])

        # 5. Go proxy must return None (upstream commit time is not an upload clock, Codex #3)
        self.assertIsNone(scan._goproxy_release_ts("golang.org/x/sync", "v0.8.0"))


def _commit(sha, date, tree="t0", msg="c", email="dev@example.com"):
    return {
        "sha": sha,
        "commit": {
            "author": {"name": "Dev", "email": email, "date": date},
            "committer": {"name": "Dev", "email": email, "date": date},
            "tree": {"sha": tree},
            "message": msg,
            "verification": {},
        },
    }


class ForkLogicTests(unittest.TestCase):
    """Offline tests for fork provenance (forks are excluded from every controls/ sample).

    Honest fork: its commits predate the fork date because they are upstream's, so the gap must
    be measured against the UPSTREAM repo, not the fork date (otherwise every fork is UNSUPPORTED).
    Abusive fork: a commit the forker added themselves, dated before the fork existed, must NOT
    inherit upstream's clock, or forking any old repo would be a free backdating license.
    """

    FORK = "forker/proj"
    UP = "upstream/proj"

    def _run(self, own_commits, sampled=True):
        """own_commits: list of commits unique to the fork (returned by the compare call).
        sampled=False keeps them out of the commit sample, like a commit buried mid-history."""
        upstream_hist = [_commit("a" * 40, "2014-02-01T00:00:00Z"), _commit("b" * 40, "2016-02-01T00:00:00Z")]
        sample = upstream_hist + (own_commits if sampled else [])

        def fake_api(path, headers=False, token=None):
            if path == f"/repos/{self.FORK}":
                return {
                    "created_at": "2025-01-01T00:00:00Z",
                    "default_branch": "main",
                    "private": False,
                    "fork": True,
                    "parent": {
                        "full_name": self.UP,
                        "created_at": "2014-01-01T00:00:00Z",
                        "default_branch": "main",
                    },
                }
            if path.startswith(f"/repos/{self.FORK}/commits?per_page=100"):
                return (sample, {"Link": ""}) if headers else sample
            if path == f"/repos/{self.UP}/compare/main...{sample[0]['sha']}":
                return {"ahead_by": len(own_commits), "commits": own_commits, "status": "ahead"}
            if "/compare/" in path:
                return {"status": "ahead"}
            return []

        orig = scan.api
        scan.api = fake_api
        try:
            return scan.scan(self.FORK, check_external=False)
        finally:
            scan.api = orig

    def test_honest_fork_is_anchored_to_upstream(self):
        r = self._run([_commit("c" * 40, "2025-06-01T00:00:00Z")])
        self.assertNotEqual(r["verdict"], "UNSUPPORTED")
        self.assertIn("upstream", r["first_sighting"])
        self.assertTrue(any("goes back to 2014-01-01" in n for n in r["notes"]), r["notes"])

    def test_unsampled_own_predating_commit_still_blocks_upstream_clock(self):
        # The backdated fork-unique commit is outside the head/tail sample but in the compare list.
        r = self._run([_commit("e" * 40, "2015-06-01T00:00:00Z")], sampled=False)
        self.assertNotIn("upstream", r["first_sighting"])
        self.assertTrue(any("unique to this fork yet claims 2015-06-01" in n for n in r["notes"]), r["notes"])

    def test_patch_authored_before_fork_committed_after_keeps_upstream_clock(self):
        # Must not fire (Codex round 3 #8, puzzlet/flask): authored 2 days before the fork, committed after it.
        patch = _commit("f" * 40, "2025-01-03T00:00:00Z")
        patch["commit"]["author"]["date"] = "2024-12-30T00:00:00Z"
        r = self._run([patch])
        self.assertIn("upstream", r["first_sighting"])
        self.assertNotEqual(r["verdict"], "UNSUPPORTED")

    def test_fork_with_own_predating_commit_keeps_upstream_clock_out(self):
        r = self._run([_commit("d" * 40, "2015-06-01T00:00:00Z")])
        self.assertEqual(r["verdict"], "UNSUPPORTED")
        self.assertNotIn("upstream", r["first_sighting"])
        self.assertTrue(any("unique to this fork yet claims 2015-06-01" in n for n in r["notes"]), r["notes"])


def _content(path, body, claim):
    obj = _commit("sha", dt.datetime.fromtimestamp(claim, dt.timezone.utc).isoformat())
    blob = {"path": path, "sha": "file", "type": "blob", "size": len(body)}
    encoded = base64.b64encode(body.encode()).decode()

    def read(url):
        return {"tree": [blob]} if "/trees/" in url else {"content": encoded}

    with patch.object(scan, "api", read):
        return scan.check_content_epochs("org/project", obj, check_external=False)


class CodexRound5Tests(unittest.TestCase):
    """Paired controls from the format, history and evidence-source review."""

    def test_c8_public_writers_and_365_day_boundary(self):
        cases = [
            ("Cargo.lock", "version = 3", "2020-07-31"), ("Cargo.lock", "version = 4", "2023-06-22"),
            ("package-lock.json", '{"lockfileVersion": 2}', "2020-01-01"),
            ("package-lock.json", '{"lockfileVersion": 3}', "2021-10-12"),
            ("pnpm-lock.yaml", "lockfileVersion: '6.0'", "2023-01-09"),
            ("pnpm-lock.yaml", "lockfileVersion: '9.0'", "2024-04-09"),
            ("poetry.lock", '[metadata]\nlock-version = "2.0"', "2022-12-09"),
            ("Cargo.toml", "[package]\nedition = '2018'", "2018-05-10"),
            ("Cargo.toml", "[workspace.package]\nedition = '2021'", "2021-01-09"),
            ("Cargo.toml", "[package]\nedition = '2024'", "2023-10-12"),
            (".github/workflows/ci.yml", "on: push", "2019-07-11"), ("uv.lock", "", "2024-02-15"),
        ]
        for path, body, date in cases:
            with self.subTest(path=path, date=date):
                floor = scan.iso_ts(date)
                self.assertTrue(_content(path, body, floor - 365 * scan.DAY - 1)[0])
                hard, notes = _content(path, body, floor - 365 * scan.DAY)
                self.assertFalse(hard)
                self.assertTrue(any("C8 " in n and date in n for n in notes))
                self.assertEqual(_content(path, body, floor), ([], []))

    def test_cargo_metadata_is_not_an_edition(self):
        early = scan.iso_ts("2017-01-01")
        self.assertTrue(_content("Cargo.toml", '[package]\nedition = "2024"', early)[0])
        self.assertEqual(_content("Cargo.toml", '[package.metadata.catalog]\nedition = "2024"', early), ([], []))

    def test_normalization_preserves_program_and_field_layout(self):
        h = scan._norm_blob_hash
        self.assertEqual(h(b"if a:\n    f()\n"), h(b"if a: \r\n\t\r\n    f()  \r\n"))
        self.assertNotEqual(h(b"if a:\n    f()\n    g()"), h(b"if a:\n    f()\ng()"))
        self.assertNotEqual(h(b"id\t\tvalue"), h(b"id\tvalue"))

    def test_text_evidence_scope_and_clock(self):
        class January(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(2025, 1, 6, tzinfo=dt.timezone.utc)
        with patch.object(scan.dt, "datetime", January):
            early = scan.iso_ts("2017-01-01")
            for path, body, code in [
                ("tests/test_ids.py", "arXiv:2402.18085", "C12"),
                ("fixtures/README.md", "CVE-2024-3094", "C13"),
                ("examples/NOTICE", "Copyright (c) 2021 Author", "C14"),
                ("docs/examples/Dockerfile", "FROM python:3.12", "C15"),
            ]:
                with self.subTest(code=code):
                    hard, notes = _content(path, body, early)
                    self.assertFalse(hard)
                    self.assertTrue(any(n.startswith(code) for n in notes))
            self.assertTrue(_content("paper.md", "arXiv:2402.18085", early)[0])
            self.assertTrue(_content("paper.md", "arXiv:2601.99999 then arXiv:2402.18085", early)[0])
            for path in ("src/citations_test.py", "doc-examples/sample.md", "docs/example.md", "fixture_ids.txt"):
                self.assertFalse(_content(path, "arXiv:2402.18085", early)[0], path)
            self.assertFalse(_content("paper.md", "arXiv:2601.99999", early)[0])
            # Even a recently dated commit is inspected; its future identifier cannot be proof.
            self.assertTrue(_content("tests/ids.py", "arXiv:2601.99999", scan.iso_ts("2025-01-01"))[1])

    def test_python_docker_prereleases(self):
        early = scan.iso_ts("2023-11-01")
        for tag in ("3.13.0a1-bookworm", "3.13.0b2", "3.13.0rc1-slim", "3.13-rc"):
            self.assertFalse(scan.check_text_artifact_epochs("Dockerfile", "FROM python:" + tag, early))
        self.assertTrue(scan.check_text_artifact_epochs("Dockerfile", "FROM python:3.13-alpine", early))

    def test_preservation_in_both_rewrite_paths(self):
        old = _commit("old", "2023-08-18T00:00:00Z", "aug", "Decision log")
        parent = _commit("june", "2023-06-23T00:00:00Z", "before", "Add name via args")
        old["parents"] = [{"sha": "june"}]
        new = _commit("copy", "2023-06-23T00:00:01Z", "after",
                      "Add name  via args\n\nSigned-off-by: Maintainer <m@example.org>")
        ev = {"before": "old", "ref": "refs/heads/main", "activity_type": "force_push",
              "timestamp": "2025-05-01T00:00:00Z"}
        seen = {"old": scan.iso_ts("2023-08-19"), "copy": scan.iso_ts("2025-05-02")}
        def read(path):
            if "/commits?" in path:
                return [old, parent] if "sha=old" in path else [new]
            if "/git/trees/" in path:
                return {"tree": [dict(type="blob", path=p, sha=oid, size=32)
                                 for p, oid in (("a", "1"), ("b", "2"))]}
            return {"_orphan": True}
        with patch.object(scan, "api", read):
            for shifted in (False, True):
                if shifted:
                    new["commit"]["message"] = parent["commit"]["message"]
                    new["commit"]["author"]["date"] = parent["commit"]["author"]["date"]
                    new["commit"]["committer"]["date"] = "2023-04-01T00:00:00Z"
                pair = scan.pair_rewrite("org/r", "old", "copy", ev["ref"], ev["timestamp"], earliest_seen=seen)
                pool, notes = scan.scan_dangling_pool("org/r", [ev], [new], set(), earliest_seen=seen)
                with self.subTest(shifted=shifted):
                    self.assertEqual(bool(pair["blob_back"]), shifted)
                    self.assertFalse(pool)
                    self.assertEqual(any(n.startswith("B3-NORM ") for n in notes), shifted)

        # Duplicate metadata needs topology. Of two candidate replacements, only one has the old parent.
        base_a = _commit("a", "2020-01-01T00:00:00Z")
        base_b = _commit("b", "2020-01-02T00:00:00Z")
        original = _commit("o", "2020-06-01T00:00:00Z")
        original["parents"] = [{"sha": "a"}]
        copies = [_commit(s, "2020-06-01T00:00:00Z") for s in ("na", "nb")]
        for copy, base in zip(copies, (base_a, base_b)):
            copy["parents"] = [{"sha": base["sha"]}]
        self.assertEqual(set(scan._aligned_copies([base_a, base_b, original], [base_a, base_b] + copies)),
                         {"a", "b", "na"})

    def test_deep_reset_ancestry(self):
        old = _commit("head", "2021-04-12T00:00:00Z")
        new = _commit("root", "2021-01-01T00:00:00Z")
        old_page = [old] + [_commit(str(i), old["commit"]["author"]["date"], f"tree{i}") for i in range(99)]
        # An exactly full page can still prove its completeness via parent links.
        for i, row in enumerate(old_page):
            row["parents"] = [{"sha": old_page[i+1]["sha"]}] if i+1 < len(old_page) else []
        def read(path):
            if "/compare/" in path:
                return {"status": status}
            return old_page if "sha=head" in path else [new]
        for status, fire in (("ahead", False), ("unknown", False), ("diverged", True)):
            with self.subTest(status=status), patch.object(scan, "api", read):
                pair = scan.pair_rewrite("org/r", "head", "root", "refs/heads/main", "2025-01-01T00:00:00Z")
                self.assertEqual(bool(pair["back_comm"]), fire)

    def test_same_second_switch(self):
        old = _commit("old", "2020-08-01T00:00:00Z")
        new = _commit("new", "2020-02-01T00:00:00Z")
        event = "2020-09-01T00:00:00Z"
        for old_offset, expected in ((0, "unknown"), (-1, "forward")):
            seen = {"old": scan.ts(event) + old_offset, "new": scan.ts(event)}
            with self.subTest(old_offset=old_offset):
                self.assertEqual(scan._rewrite_direction("old", "new", seen, is_direct_transition=True,
                                                         same_ref_ev_ts=scan.ts(event)), expected)
                with patch.object(scan, "api", lambda p: {"_orphan": True} if "/compare/" in p else
                                  ([old] if "sha=old" in p else [new])):
                    pair = scan.pair_rewrite("org/r", "old", "new", "refs/heads/main", event, earliest_seen=seen)
                self.assertEqual(bool(pair["back_comm"]), expected == "forward")

    def test_graphql_partial_evidence(self):
        c = _commit("a" * 40, "2020-01-01T00:00:00Z")
        c["commit"]["committer"]["name"] = "GitHub"
        c["commit"]["verification"] = {"verified": True}
        def read(path, headers=False, **kwargs):
            if path == "/repos/org/r":
                return {"created_at": "2019-01-01T00:00:00Z", "default_branch": "main"}
            if "/commits?per_page=100" in path:
                return [c], {}
            return ([], {}) if headers else []
        rejected = {"oid": c["sha"], "signature": {"isValid": True, "wasSignedByGitHub": False}}
        for item, errors, verdict in ((None, [{"path": ["repository", "c0"]}], "CORROBORATED"),
                                      (rejected, [], "CONSISTENT, NOT CONFIRMED")):
            body = {"data": {"repository": {"c0": item}}, "errors": errors}
            with self.subTest(errors=errors), patch.object(scan, "api", read), patch.object(scan, "_default_api", read), \
                 patch.object(scan, "TOKEN", "offline"), patch.object(scan.urllib.request, "urlopen",
                 return_value=io.BytesIO(json.dumps(body).encode())):
                result = scan.scan("org/r", check_external=False)
                self.assertEqual(result["verdict"], verdict)
                self.assertEqual(any("GraphQL" in n for n in result["no_data"]), bool(errors))

        # A nested error must affect only its OID in a mixed batch.
        yes, no, missing = ("1" * 40, "2" * 40, "3" * 40)
        body = {"data": {"repository": {
            "c0": {"oid": yes, "signature": {"isValid": True, "wasSignedByGitHub": True}},
            "c1": {"oid": no, "signature": None},
            "c2": {"oid": missing, "signature": None},
        }}, "errors": [{"path": ["repository", "c2", "signature"]}]}
        with patch.object(scan, "TOKEN", "offline"), patch.object(scan.urllib.request, "urlopen",
                return_value=io.BytesIO(json.dumps(body).encode())):
            self.assertEqual(scan._verify_github_signed_graphql("org/r", [yes, no, missing]), ({yes}, {no}, {missing}))

    def test_fork_network_per_sha(self):
        root = _commit("root", "2014-02-12T00:00:00Z")
        middle = _commit("middle", "2019-10-11T00:00:00Z")
        def repo(name, year):
            return dict(full_name=name, default_branch="main", created_at=f"{year}-01-01T00:00:00Z")
        source, parent = repo("source/r", 2011), repo("parent/r", 2019)
        def read(path, headers=False, **kw):
            if path == "/repos/child/r":
                return dict(repo("child/r", 2020), fork=True, parent=parent, source=source)
            if path == "/repos/parent/r":
                return dict(parent, fork=True, parent=source, source=source)
            if "/commits?per_page=100" in path:
                return [middle, root], {}
            if path.startswith("/repos/parent/r/compare/"):
                return {"ahead_by": 0, "commits": [], "status": "identical"}
            if path.startswith("/repos/source/r/compare/"):
                return {"ahead_by": len(unique), "commits": unique, "status": "ahead"}
            return ([], {}) if headers else []
        for unique, unsupported in (([middle], False), ([middle, root], True)):
            with self.subTest(unsupported=unsupported), patch.object(scan, "api", read):
                self.assertEqual(scan.scan("child/r", check_external=False)["verdict"] == "UNSUPPORTED", unsupported)

        # Over 250 unique commits, absence in the compare list is insufficient. Ask about each SHA.
        def truncated(path, headers=False, **kw):
            if path == "/repos/source/r/compare/root...main":
                return {"status": root_status}
            if path == "/repos/source/r/compare/middle...main":
                return {"status": "diverged"}
            if path.startswith("/repos/source/r/compare/"):
                return {"ahead_by": 251, "commits": [], "status": "diverged"}
            return read(path, headers, **kw)
        for root_status, unsupported in (("ahead", False), ("diverged", True)):
            with self.subTest(root_status=root_status), patch.object(scan, "api", truncated):
                self.assertEqual(scan.scan("child/r", check_external=False)["verdict"] == "UNSUPPORTED", unsupported)

    def test_recorded_descendant_bounds(self):
        original = _commit("original", "2020-02-01T00:00:00Z")
        child = _commit("child", "2020-02-12T00:00:00Z", "docs")
        child["parents"] = [{"sha": "original"}]
        latest = _commit("latest", "2020-08-15T00:00:00Z", "other")
        latest["parents"] = [{"sha": "child"}]
        old = _commit("old", "2020-07-01T00:00:00Z")
        ev = dict(before="old", ref="refs/heads/main", activity_type="force_push", timestamp="2020-08-14T00:00:00Z")
        for child_recorded in (False, True):
            seen = {"latest": scan.iso_ts("2020-08-16"), "old": scan.iso_ts("2020-07-02")}
            if child_recorded:
                seen["child"] = scan.iso_ts("2020-02-13")
            with self.subTest(child_recorded=child_recorded), patch.object(scan, "api", return_value=[old]):
                proofs, _ = scan.scan_dangling_pool("org/r", [ev], [latest, child, original], set(), earliest_seen=seen)
                self.assertEqual(any(p.startswith("B3 ") for p in proofs), not child_recorded)

        # An explicitly re-delivered SHA, known earlier through its child, supplies no first-arrival lower bound.
        self.assertEqual(scan._rewrite_direction("old", "original", {"original": 8}, old_tip_sha="tip",
                                                existed_by={"original": 2, "tip": 5},
                                                is_direct_transition=True, same_ref_ev_ts=8), "unknown")

    def test_first_full_swh_visit(self):
        def visit(i, eligible):
            return {"visit": i, "date": f"2020-{(i-1)//28+1:02d}-{(i-1)%28+1:02d}T00:00:00Z",
                    "status": "full" if eligible else "partial", "snapshot": "snapshot" if eligible else None}
        for full in (True, False):
            rows = [visit(i, full and i >= 11) for i in range(40, 0, -1)]
            if not full:
                rows[0].update(status="full", snapshot=None)
                rows[1].update(status="partial", snapshot="partial-snapshot")
            def fetch(url, **kw):
                q = scan.urllib.parse.parse_qs(url.split("?")[1])
                before = int(q.get("last_visit", [41])[0])
                return [v for v in rows if v["visit"] < before][:int(q["per_page"][0])]
            with self.subTest(full=full), patch.object(scan, "_http_json", fetch):
                self.assertEqual(scan.check_swh_anchor("org/r"), scan.iso_ts("2020-01-11") if full else None)


class Round8Tests(unittest.TestCase):
    created = "2010-03-18T00:00:00Z"
    rename = "2024-01-31T00:25:07Z"
    tip = "adca0f181bf7c9fe0b9cd33c67c85fbda51b0d0d"
    merged = "d98da29f3a08008c730c1a50f055d3429cbffdd7"

    def scan_fixture(self, commits, events=(), prs=(), releases=(), tags=None, visits=(), archive=None,
                     created=None, external=False, issues=(), fetch_graph=False):
        by_sha = {c["sha"]: c for c in commits}
        def ancestors(head):
            seen, todo = set(), [head]
            while todo:
                sha = todo.pop()
                if sha in by_sha and sha not in seen:
                    seen.add(sha)
                    todo.extend(p["sha"] for p in by_sha[sha]["parents"])
            return seen

        def api(path, headers=False, **kw):
            route = path.partition("/repos/x/r")[2]
            result = []
            if not route:
                result = dict(created_at=created or self.created, default_branch="main", fork=False, private=False)
            elif route.startswith("/commits?per_page"):
                result = commits
            elif route.startswith("/commits?sha="):
                head = route.split("=")[1].split("&")[0]
                result = [c for c in commits if c["sha"] in ancestors(head)]
            elif route.startswith("/activity?"):
                query = scan.urllib.parse.parse_qs(route.split("?")[1])
                kind = query.get("activity_type", [None])[0]
                ref_q = query.get("ref", [None])[0]
                if kind:
                    result = [e for e in events if e["activity_type"] == kind]
                elif ref_q:
                    result = list(events)
                else:
                    result = list(events[:1])
                if ref_q:
                    target_ref = ref_q if ref_q.startswith("refs/") else "refs/heads/" + ref_q
                    result = [e for e in result if e.get("ref") == target_ref]
            elif route.startswith("/compare/"):
                base, head = route.rsplit("/",1)[1].split("...")
                newer, older = ancestors(head), ancestors(base)
                result = {"status": "ahead" if base in newer else "diverged",
                          "commits": [c for c in reversed(commits) if c["sha"] in newer - older],
                          "total_commits": len(newer - older)}
            elif route.startswith("/pulls?"):
                result = list(prs)
            elif route.startswith("/releases?"):
                result = list(releases)
            elif route.startswith("/issues?"):
                result = list(issues)
            elif route.startswith("/commits/"):
                result = by_sha.get((tags or {}).get(scan.urllib.parse.unquote(route).split("/")[-1]))
            return (result, {}) if headers else result
        def swh(url, **kw):
            if "/visits/" in url:
                return list(visits)
            if "/snapshot/" in url:
                return archive
        with patch.object(scan, "api", api), patch.object(scan, "_http_json", swh), patch.object(
                scan, "_default_api", api if fetch_graph else scan._default_api):
            return scan.scan("x/r", check_external=external)

    def commit(self, sha, date, *parents):
        c = _commit(sha, date)
        c["parents"] = [{"sha": p} for p in parents]
        return c

    def creation(self, sha, when, branch="main"):
        return dict(id=1, activity_type="branch_creation", ref="refs/heads/"+branch,
                    before="0"*40, after=sha, timestamp=when)

    def test_padding_independent(self):
        from claude_probe.arrival_padding_check import run
        for count in (0, 5):
            with self.subTest(count=count):
                self.assertEqual(run(count, "2016-01-01T00:00:00Z")[0], "UNSUPPORTED")

    def test_ordinary_pushes(self):
        commits, events = [], []
        for i in range(65):
            date = (dt.date(2020, 1, 1) + dt.timedelta(days=i)).isoformat() + "T10:00:00Z"
            c = self.commit(f"{i+1:040x}", date, *([commits[0]["sha"]] if commits else []))
            event = self.creation(c["sha"], date)
            if commits:
                event.update(activity_type="push", before=commits[0]["sha"])
            commits.insert(0, c)
            events.append(event)
        r = self.scan_fixture(commits, events[:31])
        self.assertEqual(r["verdict"], "CORROBORATED")
        self.assertFalse(any(n.startswith("B7") for n in r["notes"]))

    def test_stale_commit_outside_rest_pages(self):
        # The first page of pushes and the sampled tip both omit the middle of this range.
        count = 620
        ids = [f"{n+1:040x}" for n in range(count)]
        recent = "2020-01-01T00:00:00Z"
        recent_ts = scan.ts(recent)
        for stale in (True, False):
            graph = {sha: (scan.iso_ts("2018-01-01") if stale and i == 307 else recent_ts,
                           ids[i - 1:i] if i else []) for i, sha in enumerate(ids)}
            commits = [self.commit(ids[i], recent, *graph[ids[i]][1]) for i in reversed(range(count - 100, count))]
            events = [dict(self.creation(ids[i], recent), activity_type="push", before=ids[i - 1])
                      for i in range(1, 31)]
            with self.subTest(stale=stale), patch.object(scan, "_arrival_graph", return_value=graph,
                                                         create=True) as fetch:
                r = self.scan_fixture(commits, events, fetch_graph=True)
                self.assertEqual(r["verdict"], "UNSUPPORTED" if stale else "CONSISTENT, NOT CONFIRMED")
                self.assertEqual(fetch.call_count, 1)

    def test_long_lived_feature(self):
        root = self.commit("1" * 40, "2019-01-01T00:00:00Z")
        feat = self.commit("2" * 40, "2019-05-01T00:00:00Z", root["sha"])
        main = self.commit("3" * 40, "2021-01-01T00:00:00Z", root["sha"])
        merge = self.commit("4" * 40, "2021-01-02T00:00:00Z", main["sha"], feat["sha"])
        e = dict(id=2, activity_type="push", ref="refs/heads/main", before=main["sha"], after=merge["sha"],
                 timestamp="2021-01-02T00:01:00Z")
        # The branch was developed locally. No earlier GitHub push is assumed for its tip.
        r = self.scan_fixture([merge, main, feat, root], [e])
        self.assertEqual(r["verdict"], "CONSISTENT, NOT CONFIRMED")
        self.assertFalse(any(n.startswith("B7") for n in r["notes"]))

    def test_rename_direct_push_after_last_anchor(self):
        # Open item 10 (flipped from UNSUPPORTED to CONSISTENT, NOT CONFIRMED):
        # When the tip pushed directly to the replaced ref (`master`, or non-master like `9.x`)
        # after the last PR/release is recorded in that ref's own `/activity` log on time,
        # the rename to `main` clears B7. Without an old-ref delivery record, it still reads
        # as stale (`UNSUPPORTED`).
        old = self.commit(self.merged, "2016-04-08T06:15:54Z")
        tip = self.commit(self.tip, "2023-10-25T23:15:11Z", self.merged)
        pr = dict(number=34, created_at="2016-03-30T18:43:49Z", merged_at="2016-04-08T06:15:54Z",
                  merge_commit_sha=self.merged)
        # Case 1: direct push to `master` logged on time (2023-10-25) + rename deletion of `master`
        events_with_prior = [
            dict(id=16869783900, activity_type="push", ref="refs/heads/master",
                 before=self.merged, after=self.tip, timestamp="2023-10-25T23:16:00Z"),
            dict(self.creation(self.tip, self.rename), id=16869783960),
            dict(id=16869788608, activity_type="branch_deletion", ref="refs/heads/master",
                 before=self.tip, after="0" * 40, timestamp="2024-01-31T00:25:35Z"),
        ]
        r = self.scan_fixture([tip, old], events_with_prior, [pr], [], tags={}, issues=[{"created_at": pr["created_at"]}])
        self.assertEqual(r["verdict"], "CONSISTENT, NOT CONFIRMED")
        self.assertFalse(any(n.startswith("B7") for n in r["notes"]), r["notes"])

        # Case 2: non-master replaced ref (`9.x`, like drevops/vortex in Astra round 10)
        events_9x = [
            dict(id=16869783901, activity_type="push", ref="refs/heads/9.x",
                 before=self.merged, after=self.tip, timestamp="2023-10-25T23:16:00Z"),
            dict(self.creation(self.tip, self.rename), id=16869783960),
            dict(id=16869788609, activity_type="branch_deletion", ref="refs/heads/9.x",
                 before=self.tip, after="0" * 40, timestamp="2024-01-31T00:25:35Z"),
        ]
        r_9x = self.scan_fixture([tip, old], events_9x, [pr], [], tags={}, issues=[{"created_at": pr["created_at"]}])
        self.assertEqual(r_9x["verdict"], "CONSISTENT, NOT CONFIRMED")
        self.assertFalse(any(n.startswith("B7") for n in r_9x["notes"]), r_9x["notes"])

        # Case 3: no old-ref record at all -> still UNSUPPORTED (cannot excuse without evidence)
        events_no_prior = [dict(self.creation(self.tip, self.rename), id=16869783960)]
        r_no = self.scan_fixture([tip, old], events_no_prior, [pr], [], tags={}, issues=[{"created_at": pr["created_at"]}])
        self.assertEqual(r_no["verdict"], "UNSUPPORTED")
        self.assertTrue(any(n.startswith("B7") and self.tip[:10] in n for n in r_no["notes"]), r_no["notes"])

        # Case 4 (forger): push backdated 2017 history to `master` on rename day and immediately rename
        # to `main` -> old-ref delivery itself is stale -> must stay UNSUPPORTED!
        fake_old = self.commit("9" * 40, "2017-02-01T10:00:00Z", self.merged)
        events_forger = [
            dict(id=16869783950, activity_type="push", ref="refs/heads/master",
                 before=self.merged, after=fake_old["sha"], timestamp="2024-01-31T00:24:00Z"),
            dict(self.creation(fake_old["sha"], self.rename), id=16869783960),
            dict(id=16869788610, activity_type="branch_deletion", ref="refs/heads/master",
                 before=fake_old["sha"], after="0" * 40, timestamp="2024-01-31T00:25:35Z"),
        ]
        r_forger = self.scan_fixture([fake_old, old], events_forger, [pr], [], tags={}, issues=[{"created_at": pr["created_at"]}])
        self.assertEqual(r_forger["verdict"], "UNSUPPORTED")
        self.assertTrue(any(n.startswith("B7") and fake_old["sha"][:10] in n for n in r_forger["notes"]), r_forger["notes"])

        # Case 5 (Round 9 truncation): old ref has >500 pushes before creation (asc read truncated).
        # Push #501 in the unread middle delivers a stale 2020 commit before rename -> unread middle
        # gets NO coverage, so B7 flags it at creation (`UNSUPPORTED`).
        # Honest twin (push #501 delivers a fresh commit within 30d of creation) stays clean.
        r0_t = self.commit("0" * 39 + "1", "2020-01-02T10:00:00Z")
        r0_t["commit"]["committer"]["name"] = "GitHub"
        r0_t["commit"]["verification"] = {"verified": True, "reason": "valid"}
        c_list = [r0_t]
        p_evs = []
        prev_c = r0_t
        base_d = dt.datetime(2023, 4, 1, 10, 0, tzinfo=dt.timezone.utc)
        for i in range(1, 501):
            ds = (base_d + dt.timedelta(hours=3 * i)).strftime("%Y-%m-%dT%H:%M:%SZ")
            ci = self.commit(f"{i+1:040x}", ds, prev_c["sha"])
            c_list.append(ci)
            p_evs.append(dict(id=2000 + i, activity_type="push", ref="refs/heads/master",
                              before=prev_c["sha"], after=ci["sha"], timestamp=ds))
            prev_c = ci
        for stale_mid, want in ((True, "UNSUPPORTED"), (False, "CORROBORATED")):
            mid_date = "2021-05-01T10:00:00Z" if stale_mid else "2026-11-25T10:00:00Z"
            mid_c = self.commit("e" * 40, mid_date, prev_c["sha"])
            all_c = list(reversed(c_list + [mid_c]))
            p_all = p_evs + [dict(id=9000, activity_type="push", ref="refs/heads/master",
                                  before=prev_c["sha"], after=mid_c["sha"], timestamp="2026-11-26T10:00:00Z")]
            cre_t = [self.creation(mid_c["sha"], "2026-12-01T10:00:00Z")]
            del_t = [dict(id=9001, activity_type="branch_deletion", ref="refs/heads/master",
                          before=mid_c["sha"], after="0" * 40, timestamp="2026-12-01T10:00:05Z")]
            graph_t = {c["sha"]: (scan.ts(c["commit"]["committer"]["date"]), [p["sha"] for p in c["parents"]],
                                  scan.ts(c["commit"]["author"]["date"])) for c in all_c}
            def fake_trunc_api(path, headers=False, token=None, _all_c=all_c, _p_all=p_all, _cre=cre_t, _del=del_t):
                res, hdr = [], {"Link": ""}
                if path == "/repos/x/rt":
                    res = dict(created_at="2020-01-01T00:00:00Z", default_branch="main", fork=False, private=False)
                elif path.startswith("/repos/x/rt/commits?per_page=100"):
                    pg = int(path.split("&page=")[1].split("&")[0]) if "&page=" in path else 1
                    res = _all_c[(pg - 1) * 100: pg * 100]
                    last = (len(_all_c) + 99) // 100
                    if pg == 1 and last > 1:
                        hdr = {"Link": f'<https://api.github.com/repos/x/rt/commits?per_page=100&page={last}>; rel="last"'}
                elif "/activity?" in path:
                    q = scan.urllib.parse.parse_qs(path.split("?", 1)[1])
                    at = q.get("activity_type", [None])[0]
                    rq = q.get("ref", [None])[0]
                    direction = q.get("direction", ["desc"])[0]
                    if at == "branch_creation":
                        res = _cre
                    elif at == "branch_deletion":
                        res = _del
                    elif at in (None, "push") and rq in ("master", "refs/heads/master"):
                        off = int(q.get("after", ["0"])[0])
                        rows = sorted(_p_all, key=lambda e: e["timestamp"], reverse=(direction == "desc"))
                        res = rows[off:off + 100]
                        if off + 100 < len(rows):
                            hdr = {"Link": f'<https://api.github.com/repos/x/rt/activity?ref=master&direction={direction}&per_page=100&after={off + 100}>; rel="next"'}
                    elif at is None and rq is None and direction == "asc" and q.get("per_page") == ["1"]:
                        res = [_p_all[0]]
                return (res, hdr) if headers else res
            with self.subTest(stale_mid=stale_mid), patch.object(scan, "api", fake_trunc_api), \
                    patch.object(scan, "_default_api", fake_trunc_api), \
                    patch.object(scan, "_arrival_graph", return_value=graph_t):
                rt = scan.scan("x/rt", check_external=False)
                self.assertEqual(rt["verdict"], want, rt["notes"])

        # Case 6 (Round 11 #2 ref ranking): noisy feature-branch deletions appear first in the
        # `branch_deletion` list within 7 days of creation, pushing the actual replaced ref (`9.x`
        # or `master`) below the 2-ref limit. Ranking exact `before == creation.after` matches
        # first and then by smallest |dt| to creation selects the real replaced ref within the
        # 2-ref limit (zero extra API calls).
        decoy_sha = "7" * 40
        events_noisy_exact = [
            dict(id=16869783900, activity_type="push", ref="refs/heads/9.x",
                 before=self.merged, after=self.tip, timestamp="2023-10-25T23:16:00Z"),
            dict(self.creation(self.tip, self.rename), id=16869783960),
            # 3 noisy feature-branch deletions listed BEFORE `9.x`, all within 7 days of rename
            dict(id=16869788601, activity_type="branch_deletion", ref="refs/heads/feat-a",
                 before=decoy_sha, after="0" * 40, timestamp="2024-01-30T12:00:00Z"),
            dict(id=16869788602, activity_type="branch_deletion", ref="refs/heads/feat-b",
                 before=decoy_sha, after="0" * 40, timestamp="2024-01-30T18:00:00Z"),
            dict(id=16869788603, activity_type="branch_deletion", ref="refs/heads/feat-c",
                 before=decoy_sha, after="0" * 40, timestamp="2024-01-31T00:00:00Z"),
            # Real replaced ref `9.x` appears 4th with exact `before == self.tip`
            dict(id=16869788609, activity_type="branch_deletion", ref="refs/heads/9.x",
                 before=self.tip, after="0" * 40, timestamp="2024-01-31T00:25:35Z"),
        ]
        r_exact = self.scan_fixture([tip, old], events_noisy_exact, [pr], [], tags={}, issues=[{"created_at": pr["created_at"]}])
        self.assertEqual(r_exact["verdict"], "CONSISTENT, NOT CONFIRMED")
        self.assertFalse(any(n.startswith("B7") for n in r_exact["notes"]), r_exact["notes"])

        # Case 6b: tie-breaker by proximity when no deletion has an exact `before == creation.after`
        # (e.g. `master` had one more commit or was deleted 2 seconds after creation while decoys
        # were deleted days earlier, listed first in the response).
        events_noisy_dt = [
            dict(id=16869783900, activity_type="push", ref="refs/heads/master",
                 before=self.merged, after=self.tip, timestamp="2023-10-25T23:16:00Z"),
            dict(self.creation(self.tip, self.rename), id=16869783960),
            dict(id=16869788601, activity_type="branch_deletion", ref="refs/heads/feat-a",
                 before=decoy_sha, after="0" * 40, timestamp="2024-01-27T00:00:00Z"),
            dict(id=16869788602, activity_type="branch_deletion", ref="refs/heads/feat-b",
                 before=decoy_sha, after="0" * 40, timestamp="2024-01-28T00:00:00Z"),
            dict(id=16869788603, activity_type="branch_deletion", ref="refs/heads/feat-c",
                 before=decoy_sha, after="0" * 40, timestamp="2024-01-29T00:00:00Z"),
            dict(id=16869788609, activity_type="branch_deletion", ref="refs/heads/master",
                 before=decoy_sha, after="0" * 40, timestamp="2024-01-31T00:25:33Z"),
        ]
        r_dt = self.scan_fixture([tip, old], events_noisy_dt, [pr], [], tags={}, issues=[{"created_at": pr["created_at"]}])
        self.assertEqual(r_dt["verdict"], "CONSISTENT, NOT CONFIRMED")
        self.assertFalse(any(n.startswith("B7") for n in r_dt["notes"]), r_dt["notes"])

    def test_rename_and_issue_only(self):
        # kazu-yamamoto/dns, /activity id 16869783960 and PR #34, with intermediate commits elided.
        # Supervisor review: the created tip is the PR merge itself, so the whole rename is re-delivered history.
        # (A direct push after the last anchor is covered by test_rename_direct_push_after_last_anchor.)
        old = self.commit("d" * 40, "2016-04-01T06:15:54Z")
        tip = self.commit(self.tip, "2016-04-08T06:15:54Z", "d" * 40)
        merged = self.tip  # the created tip is the PR merge commit
        pr = dict(number=34, created_at="2016-03-30T18:43:49Z", merged_at="2016-04-08T06:15:54Z",
                  merge_commit_sha=merged)
        # Only an immutable release binds its publication time to its tag target (claude_probe/moved_tag_check.py).
        release = dict(published_at="2017-01-01T00:00:00Z", tag_name="v1", draft=False, immutable=True)
        for label, prs, rels, expected in [
            ("merged", [pr], [], False), ("release", [], [release], False),
            ("mutable release", [], [dict(release, immutable=False)], True),
            ("issue only", [], [], True), ("unrelated", [dict(pr, merge_commit_sha="e" * 40)], [], True),
            ("exactly one day", [dict(pr, merged_at="2024-01-30T00:25:07Z")], [], True),
            ("unmerged", [dict(pr, merged_at=None)], [], True),
            ("draft release", [], [dict(release, draft=True)], True),
        ]:
            with self.subTest(label=label):
                events = [dict(self.creation(self.tip, self.rename), id=16869783960)]
                if label == "merged":
                    events.append(dict(id=16869788608, activity_type="branch_deletion", ref="refs/heads/master",
                                       before=self.tip, after="0" * 40, timestamp="2024-01-31T00:25:35Z"))
                r = self.scan_fixture([tip, old], events, prs, rels,
                                      tags={"v1": merged}, issues=[{"created_at": pr["created_at"]}])
                self.assertEqual(r["verdict"], "UNSUPPORTED" if expected else "CONSISTENT, NOT CONFIRMED")

    def test_interrupted_activity_cursor_is_truncated(self):
        # Codex round 9 finding 2 (MionKit/mion replay): a failed later page must not read as complete coverage.
        first = ([{"id": i} for i in range(100)], {"Link": '<https://api.github.com/p2>; rel="next"'})
        with patch.object(scan, "api", lambda path, headers=False, token=None: first if path == "/p1" else (None, {})):
            items, truncated = scan._paginate_activity("/p1")
        self.assertEqual((len(items), truncated), (100, True))
        with patch.object(scan, "api", lambda path, headers=False, token=None: ([{"id": 1}], {"Link": ""})):
            self.assertEqual(scan._paginate_activity("/p1")[1], False)

    def test_honest_signed_repo_with_long_lived_feature_or_cherrypick_caps_corroborated(self):
        # Pinned trade-off (E1/E4 fix): an honest long-lived feature branch or old cherry-pick
        # landed on a web-flow-signed repo drops from CORROBORATED to CONSISTENT, NOT CONFIRMED
        # (never UNSUPPORTED or CONTRADICTED), because a dormant-repo forger produces the same
        # graph/author-date shape (claude_probe/e1_author_committer_split_check.py,
        # claude_probe/e4_dormant_side_branch_check.py).
        root = self.commit("1" * 40, "2019-01-01T00:00:00Z")
        root["commit"]["committer"]["name"] = "GitHub"
        root["commit"]["verification"] = {"verified": True, "reason": "valid"}
        feat = self.commit("2" * 40, "2019-05-01T00:00:00Z", root["sha"])
        main = self.commit("3" * 40, "2021-01-01T00:00:00Z", root["sha"])
        merge = self.commit("4" * 40, "2021-01-02T00:00:00Z", main["sha"], feat["sha"])
        e = dict(id=2, activity_type="push", ref="refs/heads/main", before=main["sha"], after=merge["sha"],
                 timestamp="2021-01-02T00:01:00Z")
        r_feat = self.scan_fixture([merge, main, feat, root], [e], created="2019-01-01T00:00:00Z")
        self.assertEqual(r_feat["verdict"], "CONSISTENT, NOT CONFIRMED")
        self.assertTrue(any("corroboration withheld" in n and feat["sha"][:10] in n for n in r_feat["notes"]), r_feat["notes"])

        # Same trade-off for an honest cherry-pick (old author date, fresh committer date) on a signed repo.
        cp = self.commit("5" * 40, "2021-01-02T00:00:00Z", main["sha"])
        cp["commit"]["author"]["date"] = "2019-05-01T00:00:00Z"
        e_cp = dict(id=3, activity_type="push", ref="refs/heads/main", before=main["sha"], after=cp["sha"],
                    timestamp="2021-01-02T00:01:00Z")
        r_cp = self.scan_fixture([cp, main, root], [e_cp], created="2019-01-01T00:00:00Z")
        self.assertEqual(r_cp["verdict"], "CONSISTENT, NOT CONFIRMED")
        self.assertTrue(any("corroboration withheld" in n and cp["sha"][:10] in n for n in r_cp["notes"]), r_cp["notes"])

        # Round 3 review #1 & #2: an unsigned repo (would NOT have been CORROBORATED anyway) with an
        # excused side-branch commit must NOT emit a false "corroboration withheld" note; and a
        # repo with both repo_gap > 1d and a cap trigger must keep the repo-gap explanation.
        u_root = self.commit("6" * 40, "2019-01-01T00:00:00Z")
        u_feat = self.commit("7" * 40, "2019-05-01T00:00:00Z", u_root["sha"])
        u_main = self.commit("8" * 40, "2021-01-01T00:00:00Z", u_root["sha"])
        u_merge = self.commit("9" * 40, "2021-01-02T00:00:00Z", u_main["sha"], u_feat["sha"])
        e_u = dict(id=4, activity_type="push", ref="refs/heads/main", before=u_main["sha"], after=u_merge["sha"],
                   timestamp="2021-01-02T00:01:00Z")
        r_unsigned = self.scan_fixture([u_merge, u_main, u_feat, u_root], [e_u], created="2019-01-10T00:00:00Z")
        self.assertEqual(r_unsigned["verdict"], "CONSISTENT, NOT CONFIRMED")
        self.assertFalse(any("corroboration withheld" in n for n in r_unsigned["notes"]), r_unsigned["notes"])
        self.assertTrue(any("precedes 2019-01-10" in n for n in r_unsigned["notes"]), r_unsigned["notes"])

    def test_pr_merge_modes_must_not_trigger_c17(self):
        # Round 4 review #1: `pr_merge` and `merge_queue_merge` feed `earliest_seen` / `earliest_present`
        # (and therefore C17). Honest regular, squash, and rebase PR merges whose head commits are dated
        # before the merge must never trigger C17 or CONTRADICTED.
        root = self.commit("1" * 40, "2024-01-01T10:00:00Z")
        root["commit"]["committer"]["name"] = "GitHub"
        root["commit"]["verification"] = {"verified": True, "reason": "valid"}

        # 1. Regular merge commit (web-flow signed at merge time)
        pr_head = self.commit("2" * 40, "2024-01-05T10:00:00Z", root["sha"])
        reg_merge = self.commit("3" * 40, "2024-01-06T12:00:00Z", root["sha"], pr_head["sha"])
        reg_merge["commit"]["committer"]["name"] = "GitHub"
        reg_merge["commit"]["verification"] = {"verified": True, "reason": "valid"}
        ev_reg = dict(id=10, activity_type="pr_merge", ref="refs/heads/main",
                      before=root["sha"], after=reg_merge["sha"], timestamp="2024-01-06T12:00:02Z")

        # 2. Squash merge (author date = PR creation, committer date = merge time, web-flow signed)
        squash = self.commit("4" * 40, "2024-01-07T12:00:00Z", reg_merge["sha"])
        squash["commit"]["author"]["date"] = "2024-01-04T09:00:00Z"
        squash["commit"]["committer"]["name"] = "GitHub"
        squash["commit"]["verification"] = {"verified": True, "reason": "valid"}
        ev_squash = dict(id=11, activity_type="pr_merge", ref="refs/heads/main",
                         before=reg_merge["sha"], after=squash["sha"], timestamp="2024-01-07T12:00:01Z")

        # 3. Rebase merge (preserves older author date, stamps committer date = merge time, unsigned)
        rebase1 = self.commit("5" * 40, "2024-01-08T12:00:00Z", squash["sha"])
        rebase1["commit"]["author"]["date"] = "2024-01-02T08:00:00Z"
        rebase2 = self.commit("6" * 40, "2024-01-08T12:00:00Z", rebase1["sha"])
        rebase2["commit"]["author"]["date"] = "2024-01-03T08:00:00Z"
        ev_rebase = dict(id=12, activity_type="merge_queue_merge", ref="refs/heads/main",
                         before=squash["sha"], after=rebase2["sha"], timestamp="2024-01-08T12:00:02Z")

        r = self.scan_fixture(
            [rebase2, rebase1, squash, reg_merge, pr_head, root],
            [ev_reg, ev_squash, ev_rebase],
            created="2024-01-01T09:00:00Z",
        )
        self.assertEqual(r["contradictions"], [], r["contradictions"])
        self.assertEqual(r["verdict"], "CORROBORATED")

    def test_refused_old_ref_object_and_not_our_ref_retry(self):
        # Round 11 #1:
        # (a) _arrival_graph must drop `not our ref <sha>` objects, retry (bounded), record in
        #     `no_data`, and still return the graph for the remaining valid tips (local git repo,
        #     no network).
        # (b) One unservable/GC'd old-ref tip must never break the required default-branch graph
        #     fetch in _stale_default_arrival (ShipSoft/shipdist regression).
        import subprocess, tempfile
        def git(cwd, *args, env=None, inp=None):
            return subprocess.run(["git", "-C", cwd, *args], capture_output=True, check=True,
                                  env=env, input=inp).stdout.decode().strip()
        def mk_commit(cwd, msg, when, parents):
            env = dict(os.environ, GIT_AUTHOR_DATE=when, GIT_COMMITTER_DATE=when,
                       GIT_AUTHOR_NAME="Dev", GIT_AUTHOR_EMAIL="dev@example.org",
                       GIT_COMMITTER_NAME="Dev", GIT_COMMITTER_EMAIL="dev@example.org")
            tree = git(cwd, "write-tree", env=env)
            args = ["commit-tree", tree] + sum((["-p", p] for p in parents), [])
            return subprocess.run(["git", "-C", cwd, *args], capture_output=True, check=True,
                                  env=env, input=msg).stdout.decode().strip()

        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "src")
            os.makedirs(src)
            git(src, "init", "-q")
            git(src, "config", "uploadpack.allowAnySHA1InWant", "true")
            c1 = mk_commit(src, b"init\n", "2020-01-01T00:00:00Z", [])
            c2 = mk_commit(src, b"work\n", "2020-01-02T00:00:00Z", [c1])
            git(src, "update-ref", "refs/heads/main", c2)
            url = src.replace("\\", "/")
            bogus = "f" * 40
            no_data = []
            env_patch = {
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": f"url.{url}.insteadOf",
                "GIT_CONFIG_VALUE_0": "https://github.com/x/refused.git",
            }
            with patch.dict(os.environ, env_patch), patch.object(scan, "TOKEN", ""):
                g = scan._arrival_graph("x/refused", {c2, bogus}, no_data=no_data)
            self.assertIn(c1, g)
            self.assertIn(c2, g)
            self.assertNotIn(bogus, g)
            self.assertTrue(any("not our ref" in n and bogus[:10] in n for n in no_data), no_data)

        # (b) Separate default-branch vs best-effort old-ref fetch: a refused old-ref tip
        # fails the old-ref fetch without breaking the default-branch graph or dropping B7.
        r0 = self.commit("a" * 40, "2018-01-02T10:00:00Z")
        stale_c = self.commit("b" * 40, "2018-06-01T10:00:00Z", r0["sha"])
        tip_c = self.commit("c" * 40, "2026-12-09T10:00:00Z", stale_c["sha"])
        bogus_old = "d" * 40
        cre = [self.creation(tip_c["sha"], "2026-12-09T10:05:00Z")]
        dels = [dict(id=50, activity_type="branch_deletion", ref="refs/heads/master",
                     before=tip_c["sha"], after="0" * 40, timestamp="2026-12-09T10:05:05Z")]
        # Old ref `master` had an on-time push to `r0` (2018)? Use a 2026-12-08 push whose `after`
        # is `bogus_old` (unservable), so old-ref fetch fails cleanly while default-branch graph stays intact.
        old_push = [dict(id=10, activity_type="push", ref="refs/heads/master",
                         before=r0["sha"], after=bogus_old, timestamp="2026-12-08T10:00:00Z")]
        def_graph = {
            r0["sha"]: (scan.ts(r0["commit"]["committer"]["date"]), [], scan.ts(r0["commit"]["author"]["date"])),
            stale_c["sha"]: (scan.ts(stale_c["commit"]["committer"]["date"]), [r0["sha"]], scan.ts(stale_c["commit"]["author"]["date"])),
            tip_c["sha"]: (scan.ts(tip_c["commit"]["committer"]["date"]), [stale_c["sha"]], scan.ts(tip_c["commit"]["author"]["date"])),
        }
        fetch_calls = []
        def fake_graph(name, tips, no_data=None):
            fetch_calls.append(set(tips))
            # Refuse any fetch that includes the unservable old-ref tip
            if bogus_old in tips:
                return {}
            return def_graph

        def fake_api(path, headers=False, token=None):
            res = []
            if path == "/repos/x/ship":
                res = dict(created_at="2018-01-01T00:00:00Z", default_branch="main", fork=False, private=False)
            elif path.startswith("/repos/x/ship/commits?per_page=100"):
                # Return only newest 1 commit so _arrival_graph MUST be used
                res = [tip_c]
            elif "/activity?" in path:
                q = scan.urllib.parse.parse_qs(path.split("?", 1)[1])
                at = q.get("activity_type", [None])[0]
                rq = q.get("ref", [None])[0]
                if at == "branch_creation":
                    res = cre
                elif at == "branch_deletion":
                    res = dels
                elif rq in ("master", "refs/heads/master"):
                    res = old_push
                elif at is None and rq is None and q.get("per_page") == ["1"]:
                    res = old_push
            return (res, {"Link": ""}) if headers else res

        with patch.object(scan, "api", fake_api), patch.object(scan, "_default_api", fake_api), \
                patch.object(scan, "_arrival_graph", fake_graph):
            r = scan.scan("x/ship", check_external=False)
        self.assertGreaterEqual(len(fetch_calls), 2, fetch_calls)
        self.assertNotIn(bogus_old, fetch_calls[0])
        self.assertEqual(r["verdict"], "UNSUPPORTED")
        self.assertTrue(any(n.startswith("B7") and r0["sha"][:10] in n for n in r["notes"]), r["notes"])
        self.assertFalse(any("graph incomplete" in n for n in r["no_data"]), r["no_data"])
        self.assertTrue(any("prior-ref git fetch unavailable" in n for n in r["no_data"]), r["no_data"])

    def test_force_push_preserved_message_lookup_cap(self):
        # Round 7 review #2: _force_push_preserved must match dates in memory first and enforce
        # MAX_PRESERVED_MSG_LOOKUPS on REST message fetches, falling back to capping CORROBORATED
        # (never UNSUPPORTED/CONTRADICTED) when the cap is exceeded on date-matched commits.
        n_commits = 10
        old_chain, new_chain = [], []
        p_o, p_n = [], []
        for i in range(n_commits):
            d = (dt.datetime(2023, 6, 1, 10, 0, tzinfo=dt.timezone.utc) + dt.timedelta(days=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
            o = self.commit(f"{i+1:040x}", d, *p_o)
            o["commit"]["message"] = f"commit {i}"
            n = self.commit(f"{i+101:040x}", d, *p_n)
            n["commit"]["message"] = f"commit {i}"
            old_chain.append(o); p_o = [o["sha"]]
            new_chain.append(n); p_n = [n["sha"]]
        # Only new tip has a web-flow signature on root? Keep root signed so cap is observable.
        new_chain[0]["commit"]["committer"]["name"] = "GitHub"
        new_chain[0]["commit"]["verification"] = {"verified": True, "reason": "valid"}
        cre = [self.creation(old_chain[0]["sha"], "2023-06-01T10:05:00Z")]
        pushes = [dict(id=10 + i, activity_type="push", ref="refs/heads/main",
                       before=old_chain[i-1]["sha"], after=old_chain[i]["sha"],
                       timestamp=(dt.datetime(2023, 6, 1, 10, 5, tzinfo=dt.timezone.utc) + dt.timedelta(days=i)).strftime("%Y-%m-%dT%H:%M:%SZ"))
                  for i in range(1, n_commits)]
        fp = [dict(id=999, activity_type="force_push", ref="refs/heads/main",
                   before=old_chain[-1]["sha"], after=new_chain[-1]["sha"],
                   timestamp="2026-12-09T10:00:00Z")]
        all_c = list(reversed(new_chain)) + list(reversed(old_chain))
        graph = {c["sha"]: (scan.ts(c["commit"]["committer"]["date"]), [p["sha"] for p in c["parents"]],
                            scan.ts(c["commit"]["author"]["date"])) for c in all_c}
        git_commit_calls = [0]
        by_sha = {c["sha"]: c for c in all_c}
        def fake_api(path, headers=False, token=None):
            res = []
            if path == "/repos/x/cap":
                res = dict(created_at="2023-06-01T09:00:00Z", default_branch="main", fork=False, private=False)
            elif path.startswith("/repos/x/cap/commits?per_page=100"):
                # Return only the newest 1 commit so the other 9 lack messages initially
                res = [new_chain[-1]]
            elif path.startswith("/repos/x/cap/commits?sha="):
                res = []  # force single-commit fallback to exercise hard cap
            elif path.startswith("/repos/x/cap/git/commits/"):
                git_commit_calls[0] += 1
                c = by_sha.get(path.rsplit("/", 1)[1])
                res = c["commit"] if c else None
            elif path.startswith("/repos/x/cap/compare/"):
                res = {"_orphan": True}
            elif "activity_type=force_push" in path:
                res = fp
            elif "activity_type=branch_creation" in path:
                res = cre
            elif "activity_type=push" in path:
                res = pushes
            elif "/activity?direction=asc&per_page=1" in path:
                res = cre
            return (res, {"Link": ""}) if headers else res

        with patch.object(scan, "api", fake_api), patch.object(scan, "_default_api", fake_api), \
                patch.object(scan, "_arrival_graph", return_value=graph), \
                patch.object(scan, "MAX_PRESERVED_MSG_LOOKUPS", 4):
            r = scan.scan("x/cap", check_external=False)
        self.assertLessEqual(git_commit_calls[0], 4)  # bounded strictly by MAX_PRESERVED_MSG_LOOKUPS
        self.assertEqual(r["verdict"], "CONSISTENT, NOT CONFIRMED")
        self.assertTrue(any("reached cap" in n for n in r["no_data"]), r["no_data"])

    def test_archive_identity(self):
        old = self.commit("3" * 40, "2015-01-01T00:00:00Z")
        snapshot = "a" * 40
        v = dict(visit=1, date="2015-01-02T10:00:00Z", status="full", snapshot=snapshot, type="git")
        for label, target, matched in [("import", old["sha"], True), ("name reused", "4" * 40, False)]:
            with self.subTest(label=label):
                snap = dict(id=snapshot, branches={"HEAD":{"target_type":"alias","target":"refs/heads/main"},
                    "refs/heads/main":{"target_type":"revision","target":target}})
                r = self.scan_fixture([old], created="2018-01-01T00:00:00Z", visits=[v], archive=snap, external=True)
                self.assertEqual(r["verdict"], "CONSISTENT, NOT CONFIRMED" if matched else "UNSUPPORTED")
                if matched:
                    self.assertIn("revision", r["first_sighting"])


class LiveRegressionTests(unittest.TestCase):
    """Live GitHub API verification against known-positive specimen, bypass lab repos, and controls."""

    def test_known_positive_audiokyc(self):
        r = scan.scan("cabibbz/audiokyc", check_external=True)
        self.assertEqual(r["verdict"], "CONTRADICTED")
        joined = "\n".join(r["contradictions"])
        self.assertIn("B1 ", joined)
        self.assertIn("C10 ", joined)

    def test_bypass1_branch_swap(self):
        r = scan.scan("cabibbz/backdate-scanner-lab-20261209", check_external=False)
        self.assertEqual(r["verdict"], "CONTRADICTED")
        self.assertTrue(any(c.startswith("B2 ") for c in r["contradictions"]), r["contradictions"])

    def test_bypass2_7_8_author_depth_branch(self):
        r = scan.scan("cabibbz/backdate-lab-b2-author-only", check_external=False)
        self.assertEqual(r["verdict"], "CONTRADICTED")
        joined = "\n".join(r["contradictions"])
        self.assertIn("B1-AUTH ", joined)
        self.assertIn("B1 ", joined)
        self.assertIn("C1 [old_branch]", "\n".join(r["notes"]))

    def test_bypass3_perturb_orphan_blob(self):
        r = scan.scan("cabibbz/backdate-lab-b3-perturb", check_external=False)
        self.assertEqual(r["verdict"], "UNSUPPORTED")
        self.assertTrue(_content_note_only(r, "B1-BLOB"), r)

    def test_bypass4_force_push_flood(self):
        r = scan.scan("cabibbz/backdate-lab-b4-flood", check_external=False)
        self.assertEqual(r["verdict"], "CONTRADICTED")
        self.assertEqual(len(r["contradictions"]), 1, r["contradictions"])
        self.assertIn("B1 main ", r["contradictions"][0])

    def test_bypass5_no_false_corroborated(self):
        r = scan.scan("cabibbz/backdate-lab-b5-anchor-and-tags", check_external=False)
        self.assertNotEqual(r["verdict"], "CORROBORATED")
        self.assertEqual(r["verdict"], "CONSISTENT, NOT CONFIRMED")

    def test_bypass6_middle_blindspot_fixed(self):
        r = scan.scan("cabibbz/backdate-lab-b6-middle-blindspot", check_external=False)
        self.assertEqual(r["verdict"], "CONTRADICTED")
        self.assertEqual(r["commits_sampled"], 211)
        joined = "\n".join(r["contradictions"])
        self.assertIn("C1 ", "\n".join(r["notes"]))
        self.assertIn("C6 ", joined)

    def test_controls_zero_false_positives(self):
        # Known tricky real repos that previously triggered false positives during tuning
        for repo in (
            "Infinity-X-Devices/device_google_caimito",
            "hashicorp/terraform",
            "astral-sh/uv",
            "Aule86/cpp01",
            "mhf-ir/mhf-ir",
        ):
            r = scan.scan(repo, check_external=False)
            self.assertNotEqual(r["verdict"], "CONTRADICTED", f"False positive on {repo}: {r['contradictions']}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--unit-only", action="store_true")
    args, rest = ap.parse_known_args()
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    suite.addTests(loader.loadTestsFromTestCase(Round25Tests))
    suite.addTests(loader.loadTestsFromTestCase(Round24Tests))
    suite.addTests(loader.loadTestsFromTestCase(Round23Tests))
    suite.addTests(loader.loadTestsFromTestCase(Round21Tests))
    suite.addTests(loader.loadTestsFromTestCase(Round20Tests))
    suite.addTests(loader.loadTestsFromTestCase(Round19Tests))
    suite.addTests(loader.loadTestsFromTestCase(Round18Tests))
    suite.addTests(loader.loadTestsFromTestCase(Round17Tests))
    suite.addTests(loader.loadTestsFromTestCase(Round16Tests))
    suite.addTests(loader.loadTestsFromTestCase(Round15Tests))
    suite.addTests(loader.loadTestsFromTestCase(ContentSelectionTests))
    suite.addTests(loader.loadTestsFromTestCase(UnitTests))
    suite.addTests(loader.loadTestsFromTestCase(CodexRound5Tests))
    suite.addTests(loader.loadTestsFromTestCase(Round8Tests))
    suite.addTests(loader.loadTestsFromTestCase(ForkLogicTests))
    suite.addTests(loader.loadTestsFromTestCase(Phase2HardeningTests))
    if not args.unit_only:
        suite.addTests(loader.loadTestsFromTestCase(LiveRegressionTests))
    runner = unittest.TextTestRunner(verbosity=2)
    res = runner.run(suite)
    sys.exit(0 if res.wasSuccessful() else 1)
