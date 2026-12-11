"""Decoy crowding of the content-check file caps (PROOF_RULES open item 3, Hermes E6; Claude, 2026-12-10).
Run from the project root:  python -B claude_probe/decoy_cap_check.py

A fresh 2026 repo whose history claims mid-2021 (after GitHub Actions existed, so no path-birth hit) carries two self-dating files:
  - .github/workflows/ci.yml with `uses: actions/checkout@v4` (C19 action tag, released 2023-09-05; still proof)
  - web/package-lock.json with `lockfileVersion: 3` (C8 format epoch)
Without decoys the action tag is read and the forger is CONTRADICTED. The forger then adds files that sort earlier in
the tree: four empty workflows (`.github/workflows/a0.yml`..`a3.yml`, cap [:4]) and six empty
`000/requirements.txt`-style manifests (cap [:6]). Zero external calls: both rules are offline.
Exits 0 when the decoyed forger is still CONTRADICTED and the honest twin (same files, dates 2026) is not.
Round 23 (2026-12-11): C19 runner labels became notes, so the evidence is now an action version tag, which stays proof.
"""
import base64, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scan

def mk(sha, date, parents=(), tree="t"):
    return {"sha": sha, "parents": [{"sha": p} for p in parents], "html_url": "",
            "commit": {"author": {"date": date, "name": "Dev", "email": "dev@example.org"},
                       "committer": {"date": date, "name": "Dev", "email": "dev@example.org"},
                       "message": "work", "tree": {"sha": tree},
                       "verification": {"verified": False, "reason": "unsigned"}}}

WF = b"on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo hi\n"
LOCK = json.dumps({"name": "web", "lockfileVersion": 3, "requires": True, "packages": {}}).encode()

def run(decoys, date):
    files = {".github/workflows/ci.yml": WF, "web/package-lock.json": LOCK, "README.md": b"# app\n"}
    if decoys:
        for i in range(4):
            files[f".github/workflows/a{i}.yml"] = b"on: push\njobs: {}\n"
        for i in range(6):
            files[f"00{i}/requirements.txt"] = b"\n"
    entries, blobs = [], {}
    for path in sorted(files):
        bsha = f"{abs(hash(path)) % (16**40):040x}"
        blobs[bsha] = files[path]
        entries.append({"type": "blob", "path": path, "sha": bsha, "size": len(files[path])})
    c = mk("c" * 40, date, tree="t1")
    def fake(path, headers=False, token=None):
        res = []
        if path == "/repos/x/d":
            res = {"created_at": "2026-12-01T00:00:00Z", "default_branch": "main", "private": False, "fork": False, "id": 1}
        elif path.startswith("/repos/x/d/commits"):
            res = [c]
        elif path.startswith("/repos/x/d/git/commits/"):
            res = c["commit"]
        elif path.startswith("/repos/x/d/git/trees/"):
            res = {"tree": entries}
        elif path.startswith("/repos/x/d/git/blobs/"):
            raw = blobs.get(path.rsplit("/", 1)[1])
            res = {"content": base64.b64encode(raw).decode()} if raw is not None else {}
        return (res, {"Link": ""}) if headers else res
    o = scan.api, scan._default_api
    try:
        scan.api = scan._default_api = fake
        return scan.scan("x/d", check_external=False)
    finally:
        scan.api, scan._default_api = o

base = run(False, "2021-06-01T10:00:00Z")
forger = run(True, "2021-06-01T10:00:00Z")
honest = run(True, "2026-11-20T10:00:00Z")
print("forger without decoys:", base["verdict"], [x[:60] for x in base["contradictions"]][:2])
print("forger with decoys:   ", forger["verdict"], [x[:60] for x in forger["contradictions"]][:2])
print("honest twin (2026):   ", honest["verdict"])
if base["verdict"] != "CONTRADICTED":
    print("SETUP FAILURE: without decoys the action tag is not proved, so the probe tests nothing"); sys.exit(2)
ok = forger["verdict"] == "CONTRADICTED" and honest["verdict"] != "CONTRADICTED"
sys.exit(0 if ok else 1)
