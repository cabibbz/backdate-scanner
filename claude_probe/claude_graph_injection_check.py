"""Hermes f5819c2 parses `git rev-list --format=...%B%x1e` by splitting on \x1e and \x1f, which a commit
message (forger-controlled) may contain. A side-branch commit Y, printed after X, carries a forged record for X.
Local repo only, no network. Run from the project root: python -B hermes_probe/claude_graph_injection_check.py (Claude, 2026-12-10)."""
import os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); sys.dont_write_bytecode = True
import scan
def git(cwd, *a, env=None, inp=None):
    return subprocess.run(["git", "-C", cwd, *a], capture_output=True, check=True, env=env, input=inp).stdout.decode().strip()
def commit(cwd, msg, when, parents):
    env = dict(os.environ, GIT_AUTHOR_DATE=when, GIT_COMMITTER_DATE=when, GIT_AUTHOR_NAME="Dev",
               GIT_AUTHOR_EMAIL="dev@example.org", GIT_COMMITTER_NAME="Dev", GIT_COMMITTER_EMAIL="dev@example.org")
    tree = git(cwd, "write-tree", env=env)
    args = ["commit-tree", tree] + sum((["-p", p] for p in parents), [])
    return subprocess.run(["git", "-C", cwd, *args], capture_output=True, check=True, env=env, input=msg).stdout.decode().strip()
with tempfile.TemporaryDirectory() as d:
    src = os.path.join(d, "src"); os.makedirs(src)
    git(src, "init", "-q"); git(src, "config", "uploadpack.allowAnySHA1InWant", "true")
    P = commit(src, b"init\n", "2016-01-01T00:00:00Z", [])
    X = commit(src, b"backdated work\n", "2018-05-01T00:00:00Z", [P])
    fresh = "1796900000"
    payload = b"side work\n\x1e" + f"{fresh}\x1f{fresh}\x1f{X}\x1f{P}\x1fforged".encode() + b"\n"
    Y = commit(src, payload, "2017-06-01T00:00:00Z", [P])
    M = commit(src, b"Merge\n", "2026-12-09T10:00:00Z", [X, Y])
    git(src, "update-ref", "refs/heads/main", M)
    import pathlib
    url = pathlib.Path(src).resolve().as_uri()
    chk = subprocess.run(["git", "ls-remote", url], capture_output=True)
    if chk.returncode != 0:
        # On MSYS/Windows git, file:///C:/... fails while bare C:/... or file://C:/... works.
        url = src.replace("\\", "/")
        chk = subprocess.run(["git", "ls-remote", url], capture_output=True)
    if chk.returncode != 0:
        print("SETUP FAILED: git cannot read the local test repo:", chk.stderr.decode(errors="replace").strip()[:300])
        sys.exit(2)
    os.environ.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0=f"url.{url}.insteadOf", GIT_CONFIG_VALUE_0="https://github.com/x/inj.git")
    scan.TOKEN = ""
    g = scan._arrival_graph("x/inj", {M})
    real = int(git(src, "show", "-s", "--format=%ct", X))
    got = g.get(X, (None,))[0] if g else None
    print("graph entries:", len(g), "| X real committer time:", real, "| X time in parsed graph:", got)
    if not g or got is None:
        print("SETUP FAILED: the local git graph came back empty, so nothing was tested (git missing, or file:// fetch refused)")
        sys.exit(2)
    print("INJECTED: X's date replaced by the forged record" if got == int(fresh) else "not injected")
    sys.exit(0 if got == real else 1)
