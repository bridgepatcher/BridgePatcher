#!/usr/bin/env python3
"""
Keep PatcherSupportPkg and the root patch sets in line with Dortania.

Two things move together upstream: the PatcherSupportPkg release the app downloads
(patcher_support_pkg_version in constants.py) and the patch sets that say which files
of it go where (sys_patch/patchsets). This script brings both over:

1. Patch sets: every commit on dortania/OpenCore-Legacy-Patcher's default branch that
   changes opencore_legacy_patcher/sys_patch/patchsets or patcher_support_pkg_version
   and isn't in BridgePatcher yet is ported, oldest first, one commit per upstream
   commit (AGENTS.md section 8):
     - author and author date are the upstream commit's, the committer is whoever
       runs the script (github-actions[bot] in CI)
     - the message is upstream's, plus "Ported from dortania/OpenCore-Legacy-Patcher@<sha>"
     - only the patch set part of the commit is ported, with the paths moved to the
       bridgepatcher package. Other files the commit changes are reported, not ported.
     - a PatcherSupportPkg version bump in the commit is applied to constants.py, and
       the SHA256 of the new Universal-Binaries.dmg is pinned in
       datasets/patcher_support_pkg_data.py
   "Not in BridgePatcher yet" means: newer than the last upstream commit in that list
   that our history names in a "Ported from" line. Older upstream commits that were
   never ported were skipped on purpose and stay skipped.
   A commit whose patch doesn't apply cleanly (BridgePatcher changed the same lines),
   or whose result fails the branding check or doesn't compile, stops the port: it and
   everything after it are left for a maintainer, since later commits often build on it.
   A commit that is already in BridgePatcher (its patch applies in reverse) is skipped.

2. PatcherSupportPkg: if the repository in url_patcher_support_pkg has a newer release
   than the version after step 1 (Dortania published it, but the patch sets don't use
   it yet), constants.py is moved to it in a separate commit by the runner of the
   script, together with the patch set changes the release itself calls for: payloads
   moved to a new source folder are followed, removed or renamed ones stop the update,
   new ones no patch set uses are listed for a maintainer. See "PatcherSupportPkg releases the patch sets don't
   use yet" below. This needs --references-python; without it the release is only
   reported.

A checksum is only pinned after Universal-Binaries.dmg was downloaded and its SHA256
matched the digest GitHub publishes for the release asset (and its size the asset's
size). Nothing downloaded is stored or opened.

The commits are made in the checkout (ROOT_DIR, or the one this script is in), which
has to be clean. Nothing is pushed.

  update_patcher_support_pkg.py                 port and commit
  update_patcher_support_pkg.py --check         only report, exit 1 if something is pending
  update_patcher_support_pkg.py --summary F     also write a Markdown summary to F
  update_patcher_support_pkg.py --upstream DIR  use this clone of Dortania's repository
                                                instead of a fresh blobless one
  update_patcher_support_pkg.py --references-python .bridgepatcher-venv/bin/python
                                                check and follow a release Dortania's
                                                patch sets don't use yet (macOS)

Set GITHUB_TOKEN (read-only is enough) to raise GitHub's API rate limit.
Only the Python standard library and /usr/bin/git are used.
"""
import argparse
import ast
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tokenize
import urllib.request
from pathlib import Path

# Run with python3 -I, which leaves this folder off sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from user_agent import user_agent

ROOT = Path(os.environ.get("ROOT_DIR") or Path(__file__).resolve().parents[2]).resolve()

GIT = "/usr/bin/git"
REQUEST_TIMEOUT = 60
DOWNLOAD_CHUNK = 1024 * 1024

UPSTREAM_REPO = "dortania/OpenCore-Legacy-Patcher"
UPSTREAM_URL = f"https://github.com/{UPSTREAM_REPO}.git"
UPSTREAM_PACKAGE = "opencore_legacy_patcher"
OUR_PACKAGE = "bridgepatcher"
PATCHSET_DIR = "sys_patch/patchsets"
UPSTREAM_PATCHSETS = f"{UPSTREAM_PACKAGE}/{PATCHSET_DIR}/"
UPSTREAM_CONSTANTS = f"{UPSTREAM_PACKAGE}/constants.py"
CONSTANTS_FILE = f"{OUR_PACKAGE}/constants.py"
CHECKSUM_FILE = f"{OUR_PACKAGE}/datasets/patcher_support_pkg_data.py"
BRANDING_CHECK = ".github/scripts/branding_check.py"
ASSET = "Universal-Binaries.dmg"

# How far back to look for the last ported upstream commit
MAX_UPSTREAM_COMMITS = 400

PATCHSET_PATH = f"{OUR_PACKAGE}/{PATCHSET_DIR}"
REFERENCES_SCRIPT = ".github/scripts/patchset_references.py"
PSP_BINARIES = "Universal-Binaries"
# PatcherSupportPkg's ci.py deletes these folders before it builds the DMG
PSP_CI_SCRIPT = "ci.py"
PSP_CI_UNUSED = "UNUSED"
# What counts as one payload when new, unused files are listed
BUNDLE_SUFFIXES = (".app", ".appex", ".bundle", ".dext", ".driver", ".framework", ".kext", ".plugin", ".xpc")
MAX_LISTED = 30

PORTED_RE = re.compile(rf"^Ported from {re.escape(UPSTREAM_REPO)}@([0-9a-f]{{40}})\s*$", re.MULTILINE | re.IGNORECASE)
PSP_VERSION_RE = re.compile(r'(patcher_support_pkg_version\s*:\s*str\s*=\s*")([^"]+)(")')
PSP_URL_RE = re.compile(r'url_patcher_support_pkg\s*:\s*str\s*=\s*"https://github\.com/([^/"]+)/([^/"]+)/releases/download/?"')
PSP_DIFF_RE = re.compile(r'^\+.*patcher_support_pkg_version\s*:\s*str\s*=\s*"([^"]+)"', re.MULTILINE)
CHECKSUM_TABLE_RE = re.compile(r"(UNIVERSAL_BINARIES_SHA256 = \{\n)(.*?)(^\})", re.MULTILINE | re.DOTALL)
VERSION_RE = re.compile(r"^\d+(\.\d+)*$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TRAILER_RE = re.compile(r"^(Co-authored-by|Signed-off-by):", re.IGNORECASE)
# Header lines of a git diff that carry a path
PATH_HEADER_RE = re.compile(r"^(diff --git |--- |\+\+\+ |rename from |rename to |copy from |copy to )")


class UpdateError(Exception):
    pass


class Stop(UpdateError):
    # A commit that needs a maintainer: it and everything after it is left alone
    pass


class AdaptError(UpdateError):
    # A PatcherSupportPkg release the patch sets can't be moved to automatically
    pass


def git(args: list, cwd: Path, env: dict | None = None, stdin: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(
        [GIT, "-c", "core.hooksPath=/dev/null", *args],
        cwd=cwd, input=stdin, capture_output=True, text=True, check=False,
        env={**os.environ, **(env or {})},
    )
    if check and result.returncode != 0:
        raise UpdateError(f"git {' '.join(args[:2])} failed: {result.stderr.strip()}")
    return result


def github_api(path: str):
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": user_agent()}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"https://api.github.com/{path}", headers=headers)
    with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as r:
        return json.load(r)


def version_tuple(version: str) -> tuple:
    if not VERSION_RE.match(version):
        raise UpdateError(f"Unexpected PatcherSupportPkg version '{version}'")
    return tuple(int(part) for part in version.split("."))


# ---------- Our side ----------

def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def write(path: str, text: str) -> None:
    (ROOT / path).write_text(text, encoding="utf-8")


def current_psp_version() -> str:
    match = PSP_VERSION_RE.search(read(CONSTANTS_FILE))
    if match is None:
        raise UpdateError(f"No patcher_support_pkg_version in {CONSTANTS_FILE}")
    return match.group(2)


def psp_repo() -> str:
    match = PSP_URL_RE.search(read(CONSTANTS_FILE))
    if match is None:
        raise UpdateError(f"url_patcher_support_pkg in {CONSTANTS_FILE} isn't a GitHub releases URL")
    return f"{match.group(1)}/{match.group(2)}"


def ported_commits() -> set:
    log = git(["log", "--format=%B"], ROOT).stdout
    return {sha.lower() for sha in PORTED_RE.findall(log)}


def set_psp_version(version: str, repo: str) -> str:
    """Moves constants.py to `version` and pins its checksum, returns a line for the commit message"""
    sha256, size = verified_checksum(repo, version)

    constants = read(CONSTANTS_FILE)
    write(CONSTANTS_FILE, PSP_VERSION_RE.sub(lambda m: f"{m.group(1)}{version}{m.group(3)}", constants, count=1))

    checksums = read(CHECKSUM_FILE)
    if CHECKSUM_TABLE_RE.search(checksums) is None:
        raise UpdateError(f"No UNIVERSAL_BINARIES_SHA256 table in {CHECKSUM_FILE}")
    entry = f'    # {repo} {version} ({size} bytes), bundled with the app\n    "{version}": "{sha256}",\n'
    write(CHECKSUM_FILE, CHECKSUM_TABLE_RE.sub(lambda m: f"{m.group(1)}{entry}{m.group(3)}", checksums, count=1))

    return (f"Pins the SHA256 of the {version} {ASSET} ({size} bytes), computed from\n"
            f"the release asset downloaded from GitHub and matching GitHub's digest.")


def verified_checksum(repo: str, version: str) -> tuple:
    """SHA256 and size of the release's Universal-Binaries.dmg, downloaded and checked against GitHub's digest"""
    release = github_api(f"repos/{repo}/releases/tags/{version}")
    asset = next((a for a in release.get("assets", []) if a.get("name") == ASSET), None)
    if asset is None:
        raise UpdateError(f"Release {version} of {repo} has no {ASSET}")

    algorithm, _, digest = (asset.get("digest") or "").partition(":")
    digest = digest.lower()
    if algorithm != "sha256" or not SHA256_RE.match(digest):
        raise UpdateError(f"GitHub publishes no SHA256 digest for {ASSET} of {repo} {version}")
    url = asset.get("browser_download_url") or ""
    if not url.startswith(f"https://github.com/{repo}/releases/download/"):
        raise UpdateError(f"Unexpected download URL for {ASSET} of {repo} {version}: {url}")

    hasher = hashlib.sha256()
    size = 0
    req = urllib.request.Request(url, headers={"User-Agent": user_agent()})
    with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as r:
        while chunk := r.read(DOWNLOAD_CHUNK):
            hasher.update(chunk)
            size += len(chunk)
    if hasher.hexdigest() != digest or size != asset.get("size"):
        raise UpdateError(f"{ASSET} of {repo} {version} doesn't match the digest/size GitHub publishes for it")
    return digest, size


def staged_files() -> list:
    return [f for f in git(["diff", "--cached", "--name-only", "--no-renames", "--diff-filter=d"], ROOT).stdout.splitlines() if f]


def check_result() -> None:
    """Branding check and a compile check of what's staged; raises Stop and resets if either fails"""
    try:
        for path in staged_files():
            if path.endswith(".py"):
                # Only compiled, never run
                try:
                    compile(read(path), path, "exec")
                except (SyntaxError, ValueError) as error:
                    raise Stop(f"the ported {path} doesn't compile: {error}")
        branding = subprocess.run(
            [sys.executable, "-I", str(ROOT / BRANDING_CHECK), "--changed-since", "HEAD"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        if branding.returncode != 0:
            findings = [line.removeprefix("ERROR ") for line in branding.stdout.splitlines() if line.startswith(f"ERROR {OUR_PACKAGE}/")]
            raise Stop("the branding check fails on the ported code (upstream names): " + "; ".join(findings[:5] or ["see the log"]))
    except Stop:
        reset()
        raise


def reset() -> None:
    git(["reset", "-q", "--hard", "HEAD"], ROOT)


def commit(message: str, author: dict | None = None) -> str:
    args = ["commit", "-q", "-F", "-"]
    env = {}
    if author:
        args.append(f"--author={author['name']} <{author['email']}>")
        env["GIT_AUTHOR_DATE"] = author["date"]
    git(args, ROOT, env=env, stdin=message)
    return git(["rev-parse", "--short", "HEAD"], ROOT).stdout.strip()


# ---------- Dortania's side ----------

def clone_upstream(target: Path) -> Path:
    # Blobless: commits and trees now, file contents only for the diffs we look at
    git(["clone", "-q", "--filter=blob:none", "--no-checkout", UPSTREAM_URL, str(target)], ROOT)
    return target


def upstream_commit(up: Path, sha: str) -> dict:
    fields = git(["log", "-1", "--format=%an%x00%ae%x00%aI%x00%B", sha], up).stdout.split("\x00", 3)
    files = [f for f in git(["show", "--format=", "--name-only", "--no-renames", sha], up).stdout.splitlines() if f]
    psp = None
    if UPSTREAM_CONSTANTS in files:
        match = PSP_DIFF_RE.search(git(["show", "--format=", "-U0", sha, "--", UPSTREAM_CONSTANTS], up).stdout)
        psp = match.group(1) if match else None
    return {
        "sha": sha, "name": fields[0], "email": fields[1], "date": fields[2], "message": fields[3].strip(),
        "files": files, "patchset_files": [f for f in files if f.startswith(UPSTREAM_PATCHSETS)], "psp": psp,
    }


def pending_commits(up: Path, ported: set) -> tuple:
    """Upstream commits to port (oldest first) and the last one already ported"""
    candidates = git(
        ["rev-list", "--topo-order", "--no-merges", f"--max-count={MAX_UPSTREAM_COMMITS}", "HEAD",
         "--", UPSTREAM_PATCHSETS, UPSTREAM_CONSTANTS],
        up,
    ).stdout.split()
    pending = []
    for sha in candidates:
        if sha in ported:
            return list(reversed(pending)), sha
        pending.append(sha)
    raise UpdateError(
        f"None of the last {len(candidates)} upstream commits that touch the patch sets or constants.py "
        f"is named in a 'Ported from {UPSTREAM_REPO}@<sha>' line, so there's no starting point. "
        "Port the latest one by hand first."
    )


def patchset_patch(up: Path, sha: str) -> str:
    """The commit's patch set changes, with the paths moved to our package"""
    diff = git(["diff", "--binary", "--no-renames", f"{sha}^", sha, "--", UPSTREAM_PATCHSETS], up).stdout
    lines = []
    for line in diff.splitlines(keepends=True):
        if PATH_HEADER_RE.match(line):
            line = line.replace(f"a/{UPSTREAM_PACKAGE}/", f"a/{OUR_PACKAGE}/").replace(f"b/{UPSTREAM_PACKAGE}/", f"b/{OUR_PACKAGE}/")
        lines.append(line)
    return "".join(lines)


def ported_message(info: dict, extra: list) -> str:
    body = info["message"].splitlines()
    trailers = [line for line in body if TRAILER_RE.match(line)]
    body = [line for line in body if not TRAILER_RE.match(line)]
    parts = ["\n".join(body).strip(), *extra, "Ported automatically by the update-patcher-support-pkg workflow."]
    parts.append("\n".join([f"Ported from {UPSTREAM_REPO}@{info['sha']}", *trailers]))
    return "\n\n".join(parts) + "\n"


# ---------- PatcherSupportPkg releases the patch sets don't use yet ----------
#
# When Dortania publishes a PatcherSupportPkg release before its patch sets use it,
# the patch sets are moved to it here, but only as far as the release itself says:
#
#   - Files changed in place, and files added inside a payload a patch set already
#     installs (a framework, kext, bundle, ...), need nothing: the patch sets install
#     the whole payload.
#   - A payload whose source folder was replaced by a new one (13.7.2-24/usr/libexec/
#     airportd now in 13.7.3-24, binaries possibly updated) is followed by rewriting
#     the source folder string in the patch sets that names it.
#   - A payload the patch sets use that is gone, renamed (its name is also the name
#     it's installed under, so following it would change what lands on the system
#     volume), or moved in a way one string rename can't express, stops the update:
#     the patch sets need a maintainer.
#   - New payloads no patch set uses are listed, not added: which Macs and macOS
#     versions need them, and how they're installed, isn't in the files.
#
# What the patch sets use is read with patchset_references.py, which runs the same
# path walk as --validate with BridgePatcher's own Python (so on macOS), on stand-ins
# of the release made from PatcherSupportPkg's git tree. A rewrite is only kept if
# the patch sets then use exactly the moved paths and nothing else changed, for every
# macOS version --validate covers. The PR's --validate run on the real DMG is the
# final check.

def psp_clone(repo: str, target: Path) -> Path:
    # Blobs over 1 KiB (the binaries) are left out, symlinks and ci.py come along
    git(["clone", "-q", "--filter=blob:limit=1k", "--no-checkout", f"https://github.com/{repo}.git", str(target)], ROOT)
    return target


def psp_unused(psp: Path, tag: str) -> list:
    """The UNUSED list of PatcherSupportPkg's ci.py at `tag`, read without running it"""
    result = git(["show", f"{tag}:{PSP_CI_SCRIPT}"], psp, check=False)
    if result.returncode != 0:
        return []
    for node in ast.parse(result.stdout).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == PSP_CI_UNUSED for t in node.targets):
            value = ast.literal_eval(node.value)
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise AdaptError(f"{PSP_CI_UNUSED} in PatcherSupportPkg {tag}'s {PSP_CI_SCRIPT} isn't a list of paths")
            return value
    raise AdaptError(f"PatcherSupportPkg {tag}'s {PSP_CI_SCRIPT} has no {PSP_CI_UNUSED} list")


class PspTree:
    """Universal-Binaries of a PatcherSupportPkg tag, as the DMG has it"""

    def __init__(self, psp: Path, tag: str) -> None:
        if git(["rev-parse", "-q", "--verify", f"refs/tags/{tag}^{{commit}}"], psp, check=False).returncode != 0:
            raise AdaptError(f"PatcherSupportPkg has no tag {tag}")
        self.psp, self.tag = psp, tag
        unused = psp_unused(psp, tag)
        listing = git(["ls-tree", "-r", "-z", "--full-tree", tag, "--", PSP_BINARIES], psp).stdout
        self.entries = {}
        for entry in filter(None, listing.split("\0")):
            meta, path = entry.split("\t", 1)
            mode, kind, oid = meta.split()
            path = path[len(PSP_BINARIES) + 1:]
            parts = path.split("/")
            if kind != "blob" or ".." in parts or not path or path.startswith("/"):
                continue
            if any(path == u or path.startswith(u.rstrip("/") + "/") for u in unused):
                continue
            self.entries[path] = (mode, oid)
        self.folders = {"/".join(p.split("/")[:i]) for p in self.entries for i in range(1, p.count("/") + 1)}

    def has(self, path: str) -> bool:
        return path in self.entries or path in self.folders

    def under(self, path: str) -> dict:
        return {p: e for p, e in self.entries.items() if p == path or p.startswith(path + "/")}

    def materialize(self, target: Path) -> Path:
        """Empty files and the real symlinks, in target/Universal-Binaries"""
        root = target / PSP_BINARIES
        root.mkdir(parents=True)
        links = {p: oid for p, (mode, oid) in self.entries.items() if mode == "120000"}
        targets = {}
        if links:
            batch = git(["cat-file", "--batch"], self.psp, stdin="".join(f"{oid}\n" for oid in links.values())).stdout
            stream = io.StringIO(batch)
            for oid in links.values():
                header = stream.readline().split()
                content = stream.read(int(header[2]))
                stream.readline()
                targets[oid] = content
        for path, (mode, oid) in self.entries.items():
            dest = root / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            if mode == "120000":
                link = targets[oid]
                resolved = os.path.normpath(os.path.join(os.path.dirname(path), link))
                # Only links that stay inside the release, so nothing on the host is looked at
                if os.path.isabs(link) or resolved == ".." or resolved.startswith("../"):
                    continue
                dest.symlink_to(link)
            else:
                dest.touch()
        return target


def patchset_references(python: str, tree: Path, workdir: Path) -> dict:
    run = len(list(workdir.glob("references-*.json")))
    out = workdir / f"references-{run}.json"
    env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_TOKEN", "GH_TOKEN")}
    # A fresh bytecode cache each time: a rewritten patch set that is put back has the
    # same size and maybe the same mtime, and Python would load the stale bytecode
    env["PYTHONPYCACHEPREFIX"] = str(workdir / f"pycache-{run}")
    result = subprocess.run(
        [python, "-I", str(ROOT / REFERENCES_SCRIPT), "--payloads", str(tree), "--json", str(out)],
        cwd=ROOT, env=env, capture_output=True, text=True, check=False,
    )
    if result.returncode != 0 or not out.exists():
        tail = (result.stderr or result.stdout).strip().splitlines()[-3:]
        raise AdaptError(f"{REFERENCES_SCRIPT} failed: {' / '.join(tail)}")
    return json.loads(out.read_text(encoding="utf-8"))


def moved_to(old: PspTree, new: PspTree, path: str) -> str | None:
    """
    The new source folder of a payload the patch sets use, if there is exactly one:
    a source folder new in this release, of the same variant, with the payload at
    the same install path (13.7.2-24/usr/libexec/airportd -> 13.7.3-24/usr/libexec/airportd).
    The binaries in it may be new. Only the source folder can move: the rest of the
    path is where the payload is installed, so a renamed file is never followed.
    """
    source, _, rest = path.partition("/")
    variant = source.partition("-")[2]
    new_sources = {p.split("/", 1)[0] for p in new.entries} - {p.split("/", 1)[0] for p in old.entries}
    same_place = [s for s in new_sources if s.partition("-")[2] == variant and new.has(f"{s}/{rest}")]
    return f"{same_place[0]}/{rest}" if len(same_place) == 1 else None


def rewrite_rules(moves: dict) -> list:
    """Rename rules for the source folder strings in the patch sets, broadest first"""
    sources = {}
    for old, new in moves.items():
        old_source, new_source = old.split("/", 1)[0], new.split("/", 1)[0]
        if sources.get(old_source, new_source) != new_source:
            raise AdaptError(f"source folder `{old_source}` moved to more than one new folder")
        sources[old_source] = new_source

    # Source folders are named <version>[-<variant>] and the patch sets often build
    # them as f"<version>-{...}": try renaming the version part first
    bases = {}
    for old, new in sources.items():
        (old_base, _, old_variant), (new_base, _, new_variant) = old.partition("-"), new.partition("-")
        if old_variant != new_variant or bases.get(old_base, new_base) != new_base:
            bases = None
            break
        bases[old_base] = new_base

    rules = []
    if bases:
        rules.append(("prefix", bases))
    rules.append(("exact", sources))
    return rules


def rename_in_patch_sets(rule: tuple) -> list:
    """Applies a rule to the string literals of the patch sets, returns the changed files"""
    kind, sources = rule

    def rename(text: str, f_string: bool) -> str:
        if kind == "prefix":
            for old, new in sources.items():
                if re.match(rf"{re.escape(old)}(?![0-9A-Za-z.])", text):
                    return new + text[len(old):]
        elif not f_string and text in sources:
            return sources[text]
        return text

    changed = []
    for path in sorted((ROOT / PATCHSET_PATH).rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        lines = source.splitlines(keepends=True)
        edits = []
        previous = None
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            if token.type == tokenize.STRING:
                prefix = re.match(r"[A-Za-z]*", token.string).group(0)
                quote = token.string[len(prefix):len(prefix) + 3]
                quote = quote if quote in ('"""', "\'\'\'") else quote[0]
                inner = token.string[len(prefix) + len(quote):-len(quote)]
                if prefix.lower() in ("", "u") and "\\" not in inner:
                    new = rename(inner, f_string=False)
                    if new != inner:
                        edits.append((token.start, token.end, f"{prefix}{quote}{new}{quote}"))
            elif token.type == getattr(tokenize, "FSTRING_MIDDLE", None) and previous == tokenize.FSTRING_START:
                # Only the start of an f-string, before its first {...}
                if "{" not in token.string and "}" not in token.string and "\\" not in token.string:
                    new = rename(token.string, f_string=True)
                    if new != token.string:
                        edits.append((token.start, token.end, new))
            previous = token.type
        if not edits:
            continue
        for (start_row, start_col), (end_row, end_col), text in reversed(edits):
            if start_row != end_row:
                continue
            line = lines[start_row - 1]
            lines[start_row - 1] = line[:start_col] + text + line[end_col:]
        path.write_text("".join(lines), encoding="utf-8")
        changed.append(str(path.relative_to(ROOT)))
    return changed


def payload_name(path: str) -> str:
    """The payload a file belongs to: its bundle, or the file itself"""
    parts = path.split("/")
    for i, part in enumerate(parts[1:], start=1):
        if part.endswith(BUNDLE_SUFFIXES):
            return "/".join(parts[:i + 1])
    return path


def adapt_patch_sets(repo: str, old_version: str, new_version: str, python: str) -> dict:
    """
    Moves the patch sets from PatcherSupportPkg old_version to new_version as far as
    the release allows (see above). Leaves the rewritten patch set files in the
    checkout, unstaged. Raises AdaptError if a maintainer is needed.
    """
    workdir = Path(tempfile.mkdtemp(prefix="psp-adapt-"))
    try:
        psp = psp_clone(repo, workdir / "psp")
        old, new = PspTree(psp, old_version), PspTree(psp, new_version)

        before = patchset_references(python, old.materialize(workdir / "old"), workdir)
        if before["missing"]:
            raise AdaptError(f"the patch sets already use files that aren't in PatcherSupportPkg {old_version}'s git tree "
                             f"(so it doesn't match the DMG and can't be compared): " + ", ".join(f"`{m}`" for m in before["missing"][:5]))
        used = before["files"]

        moves, gone = {}, []
        for path in used:
            if new.has(path):
                continue
            target = moved_to(old, new, path)
            if target is None:
                gone.append(path)
            else:
                moves[path] = target
        if gone:
            raise AdaptError(f"PatcherSupportPkg {new_version} removes files the patch sets use: "
                             + ", ".join(f"`{g}`" for g in gone[:MAX_LISTED]))

        new_tree = new.materialize(workdir / "new")
        expected = sorted(moves.get(path, path) for path in used)
        changed = []
        if moves:
            for rule in rewrite_rules(moves):
                changed = rename_in_patch_sets(rule)
                after = patchset_references(python, new_tree, workdir)
                if after["files"] == expected and not after["missing"]:
                    break
                git(["checkout", "-q", "--", PATCHSET_PATH], ROOT)
                changed = []
            else:
                raise AdaptError(f"PatcherSupportPkg {new_version} moves payloads the patch sets use ("
                                 + ", ".join(f"`{o}` → `{n}`" for o, n in list(moves.items())[:5])
                                 + "), and renaming them in the patch sets didn't give exactly those paths")
        else:
            after = patchset_references(python, new_tree, workdir)
            if after["files"] != expected or after["missing"]:
                raise AdaptError(f"the patch sets don't resolve the same way on PatcherSupportPkg {new_version}")

        # What changed in the release, measured against what the patch sets now use
        updated = added_used = 0
        covered = set()
        for old_path in used:
            new_path = moves.get(old_path, old_path)
            for p, entry in new.under(new_path).items():
                covered.add(p)
                before_entry = old.entries.get(old_path + p[len(new_path):])
                if before_entry is None:
                    added_used += 1
                elif before_entry != entry:
                    updated += 1
        # Payloads in a renamed source folder that weren't used before either aren't new
        renamed_sources = {n.split("/", 1)[0]: o.split("/", 1)[0] for o, n in moves.items()}

        def was_there(path: str) -> bool:
            source = path.split("/", 1)[0]
            return source in renamed_sources and old.has(f"{renamed_sources[source]}/{payload_name(path).partition('/')[2]}")

        unused = sorted({payload_name(p) for p in new.entries if p not in old.entries and p not in covered and not was_there(p)})
        return {"moves": moves, "changed": changed, "updated": updated, "added_used": added_used, "unused": unused}
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def adapt_message(adapt: dict, new_version: str) -> tuple:
    """Lines for the commit message and the summary's notes and warnings"""
    message, notes, warnings = [], [], []
    if adapt["moves"]:
        message.append(f"Follows the payloads PatcherSupportPkg {new_version} moved, in "
                       + ", ".join(Path(f).name for f in adapt["changed"]) + ":")
        message += [f"  {old} -> {new}" for old, new in sorted(adapt["moves"].items())]
        notes.append(f"Renamed in the patch sets for PatcherSupportPkg {new_version}: "
                     + ", ".join(f"`{o}` → `{n}`" for o, n in sorted(adapt["moves"].items())[:MAX_LISTED]))
    else:
        message.append(f"The patch sets need no change: every file they use is still at the same\npath in {new_version}.")
    notes.append(f"PatcherSupportPkg {new_version} changes {adapt['updated']} and adds {adapt['added_used']} file(s) inside "
                 "payloads the patch sets already install, nothing to change for those.")
    if adapt["unused"]:
        listed = adapt["unused"][:MAX_LISTED]
        more = f" and {len(adapt['unused']) - len(listed)} more" if len(adapt["unused"]) > len(listed) else ""
        warnings.append(f"PatcherSupportPkg {new_version} adds payloads no patch set uses: "
                        + ", ".join(f"`{u}`" for u in listed) + more
                        + ". Which Macs and macOS versions need them isn't in the files, so they need a patch set "
                          "change by hand (or Dortania's, once it's out).")
    return message, notes, warnings


# ---------- The update ----------

def commit_link(sha: str) -> str:
    return f"[`{sha[:7]}`](https://github.com/{UPSTREAM_REPO}/commit/{sha})"


def port(info: dict, apply: bool, rows: list, notes: list, warnings: list, up: Path) -> None:
    sha = info["sha"]
    short = sha[:7]
    link = commit_link(sha)
    subject = info["message"].splitlines()[0] if info["message"] else ""
    if not info["patchset_files"] and not info["psp"]:
        # constants.py changed, but not the PatcherSupportPkg version
        return

    other = [f for f in info["files"] if not f.startswith(UPSTREAM_PATCHSETS) and not (f == UPSTREAM_CONSTANTS and info["psp"])]
    if other:
        warnings.append(f"Dortania {short} ({subject}) also changes files outside the patch sets that weren't ported: "
                        + ", ".join(f"`{f}`" for f in other))

    if not apply:
        rows.append((link, subject, info["name"], "⬆️ pending"))
        return

    extra = []
    applied = False
    if info["patchset_files"]:
        patch = patchset_patch(up, sha)
        if git(["apply", "--check", "--index", "-"], ROOT, stdin=patch, check=False).returncode == 0:
            git(["apply", "--index", "-"], ROOT, stdin=patch)
            applied = True
        elif git(["apply", "--check", "--reverse", "-"], ROOT, stdin=patch, check=False).returncode == 0:
            notes.append(f"Dortania {short} ({subject}): its patch set changes are already in BridgePatcher.")
        else:
            raise Stop(f"Dortania {short} ({subject}) doesn't apply cleanly to the patch sets, port it by hand")

    if info["psp"]:
        current = current_psp_version()
        if version_tuple(info["psp"]) > version_tuple(current):
            try:
                extra.append(set_psp_version(info["psp"], psp_repo()))
            except (UpdateError, OSError, ValueError) as error:
                reset()
                raise Stop(f"Dortania {short} moves to PatcherSupportPkg {info['psp']}, but: {error}")
            git(["add", "--", CONSTANTS_FILE, CHECKSUM_FILE], ROOT)
            extra.insert(0, f"Updates PatcherSupportPkg from {current} to {info['psp']}.")
            applied = True
        else:
            notes.append(f"Dortania {short} moves to PatcherSupportPkg {info['psp']}, BridgePatcher already has {current}.")

    if not applied:
        rows.append((link, subject, info["name"], "⏭️ already in"))
        return

    check_result()
    ours = commit(ported_message(info, extra), author=info)
    rows.append((link, subject, info["name"], f"✅ ported as {ours}"))


def update(apply: bool, upstream: str | None, references_python: str | None) -> tuple:
    rows, notes, warnings = [], [], []
    if apply and git(["status", "--porcelain", "--untracked-files=no"], ROOT).stdout.strip():
        raise UpdateError("The checkout has uncommitted changes, commit or stash them first")

    workdir = None
    try:
        if upstream:
            up = Path(upstream).resolve()
        else:
            workdir = Path(tempfile.mkdtemp(prefix="psp-upstream-"))
            up = clone_upstream(workdir / "upstream")

        pending, base = pending_commits(up, ported_commits())
        notes.append(f"Last ported Dortania commit: {commit_link(base)}.")

        stopped = False
        for index, sha in enumerate(pending):
            info = upstream_commit(up, sha)
            try:
                port(info, apply, rows, notes, warnings, up)
            except Stop as error:
                warnings.append(str(error))
                left = len(pending) - index - 1
                if left:
                    warnings.append(f"{left} later upstream commit(s) weren't looked at because of this.")
                rows.append((commit_link(sha), info["message"].partition("\n")[0], info["name"], "❌ needs a maintainer"))
                stopped = True
                break
        upstream_pin = PSP_VERSION_RE.search(git(["show", f"HEAD:{UPSTREAM_CONSTANTS}"], up).stdout)
    finally:
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)

    # A newer release than the patch sets use
    upstream_pin = upstream_pin.group(2) if upstream_pin else "an unknown version"
    repo = psp_repo()
    current = current_psp_version()
    try:
        latest = github_api(f"repos/{repo}/releases/latest")["tag_name"]
        newer = version_tuple(latest) > version_tuple(current)
    except (UpdateError, OSError, ValueError, KeyError) as error:
        warnings.append(f"Couldn't look up the latest PatcherSupportPkg release of {repo}: {error}")
        return rows, notes, warnings, current

    if not newer:
        notes.append(f"PatcherSupportPkg {current} is the latest release of {repo}.")
    elif stopped:
        # The patch sets aren't in line with Dortania's, don't move further away
        notes.append(f"PatcherSupportPkg {latest} is out, but it's only taken once the patch sets are up to date.")
    elif not apply:
        rows.append((f"{repo} {latest}", f"PatcherSupportPkg {current} → {latest}", "", "⬆️ pending"))
    elif not references_python:
        warnings.append(f"PatcherSupportPkg {latest} is out, but the patch sets can't be checked against it here "
                        "(run with --references-python, see the workflow).")
    else:
        try:
            adapt = adapt_patch_sets(repo, current, latest, references_python)
            pinned = set_psp_version(latest, repo)
        except (UpdateError, OSError, ValueError, SyntaxError) as error:
            reset()
            warnings.append(f"PatcherSupportPkg {latest} is out, but BridgePatcher can't move to it by itself: {error}")
            return rows, notes, warnings, current
        message, adapt_notes, adapt_warnings = adapt_message(adapt, latest)
        notes += adapt_notes
        warnings += adapt_warnings
        git(["add", "--", CONSTANTS_FILE, CHECKSUM_FILE, *adapt["changed"]], ROOT)
        try:
            check_result()
        except Stop as error:
            warnings.append(f"PatcherSupportPkg {latest}: {error}")
            return rows, notes, warnings, current
        ours = commit(
            f"Update PatcherSupportPkg to {latest}\n\n"
            f"{latest} is the latest release of {repo}, but Dortania's patch sets\n"
            f"don't use it yet ({UPSTREAM_REPO} pins {upstream_pin}).\n\n"
            + "\n".join(message) + "\n\n"
            f"{pinned}\n\n"
            f"Generated by the update-patcher-support-pkg workflow.\n"
        )
        rows.append((f"{repo} {latest}", f"PatcherSupportPkg {current} → {latest}", "", f"✅ {ours}"))
        notes.append(f"⚠️ PatcherSupportPkg {latest} is newer than the version Dortania's patch sets use ({upstream_pin}). "
                     "The patch sets were checked against its git tree; the --validate run of this PR checks them against the DMG.")
        current = latest
    return rows, notes, warnings, current


def write_summary(path: str, rows: list, notes: list, warnings: list, version: str, apply: bool) -> None:
    lines = ["## PatcherSupportPkg and patch set update", ""]
    if rows:
        done = sum(1 for r in rows if r[3].startswith(("✅", "⬆️")))
        lines.append(f"{done} change(s) {'made' if apply else 'pending'}. PatcherSupportPkg: **{version}**.")
        lines += ["", "| Upstream | Change | Author | Status |", "|---|---|---|---|"]
        lines += [f"| {u} | {c.replace('|', '/')} | {a} | {s} |" for u, c, a, s in rows]
    else:
        lines.append(f"Nothing to update. PatcherSupportPkg: **{version}**.")
    # Plain lines, not a quote block: the workflow reports every "> " line as a warning
    if notes:
        lines.append("")
        lines += [f"ℹ️ {n}" for n in notes]
    if warnings:
        lines += ["", "> [!WARNING]", "> Needs a maintainer:", ">"]
        lines += [f"> {w}" for w in warnings]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Port Dortania's patch set changes and update PatcherSupportPkg.")
    parser.add_argument("--check", action="store_true", help="only report, exit 1 if something is pending")
    parser.add_argument("--summary", help="write a Markdown summary to this file")
    parser.add_argument("--upstream", help="existing clone of dortania/OpenCore-Legacy-Patcher to read from")
    parser.add_argument("--references-python", help="BridgePatcher's Python (.bridgepatcher-venv/bin/python), to check "
                                                    "the patch sets against a release Dortania's don't use yet")
    args = parser.parse_args()

    rows, notes, warnings, version = update(apply=not args.check, upstream=args.upstream, references_python=args.references_python)

    for upstream, change, _, status in rows:
        print(f"{status:<24} {upstream} {change}")
    for note in notes:
        print(f"NOTE: {note}")
    for warning in warnings:
        print(f"WARNING: {warning}")
    if args.summary:
        write_summary(args.summary, rows, notes, warnings, version, apply=not args.check)

    if args.check and any(r[3].startswith("⬆️") for r in rows):
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except UpdateError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        sys.exit(2)
