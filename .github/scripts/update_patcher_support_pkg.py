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
   script, and the PR says that the patch sets don't follow it yet.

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

Set GITHUB_TOKEN (read-only is enough) to raise GitHub's API rate limit.
Only the Python standard library and /usr/bin/git are used.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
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


def update(apply: bool, upstream: str | None) -> tuple:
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
    else:
        try:
            pinned = set_psp_version(latest, repo)
        except (UpdateError, OSError, ValueError) as error:
            reset()
            warnings.append(f"PatcherSupportPkg {latest} is out, but it can't be pinned: {error}")
            return rows, notes, warnings, current
        git(["add", "--", CONSTANTS_FILE, CHECKSUM_FILE], ROOT)
        ours = commit(
            f"Update PatcherSupportPkg to {latest}\n\n"
            f"{latest} is the latest release of {repo}, but Dortania's patch sets\n"
            f"don't use it yet ({UPSTREAM_REPO} pins {upstream_pin}).\n"
            f"Check that the patch set paths still match the new {ASSET}.\n\n"
            f"{pinned}\n\n"
            f"Generated by the update-patcher-support-pkg workflow.\n"
        )
        rows.append((f"{repo} {latest}", f"PatcherSupportPkg {current} → {latest}", "", f"✅ {ours}"))
        notes.append(f"⚠️ PatcherSupportPkg {latest} is newer than the version Dortania's patch sets use ({upstream_pin}): "
                     "check that every path the patch sets reference is still in the new Universal-Binaries.dmg.")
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
    args = parser.parse_args()

    rows, notes, warnings, version = update(apply=not args.check, upstream=args.upstream)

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
