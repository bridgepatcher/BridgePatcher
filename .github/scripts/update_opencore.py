#!/usr/bin/env python3
"""
update_opencore.py: Update the shipped OpenCore and everything that has to match it

Takes the latest official release of acidanthera/OpenCorePkg and updates, all together
or not at all:
  payloads/OpenCore/OpenCore-RELEASE.zip, OpenCore-DEBUG.zip
                 OpenCore.efi, boot.efi, OpenRuntime and the other drivers and tools
  payloads/OpenCore/ocvalidate, macserial, disklabel
                 and their .linux versions
  payloads/Drivers/NvmExpressDxe.efi, XhciDxe.efi
                 (the OpenCorePkg files of update_efi_payloads.py)
  opencore_version_non_t2 in bridgepatcher/constants.py
  payloads/Resources/Resources.zip
                 OpenCanopy's images, labels and fonts, from acidanthera/OcBinaryData
  payloads/Config/config.plist
                 settings the release added (see below)

Nightly builds: a nightly has the version number of the release it leads up to, so the
version alone doesn't say whether the shipped OpenCore is a nightly. The files are
compared byte for byte instead:
  - same version as the latest release, other files: a nightly, switched to the release
  - older version than the latest release: updated to the release, nightly or not
  - newer version than the latest release: a nightly of a version that isn't released
    yet. It's kept, so an update never downgrades OpenCore, and switched to the release
    once that is out.

The release zips are only used when their SHA-256 matches the digest GitHub publishes.
They're read in memory, and nothing in them is run except ocvalidate, on config.plist.
Every file passes a format check.

The OpenCore zips keep exactly the files they have now: a shipped file the release no
longer has stops the update, and a new file in the release is reported unless
payloads/OpenCore/Update-OpenCore.command lists it as unused.

ocvalidate, and with it --validate, fails if config.plist doesn't have every setting the
release requires. The release's own ocvalidate is asked which ones are missing. They're
added where the release's SampleCustom.plist and Sample.plist have them, switched off:
false, empty or 0, which is how OpenCore treats a setting that's missing. Existing
settings are never changed. These cases need a maintainer and are reported:
  - a new number or text that isn't 0 or empty in the samples: "off" may not be 0 or
    empty there, so it gets the sample's value
  - anything else ocvalidate still reports afterwards, for example a setting of ours the
    release no longer knows: it may have been renamed

OpenCanopy, the graphical boot menu, doesn't start if an image it requires is missing, so
a new OpenCore can need new files in Resources.zip. They aren't part of the release. The
folders in RESOURCE_FOLDERS are compared with acidanthera/OcBinaryData:
  - files that are missing are added
  - files that are an older version of OcBinaryData's are updated
  - everything else is kept: files OcBinaryData doesn't have (the icons of each macOS
    version) and files that never were one of its versions, which someone changed
This also happens while the shipped OpenCore is a nightly newer than the latest release,
since nightlies can need new images too.

payloads/Tools/CreateVault isn't updated: its scripts and RsaTool differ from
OpenCorePkg's and belong to the openssl next to them.

The summary also lists what changed in OpenCore, for the PR:
  - possible vulnerability fixes and their impact: the security advisories OpenCorePkg
    published for the new version, and commits whose message describes a security bug
    (SECURITY_KINDS). An advisory states the impact itself. For a commit, its message is
    quoted and the impact is the general one of that kind of bug, marked as such.
  - every commit since the shipped OpenCore.efi was built, and OpenCorePkg's changelog
  - what wasn't updated and why: files that are already the same as in the release, files
    of the release BridgePatcher doesn't ship, and what this script leaves alone
All of that is text from another repository: it's escaped and never decides what's
updated. If it can't be read, the update goes on and a maintainer is told.

Only the Python standard library is used.

  update_opencore.py               update the files in place
  update_opencore.py --check       only report, exit 1 if something is out of date
  update_opencore.py --summary F   also write a Markdown summary to F

Set ROOT_DIR to update a checkout other than the one this script is in. Set
GITHUB_TOKEN (read-only is enough) to raise GitHub's API rate limit.
"""
import argparse
import ast
import base64
import html
import io
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.parse
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from xml.sax.saxutils import escape

# Run with python3 -I, which leaves this folder off sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from update_efi_payloads import (
    CHECK_ERRORS,
    CONSTANTS_FILE,
    OPENCORE_VERSION_RE,
    ROOT,
    SOURCES,
    GitSource,
    OpenCoreSource,
    UpdateError,
    check_payload,
    github_api,
    opencore_version,
    version_tuple,
)

OPENCORE_DIR = "payloads/OpenCore"
MANUAL_SCRIPT = f"{OPENCORE_DIR}/Update-OpenCore.command"
REPO = SOURCES["OpenCorePkg"]["repo"]
CONFIG_FILE = "payloads/Config/config.plist"
RESOURCES_FILE = "payloads/Resources/Resources.zip"
RESOURCES_REPO = SOURCES["OcBinaryData"]["repo"]
# The theme config.plist selects (Misc > Boot > PickerVariant), with the labels and fonts every theme uses
RESOURCE_FOLDERS = ("Resources/Image/Acidanthera/GoldenGate", "Resources/Label", "Resources/Font")
# Not for OpenCanopy: fonts of OpenCore's text console, which config.plist doesn't use
RESOURCES_UNUSED_SUFFIX = ".hex"
SAMPLE_CONFIGS = ("Docs/SampleCustom.plist", "Docs/Sample.plist")
MISSING_KEY_RE = re.compile(r"^OCS: Missing key (\S+), context <([^>]*)>")
# Dictionaries whose keys are device paths, GUIDs and variables, not settings
FREE_FORM_SECTIONS = ("DeviceProperties > Add", "DeviceProperties > Delete", "NVRAM > Add", "NVRAM > Delete", "NVRAM > LegacySchema")

VARIANTS = ("RELEASE", "DEBUG")
UTILITIES = ("ocvalidate", "macserial", "disklabel")

# Folder in our zips -> folder in the release. The first match wins.
BUNDLE_ROOT = "OpenCore-Build/"
CORE_SERVICES = f"{BUNDLE_ROOT}System/Library/CoreServices/"
RELEASE_ROOT = "X64/"
RELEASE_BOOT = f"{RELEASE_ROOT}EFI/BOOT/"

# Files without a format of their own that OpenCore's folders contain
MARKER_FILES = (".contentFlavour", ".contentVisibility")

# What an OpenCore update leaves alone, whatever the release contains: what, why
NOT_COVERED = [
    (f"Existing settings in `{CONFIG_FILE}`", "Only new settings are added. Changing the others would change how Macs start."),
    ("Other themes, boot sounds and console fonts of acidanthera/OcBinaryData", "BridgePatcher doesn't ship them."),
    ("The other UEFI drivers and the SSDTs (`payloads/Drivers`, `payloads/ACPI`)",
     "They don't come from the OpenCorePkg release. update-efi-payloads.yml updates them."),
    ("Kexts (`payloads/Kexts`)", "They have their own releases. update-kexts.yml updates them."),
    ("`payloads/Tools/CreateVault`", "Its files differ from OpenCorePkg's and belong to the openssl next to them."),
    ("IA32 builds, documentation and the other utilities in the release", "BridgePatcher doesn't ship them."),
]

FAT_MAGIC = 0xCAFEBABE
MACHO_CPU_TYPES = {0x01000007: "x86_64", 0x0100000C: "arm64"}
ELF_MACHINE_X64 = 0x3E

# Zip dates have no time zone. The earliest time one can stand for is that many hours
# before the same time in UTC, so no commit is missed (a few may be listed too many).
ZIP_DATE_MARGIN = timedelta(hours=14)
COMMITS_PER_PAGE = 100
MAX_COMMIT_PAGES = 5
MAX_LISTED = 100

# Commit messages that describe a security bug: pattern, kind, general impact of that kind.
# The first match wins. Kept strict: a word like "overflow" alone also matches the HFS+
# extents overflow file.
SECURITY_KINDS = [
    (r"(buffer|heap|stack|pool|memory)[- ]?(overflow|overrun|corruption)|out[- ]of[- ]bounds? (memory )?write|write (past|beyond) the end",
     "Memory corruption",
     ("Data OpenCore doesn't check enough, for example a crafted file, disk or NVRAM variable, can overwrite memory. That can "
     "crash the Mac while it starts or, in the worst case, run an attacker's code before macOS starts.")),
    (r"use[- ]after[- ]free|double[- ]free|dangling pointer",
     "Use of freed memory",
     ("OpenCore keeps using memory it already released. That can crash the Mac while it starts or, in the worst case, run an "
     "attacker's code before macOS starts.")),
    (r"out[- ]of[- ]bounds?|over-?read|read (past|beyond) the end|uninitiali[sz]ed (memory|pointer|variable|value)",
     "Out-of-bounds or uninitialized read",
     "OpenCore reads memory it shouldn't. That can crash the Mac while it starts, make it use wrong values or expose memory contents."),
    (r"(integer|arithmetic|size|length|offset|multiplication|addition)[- ](overflow|underflow|wrap-?around)",
     "Integer overflow",
     ("A size or offset can wrap around, so later checks pass although they shouldn't. That can crash the Mac while it starts or "
     "lead to memory corruption.")),
    ((r"(bypass\w*|re-?enabl\w*|unsigned|forged?|skip\w*|missing|restor\w*)[^.]{0,60}(secure ?boot|signature|vault|verification)"
     r"|(secure ?boot|signature|vault|verification)[^.]{0,60}(bypass|disabled|skipped|not (checked|verified|enforced|restored))"),
     "Secure Boot or signature check",
     "A check that should only let trusted files start may not run or can be bypassed, so a changed file could be started."),
    (r"\bCVE-\d{4}-\d+|vulnerabilit|\bexploit|security (fix|issue|bug|hole|flaw)|arbitrary code|privilege escalation",
     "Security fix",
     "The commit says it's about security, but not what kind of bug it is. Read the commit for the impact."),
]


def release_path(name: str) -> str:
    """Path in the release zip of a file in OpenCore-RELEASE.zip or OpenCore-DEBUG.zip"""
    if name == f"{CORE_SERVICES}boot.efi":
        return f"{RELEASE_BOOT}BOOTx64.efi"
    if name.startswith(CORE_SERVICES):
        return RELEASE_BOOT + name.removeprefix(CORE_SERVICES)
    if name.startswith(f"{BUNDLE_ROOT}EFI/"):
        return RELEASE_ROOT + name.removeprefix(BUNDLE_ROOT)
    raise UpdateError(f"don't know where {name} comes from")


def is_finder_metadata(name: str) -> bool:
    return name.startswith("__MACOSX/") or PurePosixPath(name).name == ".DS_Store"


def unused_files() -> set:
    """UNUSED_DRIVERS and UNUSED_TOOLS of Update-OpenCore.command, read without running it"""
    found = {}
    for node in ast.parse((ROOT / MANUAL_SCRIPT).read_text(encoding="utf-8")).body:
        if (isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id in ("UNUSED_DRIVERS", "UNUSED_TOOLS")):
            found[node.targets[0].id] = ast.literal_eval(node.value)
    if len(found) != 2:
        raise UpdateError(f"Can't find UNUSED_DRIVERS and UNUSED_TOOLS in {MANUAL_SCRIPT}")
    return {name for names in found.values() for name in names}


def check_utility(name: str, data: bytes) -> None:
    """Refuse a tool that isn't built for every CPU ours runs on"""
    if name.endswith(".linux"):
        if len(data) < 20 or data[:5] != b"\x7fELF\x02" or struct.unpack_from("<H", data, 18)[0] != ELF_MACHINE_X64:
            raise UpdateError(f"{name}: not an x86_64 Linux program")
        return
    archs = set()
    if len(data) >= 8 and struct.unpack_from(">I", data)[0] == FAT_MAGIC:
        # Each fat_arch entry is 20 bytes and starts with the CPU type
        count = struct.unpack_from(">I", data, 4)[0]
        if 8 + count * 20 <= len(data):
            archs = {MACHO_CPU_TYPES.get(struct.unpack_from(">I", data, 8 + i * 20)[0]) for i in range(count)}
    if not archs >= {"x86_64", "arm64"}:
        raise UpdateError(f"{name}: not a universal (x86_64 and arm64) macOS program")


def read_release(source: OpenCoreSource, path: str, label: str) -> bytes:
    data = source.read(path)
    if data is None:
        raise UpdateError(f"the release no longer has {path} (source of {label}). Check whether it was moved or dropped.")
    return data


def pack(entries: list) -> bytes:
    """
    Zip file with the entries (name, content, date), content is None for a folder

    Nothing from the runner (time, user) goes into it, so the same files always give the same
    zip. Entries without a date get the newest one.
    """
    newest = max(date for _, _, date in entries if date)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        for name, data, date in entries:
            info = zipfile.ZipInfo(name, date or newest)
            info.create_system = 3  # Unix, for the permissions
            if data is None:
                info.external_attr = (0o40755 << 16) | 0x10
                bundle.writestr(info, b"")
            else:
                info.external_attr = 0o100644 << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                bundle.writestr(info, data, compresslevel=9)
    return buffer.getvalue()


def update_bundle(source: OpenCoreSource, variant: str, unused: set) -> tuple[bytes | None, list, list, list]:
    """
    Build the new OpenCore-<variant>.zip

    Returns:
        (content, changed files, files that are the same, files the release added), content is None if ours is up to date
    """
    changed, same, entries, known = [], [], [], set()
    with zipfile.ZipFile(ROOT / OPENCORE_DIR / f"OpenCore-{variant}.zip") as ours:
        for info in ours.infolist():
            name = info.filename
            if is_finder_metadata(name):
                continue
            if info.is_dir():
                entries.append((name, None, None))
                continue
            path = release_path(name)
            known.add(path)
            data = read_release(source, path, name)
            if path.endswith(".efi"):
                check_payload(path, data)
            elif PurePosixPath(path).name not in MARKER_FILES:
                raise UpdateError(f"{path}: unexpected file type")
            (changed if data != ours.read(info) else same).append(name.removeprefix(BUNDLE_ROOT))
            entries.append((name, data, source.zip.getinfo(path).date_time))

    added = sorted(name for name in source.zip.namelist()
                   if name.startswith(RELEASE_ROOT) and not name.endswith("/")
                   and name not in known and PurePosixPath(name).name not in unused)
    if not changed:
        return None, changed, same, added

    return pack(entries), changed, same, added


def check_resource(name: str, data: bytes) -> None:
    """Refuse a file that isn't what OpenCanopy expects under that name"""
    suffix = PurePosixPath(name).suffix
    if suffix == ".icns":
        valid = data[:4] == b"icns" and int.from_bytes(data[4:8], "big") == len(data)
    elif suffix in (".lbl", ".l2x"):
        # Version, width, height, then one byte per pixel
        valid = data[:1] == b"\x01" and len(data) == 5 + int.from_bytes(data[1:3], "big") * int.from_bytes(data[3:5], "big")
    elif suffix == ".png":
        valid = data.startswith(b"\x89PNG\r\n\x1a\n")
    elif suffix == ".bin":
        valid = data.startswith(b"BMF\x03")
    else:
        valid = False
    if not valid:
        raise UpdateError(f"{RESOURCES_REPO}: {name} isn't a valid {suffix or 'resource'} file")


def update_resources() -> tuple[bytes | None, list, list, str]:
    """
    Add and update OpenCanopy's files in Resources.zip

    Returns:
        (content, [(file, "added" or "updated")], lines on what was kept, upstream commit), content is None if nothing changed
    """
    entries, changed, own, modified, same = [], [], 0, [], 0
    work_dir = Path(tempfile.mkdtemp(prefix="ocbinarydata-"))
    try:
        source = GitSource("OcBinaryData", {"repo": RESOURCES_REPO, "branch": SOURCES["OcBinaryData"]["branch"], "files": {},
                                            "watch": list(RESOURCE_FOLDERS), "history": True}, work_dir)
        upstream = {path for folder in RESOURCE_FOLDERS for path in source.listed(folder) if not path.endswith(RESOURCES_UNUSED_SUFFIX)}
        if not upstream:
            raise UpdateError(f"{RESOURCES_REPO} no longer has {', '.join(RESOURCE_FOLDERS)}")
        with zipfile.ZipFile(ROOT / RESOURCES_FILE) as ours:
            for info in ours.infolist():
                name = info.filename
                if is_finder_metadata(name):
                    continue
                data, date = (None if info.is_dir() else ours.read(info)), info.date_time
                if name in upstream:
                    upstream.discard(name)
                    new = source.read(name)
                    if new == data:
                        same += 1
                    elif source.is_older_version(name, data):
                        check_resource(name, new)
                        data, date = new, None
                        changed.append((name, "updated"))
                    else:
                        modified.append(name)
                elif data is not None:
                    own += 1
                entries.append((name, data, date))
        for name in sorted(upstream):
            data = source.read(name)
            check_resource(name, data)
            entries.append((name, data, None))
            changed.append((name, "added"))
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    kept = [f"{same} file(s) are already the same as in {RESOURCES_REPO}"] if same else []
    if own:
        kept.append(f"{own} file(s) don't exist in {RESOURCES_REPO}, for example the icons of each macOS version, so they were kept")
    if modified:
        kept.append(", ".join(code(name) for name in modified) + f": differs from {RESOURCES_REPO} but was never one of its versions, so "
                    "someone changed it. It was kept")
    return (pack(entries) if changed else None), sorted(changed), kept, source.ref_label


def describe_resources(changed: list, commit: str) -> list:
    """Markdown lines for the PR: new and updated images, labels and fonts"""
    return ["", "### OpenCanopy images, labels and fonts", "",
            (f"From {RESOURCES_REPO} {commit}, for the graphical boot menu. It doesn't start if an image the new OpenCore requires is "
             "missing:"), "",
            *[f"- {status}: {code(name.removeprefix('Resources/'))}" for name, status in changed]]


def config_xml(value, level: int) -> list:
    """Lines of a plist value in the format of check_plist_format.py"""
    indent = "    " * level
    if isinstance(value, bool):
        return [f"{indent}<{str(value).lower()}/>"]
    if isinstance(value, (dict, list)):
        tag = "dict" if isinstance(value, dict) else "array"
        if not value:
            return [f"{indent}<{tag}/>"]
        lines = [f"{indent}<{tag}>"]
        for item in value:
            if isinstance(value, dict):
                lines.append(f"{indent}    <key>{escape(item)}</key>")
                item = value[item]
            lines += config_xml(item, level + 1)
        return [*lines, f"{indent}</{tag}>"]
    if isinstance(value, bytes):
        return [f"{indent}<data>{base64.b64encode(value).decode()}</data>"]
    if isinstance(value, int):
        return [f"{indent}<integer>{value}</integer>"]
    if isinstance(value, str):
        return [f"{indent}<string>{escape(value)}</string>"]
    raise UpdateError(f"{CONFIG_FILE}: can't write a {type(value).__name__}")


def config_bytes(config: dict) -> bytes:
    header = plistlib.dumps({}).decode("utf-8").split("<plist", 1)[0]
    return (header + "\n".join(['<plist version="1.0">', *config_xml(config, 1), "</plist>"]) + "\n").encode("utf-8")


def switched_off(sample):
    """The value a new setting gets, from its value in the sample"""
    if isinstance(sample, dict):
        return {key: switched_off(value) for key, value in sample.items() if not key.startswith("#")}
    if isinstance(sample, (bool, bytes, list)):
        return type(sample)()
    return sample


def run_ocvalidate(source: OpenCoreSource, content: bytes) -> list:
    """What the release's ocvalidate says about the structure of a config.plist (its "OCS:" lines)"""
    tool = "Utilities/ocvalidate/ocvalidate" + ("" if sys.platform == "darwin" else ".linux")
    data = read_release(source, tool, "the config.plist check")
    check_utility(tool, data)
    with tempfile.TemporaryDirectory(prefix="ocvalidate-") as folder:
        program, config = Path(folder) / "ocvalidate", Path(folder) / "config.plist"
        program.write_bytes(data)
        program.chmod(0o700)
        config.write_bytes(content)
        # No environment: it doesn't need GITHUB_TOKEN
        result = subprocess.run([str(program), str(config)], capture_output=True, text=True, errors="replace",
                                env={}, timeout=60, check=False)
    lines = (result.stdout + result.stderr).splitlines()
    if not any("only compatible with OpenCore version" in line for line in lines):
        raise UpdateError(f"the release's ocvalidate didn't run (exit {result.returncode})")
    return [line.strip() for line in lines if line.startswith("OCS:")]


def add_settings(config: dict, sample: dict, section: str, missing: set, added: dict) -> dict:
    """config with the missing settings the sample has, each put where it belongs alphabetically"""
    result = dict(config)
    for key, value in sample.items():
        name = f"{section} > {key}" if section else key
        if key not in config:
            # ocvalidate names the setting and the section it's in, for a list its entries' section
            if any(key == setting and context in section.split(" > ") for setting, context in missing):
                result[key] = added[name] = switched_off(value)
        elif name in FREE_FORM_SECTIONS:
            continue
        elif isinstance(value, dict) and isinstance(config[key], dict):
            result[key] = add_settings(config[key], value, name, missing, added)
        elif isinstance(value, list) and isinstance(config[key], list):
            # Every entry of a list (kexts, patches, drivers, ...) has the same settings
            entry = {k: v for item in reversed(value) if isinstance(item, dict) for k, v in item.items()}
            result[key] = [add_settings(item, entry, name, missing, added) if isinstance(item, dict) else item
                           for item in config[key]]

    ordered = list(config)
    for key in sorted(result.keys() - config.keys()):
        ordered.insert(next((i for i, other in enumerate(ordered) if other > key and not other.startswith("#")), len(ordered)), key)
    return {key: result[key] for key in ordered}


def update_config(source: OpenCoreSource) -> tuple[bytes | None, dict, list]:
    """Returns (content, added settings, warnings), content is None if nothing was added"""
    content = (ROOT / CONFIG_FILE).read_bytes()
    found = run_ocvalidate(source, content)
    if not found:
        return None, {}, []
    config = plistlib.loads(content)
    if config_bytes(config) != content:
        raise UpdateError(f"{CONFIG_FILE} isn't in the format this script writes (see check_plist_format.py), adding settings would reformat it")

    missing = {match.groups() for line in found if (match := MISSING_KEY_RE.match(line))}
    added = {}
    for path in SAMPLE_CONFIGS:
        config = add_settings(config, plistlib.loads(read_release(source, path, CONFIG_FILE)), "", missing, added)
    new = config_bytes(config)

    warnings = [f"{code(name)} is new in config.plist and set to the value of OpenCorePkg's sample ({code(repr(value))}), "
                "which isn't 0 or empty. Check whether that's right for every Mac."
                for name, value in added.items() if isinstance(value, (int, str)) and value]
    left = sorted(set(run_ocvalidate(source, new)))
    warnings += [f"ocvalidate of OpenCore {source.version} still reports for {CONFIG_FILE}: {code(line)}. This has to be fixed by hand." for line in left]
    return (new if added else None), added, warnings


def code(text: str) -> str:
    """Text from another repository as a code span, which doesn't need more escaping"""
    return "`" + " ".join(str(text).replace("`", "'").replace("|", "/").split())[:200] + "`"


def clean(text: str, limit: int) -> str:
    """One line of text from another repository, safe to show in our PR (no markup, mentions or issue links)"""
    text = " ".join(str(text or "").split())
    if len(text) > limit:
        text = text[:limit].rstrip() + "…"
    text = re.sub(r"([\\`*_\[\]|~])", r"\\\1", html.escape(text, quote=False))
    # A zero-width space keeps GitHub from notifying people and linking our own issues,
    # redirect.github.com from adding a reference to the linked pull request
    text = re.sub(r"([@#])(?=\w)", "\\1\u200b", text)
    return re.sub(r"(?<![\w.])(www\.)?github\.com/", "redirect.github.com/", text)


def read_commits(latest: str, since: str) -> tuple[list, bool]:
    """Commits of the release since a date, newest first, and whether there are more than were read"""
    commits = []
    for page in range(1, MAX_COMMIT_PAGES + 1):
        query = urllib.parse.urlencode({"sha": latest, "since": since, "per_page": COMMITS_PER_PAGE, "page": page})
        found = github_api(f"repos/{REPO}/commits?{query}")
        commits += [(c["sha"], *(c["commit"]["message"].strip() + "\n").split("\n", 1)) for c in found]
        if len(found) < COMMITS_PER_PAGE:
            return commits, False
    return commits, True


def read_advisories(shipped: str, latest: str) -> list:
    """Published security advisories fixed after the shipped version (or in it, if that is a nightly of the release)"""
    low, high = version_tuple(shipped), version_tuple(latest)
    found = []
    for advisory in github_api(f"repos/{REPO}/security-advisories?state=published&per_page=100"):
        patched = [version_tuple(v) for entry in advisory.get("vulnerabilities") or []
                   for v in re.findall(r"\d+\.\d+\.\d+", entry.get("patched_versions") or "")]
        if any(low < v <= high or low == v == high for v in patched):
            found.append(advisory)
    return found


def changelog_entries(source: OpenCoreSource, shipped: str, latest: str) -> list:
    """(version, entries) of the versions after the shipped one in the release's own changelog"""
    sections = re.split(r"^#### v(\d+\.\d+\.\d+)[ \t]*$", read_release(source, "Docs/Changelog.md", "the changelog").decode("utf-8"), flags=re.MULTILINE)
    low, high = version_tuple(shipped), version_tuple(latest)
    return [(version, re.findall(r"^- (.+)$", text, flags=re.MULTILINE))
            for version, text in zip(sections[1::2], sections[2::2])
            if low < version_tuple(version) <= high or low == version_tuple(version) == high]


def describe_changes(source: OpenCoreSource, shipped: str, latest: str, warnings: list) -> list:
    """Markdown lines for the PR: vulnerability fixes with their impact, commits and changelog"""
    with zipfile.ZipFile(ROOT / OPENCORE_DIR / "OpenCore-RELEASE.zip") as ours:
        built = datetime(*ours.getinfo(f"{BUNDLE_ROOT}EFI/OC/OpenCore.efi").date_time, tzinfo=UTC)
    since = (built - ZIP_DATE_MARGIN).strftime("%Y-%m-%dT%H:%M:%SZ")

    def read(what, function, *args):
        try:
            return function(*args)
        except CHECK_ERRORS as e:
            warnings.append(f"The {what} of OpenCore {latest} couldn't be read, so the list of changes is incomplete: {clean(e, 300)}")
            return None

    advisories = read("security advisories", read_advisories, shipped, latest)
    commits = read("commits", read_commits, latest, since)
    changelog = read("changelog", changelog_entries, source, shipped, latest)
    commits, more = commits if commits is not None else (None, False)

    def link(sha: str) -> str:
        return f"[`{sha[:8]}`](https://github.com/{REPO}/commit/{sha})"

    security = []
    for advisory in (advisories or [])[:MAX_LISTED]:
        ids = " / ".join(clean(i, 30) for i in (advisory.get("ghsa_id"), advisory.get("cve_id")) if i)
        security += [f"- **{clean(advisory.get('summary'), 200)}** ({ids}, severity: {clean(advisory.get('severity') or 'not stated', 20)})",
                     f"  - **Impact (from OpenCorePkg's advisory):** {clean(advisory.get('description') or 'not stated', 1500)}"]
    for sha, subject, body in commits or []:
        for pattern, kind, impact in SECURITY_KINDS:
            if re.search(pattern, " ".join(f"{subject} {body}".split()), flags=re.IGNORECASE):
                security += [f"- **{kind}:** {clean(subject, 200)} ({link(sha)})"]
                if body.strip():
                    security += [f"  - **What the commit says:** {clean(body, 600)}"]
                security += [f"  - **Impact (general for this kind of bug, not confirmed by OpenCorePkg):** {impact}"]
                break

    lines = ["", "### Vulnerability fixes", ""]
    if security:
        lines += [("Found in OpenCorePkg's security advisories and by searching its commit messages, so check them before you call them a "
                  "vulnerability in the changelog."), "", *security[:MAX_LISTED]]
    elif advisories is None or commits is None:
        lines.append("None found, but not everything could be read (see the warnings).")
    else:
        lines.append("None found: OpenCorePkg published no security advisory for this update, and no commit message describes a security bug. "
                     "A fix that doesn't mention security isn't recognized.")

    if commits is not None:
        # Commits that only update the changelog say nothing about OpenCore
        shown = [(sha, subject) for sha, subject, _ in commits if not re.search(r"\bchangelog\b", subject, flags=re.IGNORECASE)]
        lines += ["", "### Changes in OpenCore", "",
                  f"Every commit in {latest} since the shipped OpenCore was built ({built:%Y-%m-%d}, the oldest ones may already be in it):", ""]
        lines += [f"- {clean(subject, 200)} ({link(sha)})" for sha, subject in shown[:MAX_LISTED]] or ["- none"]
        if more or len(shown) > MAX_LISTED:
            lines.append(f"- … and more, see the [full list](https://github.com/{REPO}/commits/{latest})")
    if changelog:
        lines += ["", "<details><summary>OpenCorePkg's changelog</summary>"]
        if shipped == latest:
            lines += ["", "The whole version: the nightly build already had part of it."]
        for version, entries in changelog:
            lines += ["", f"**{version}**", ""] + [f"- {clean(entry, 250)}" for entry in entries[:MAX_LISTED]]
        lines += ["", "</details>"]
    return lines


def describe_unchanged(source: OpenCoreSource, rows: list, same: dict, unused: set, kept: list) -> list:
    """Markdown lines for the PR: what wasn't updated, and why"""
    lines = ["", "### Not updated, and why", "",
             f"**Already the same as in OpenCore {source.version}** (compared byte for byte, so there's nothing to update):", ""]
    unchanged = []
    for file, names in same.items():
        if names:
            shown = ", ".join(f"`{name}`" + (" (`BOOTx64.efi` in the release)" if name.endswith("/boot.efi") else "") for name in names)
            unchanged.append(f"- In `{file}`: {shown}")
    unchanged += [f"- `{file}`" for file, changed, _ in rows if not changed and file not in (*same, CONFIG_FILE, CONSTANTS_FILE, RESOURCES_FILE)]
    lines += unchanged or ["- nothing, every file changed"]

    settled = {CONFIG_FILE: "it already has every setting this release requires",
               CONSTANTS_FILE: f"it already says {source.version}, a nightly build has the same version number as its release"}
    settled = [f"- `{file}`: {settled[file]}" for file, changed, _ in rows if not changed and file in settled]
    if settled:
        lines += ["", "**Nothing to change:**", "", *settled]

    if kept:
        lines += ["", f"**In `{RESOURCES_FILE}`:**", "", *[f"- {line}" for line in kept]]

    # The drivers in payloads/Drivers are listed as unused because they aren't in the OpenCore zips
    shipped = {PurePosixPath(path).name for path in SOURCES["OpenCorePkg"]["files"]}
    left_out = sorted({PurePosixPath(name).name for name in source.zip.namelist()
                       if name.startswith(f"{RELEASE_ROOT}EFI/OC/")} & (unused - shipped))
    if left_out:
        lines += ["", f"<details><summary>{len(left_out)} drivers and tools of the release that BridgePatcher doesn't ship</summary>", "",
                  f"They're listed as unused in {MANUAL_SCRIPT}: " + ", ".join(code(name) for name in left_out), "", "</details>"]
    return [*lines, "", "**Not part of this update:**", "", *[f"- {what}: {why}" for what, why in NOT_COVERED]]


def update_constants(version: str) -> bytes:
    path = ROOT / CONSTANTS_FILE
    content = path.read_bytes().decode("utf-8")
    matches = list(OPENCORE_VERSION_RE.finditer(content))
    if len(matches) != 1:
        raise UpdateError(f"Expected one opencore_version_non_t2 in {CONSTANTS_FILE}, found {len(matches)}")
    start, end = matches[0].span(1)
    return (content[:start] + version + content[end:]).encode("utf-8")


def update(apply: bool) -> tuple[list, list, list, str, list]:
    """Returns (rows, warnings, notes, headline, Markdown lines with the changes in OpenCore). rows: (file, status, what changed)."""
    shipped = opencore_version()
    latest = github_api(f"repos/{REPO}/releases/latest")["tag_name"]
    resources, resource_changes, kept, commit = update_resources()
    resources_row = (RESOURCES_FILE, resources is not None, ", ".join(f"{code(PurePosixPath(name).name)} ({status})" for name, status in resource_changes))
    resources_text = describe_resources(resource_changes, commit) if resource_changes else []
    if version_tuple(shipped) > version_tuple(latest):
        if apply and resources is not None:
            (ROOT / RESOURCES_FILE).write_bytes(resources)
        return [resources_row], [], [
            (f"BridgePatcher ships a nightly build of OpenCore {shipped}, which {REPO} hasn't released yet "
             f"(latest release: {latest}). It's kept, and switched to the official {shipped} once that is out.")
        ], (f"OpenCore {shipped} (nightly) is newer than the latest release"
            + (", only OpenCanopy's images, labels and fonts are updated." if resource_changes else ".")), [
            *resources_text, "", "### Not updated, and why", "", "- OpenCore itself: the shipped nightly is newer than the latest release, see below",
            *[f"- In `{RESOURCES_FILE}`: {line}" for line in kept]]

    sources = {variant: OpenCoreSource("OpenCorePkg", {"repo": REPO}, latest, variant) for variant in VARIANTS}
    unused = unused_files()
    rows, new_files, added, same = [], {}, set(), {}

    for variant in VARIANTS:
        file = f"{OPENCORE_DIR}/OpenCore-{variant}.zip"
        content, changed, same[file], extra = update_bundle(sources[variant], variant, unused)
        added.update(extra)
        if content is not None:
            new_files[file] = content
        rows.append((file, content is not None, ", ".join(f"`{name}`" for name in changed)))

    singles = [(f"{OPENCORE_DIR}/{tool}{suffix}", f"Utilities/{tool}/{tool}{suffix}", check_utility)
               for tool in UTILITIES for suffix in ("", ".linux")]
    singles += [(local, remote, check_payload) for local, remote in SOURCES["OpenCorePkg"]["files"].items()]
    for local, remote, check in singles:
        path = ROOT / local
        if not path.is_file() or path.is_symlink():
            raise UpdateError(f"{local} is missing or not a regular file")
        data = read_release(sources["RELEASE"], remote, local)
        check(remote, data)
        if data != path.read_bytes():
            new_files[local] = data
        rows.append((local, local in new_files, ""))

    config, settings, config_warnings = update_config(sources["RELEASE"])
    if config is not None:
        new_files[CONFIG_FILE] = config
    rows.append((CONFIG_FILE, config is not None, ", ".join(code(name) for name in settings)))

    if resources is not None:
        new_files[RESOURCES_FILE] = resources
    rows.append(resources_row)

    if shipped != latest:
        new_files[CONSTANTS_FILE] = update_constants(latest)
    rows.append((CONSTANTS_FILE, shipped != latest, f"{shipped} → {latest}" if shipped != latest else ""))

    warnings = [f"OpenCore {latest} has `{name}`, which BridgePatcher doesn't ship. Add it to the OpenCore zips, "
                f"or to the unused files in {MANUAL_SCRIPT}." for name in sorted(added)] + config_warnings
    # Before writing: it reads when the shipped OpenCore was built
    changes = describe_changes(sources["RELEASE"], shipped, latest, warnings) if new_files.keys() - {RESOURCES_FILE} else []

    if settings:
        changes = ["", "### New settings in config.plist", "",
                   (f"OpenCore {latest} requires settings `{CONFIG_FILE}` didn't have: ocvalidate fails without them. They were added "
                   "switched off, unless a warning below says otherwise, so they change nothing until BridgePatcher uses them:"), "",
                   *[f"- {code(name)}: {code(' '.join(line.strip() for line in config_xml(value, 0)))}" for name, value in settings.items()], *changes]

    changes = [*resources_text, *changes, *describe_unchanged(sources["RELEASE"], rows, same, unused, kept)]

    # Only write once every file was found and checked, so OpenCore is never half updated
    if apply:
        for local, data in new_files.items():
            (ROOT / local).write_bytes(data)

    release = sources["RELEASE"].ref_label
    if not new_files:
        headline = f"OpenCore {release} is up to date."
    elif shipped != latest:
        headline = f"Updates OpenCore {shipped} to the official release {release}."
    elif any(OPENCORE_DIR in local for local in new_files):
        headline = f"Switches OpenCore {shipped} from a nightly build to the official release {release}."
    else:
        headline = f"Updates the files that belong to OpenCore {release}."
    return rows, warnings, [], headline, changes


def write_summary(path: str, rows: list, warnings: list, notes: list, headline: str, changes: list, apply: bool) -> None:
    outdated = "⬆️ updated" if apply else "⬆️ out of date"
    lines = ["## OpenCore update", "", headline]
    if rows:
        lines += ["", "| File | Status | Changed |", "|---|---|---|"]
        lines += [f"| {file} | {outdated if changed else '✅ up to date'} | {detail} |" for file, changed, detail in rows]
    lines += changes
    # Plain lines, not a quote block: the workflow reports every "> " line as a warning
    if notes:
        lines.append("")
        lines += [f"ℹ️ {note}" for note in notes]
    if warnings:
        lines += ["", "> [!WARNING]", "> Needs a maintainer:", ">"]
        lines += [f"> {warning}" for warning in warnings]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Update the shipped OpenCore from the latest OpenCorePkg release.")
    parser.add_argument("--check", action="store_true", help="only report, exit 1 if something is out of date")
    parser.add_argument("--summary", help="write a Markdown summary to this file")
    args = parser.parse_args()

    try:
        rows, warnings, notes, headline, changes = update(apply=not args.check)
    except CHECK_ERRORS as e:
        print(f"::error::OpenCore couldn't be updated, nothing was changed: {e}")
        return 2

    print(headline)
    for file, changed, detail in rows:
        print(f"{'out of date' if changed else 'up to date':<12} {file} {detail}".rstrip())
    for note in notes:
        print(f"NOTE: {note}")
    for warning in warnings:
        print(f"WARNING: {warning}")
    if args.summary:
        write_summary(args.summary, rows, warnings, notes, headline, changes, apply=not args.check)
    return 1 if args.check and any(changed for _, changed, _ in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
