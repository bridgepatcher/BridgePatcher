"""
check_kext_licenses.py: make sure the app ships the license notices of its open-source kexts
and of the other open-source software it ships as compiled code (licenses/software.json).

BSD licenses require binary redistributions to reproduce the copyright notice, the
conditions and the disclaimer "in the documentation and/or other materials provided with
the distribution"; the GPL additionally requires the source to be available. The kexts in
payloads/Kexts ship inside the app as plain .zip files without any of that, so the notices
are collected in THIRD-PARTY-NOTICES.txt, which BridgePatcher-GUI.spec bundles next to
LICENSE.txt.

licenses/kexts.json classifies every kext archive tracked under payloads/Kexts:
  open_source   license text in licenses/<file>, reproduced in THIRD-PARTY-NOTICES.txt
  not_checked   proprietary (Apple), BridgePatcher's/Dortania's own (LICENSE.txt covers
                them) or published without any license: nothing to reproduce, so only
                the classification itself is required

Checks:
  1. every kext archive under payloads/Kexts is classified exactly once. A pattern that
     no longer matches any archive (the kext was removed) is only a warning: --write
     drops it from the manifest (and the whole entry once it has no pattern left), and
     kext-license-prune.yml does that on main by itself
  2. open_source entries: the license file exists and is the declared kind of license
     (BSD-2/3-Clause conditions, GPL 2.0 text), has a copyright line (BSD), and GPL
     entries say where the source is; the named kext is in each archive and has a version
  3. THIRD-PARTY-NOTICES.txt is exactly what the manifest generates (so an updated kext
     version or a new open-source kext can't ship without its notice)
  4. BridgePatcher-GUI.spec still bundles THIRD-PARTY-NOTICES.txt into the app
  5. licenses/software.json (open-source software other than kexts, e.g. curl_cffi in the
     app and curl-impersonate in the installer package): every entry has a license file
     in licenses/ that is the declared kind of license, reproduced in THIRD-PARTY-NOTICES.txt.
     Its copyright_notices (bundled components that aren't open source, e.g.
     PatcherSupportPkg) only need a text with a copyright line, reproduced there too
  6. an app that bundles PatcherSupportPkg's Universal-Binaries.dmg lists its copyright notice

Files are only read, never imported or executed, so a pull request's files can be
checked safely by the base branch's copy of this script.

Usage:
  check_kext_licenses.py [repo-root]           check (default: current directory)
  check_kext_licenses.py --write [repo-root]   drop stale manifest entries and
                                               regenerate THIRD-PARTY-NOTICES.txt
"""

import ast
import fnmatch
import json
import os
import plistlib
import re
import sys
import zipfile
from pathlib import Path, PurePosixPath

MANIFEST_PATH = "licenses/kexts.json"
SOFTWARE_PATH = "licenses/software.json"
NOTICES_PATH = "THIRD-PARTY-NOTICES.txt"
SPEC_PATH = "BridgePatcher-GUI.spec"
KEXTS_DIR = "payloads/Kexts"
LICENSES_DIR = "licenses/"
PSP_NAME = "PatcherSupportPkg"
PSP_IMAGE = "Universal-Binaries.dmg"
PSP_NOTICE_MISSING = "PatcherSupportPkg's copyright notice is missing"

MAX_PLIST_BYTES = 1024 * 1024   # an Info.plist is a few KB; don't inflate anything bigger
MAX_LICENSE_BYTES = 256 * 1024

BSD_REQUIRED = {
    "BSD-2-Clause": [
        "Redistribution and use in source and binary forms",
        "Redistributions of source code must retain the above copyright notice",
        "Redistributions in binary form must reproduce the above copyright notice",
    ],
    "BSD-3-Clause": [
        "Redistribution and use in source and binary forms",
        "Redistributions of source code must retain the above copyright notice",
        "Redistributions in binary form must reproduce the above copyright notice",
        "Neither the name",  # "Neither the name of ..." or e.g. Zstandard's "Neither the name Facebook, ..."
    ],
}
GPL_REQUIRED = {
    "GPL-2.0": ["GNU GENERAL PUBLIC LICENSE", "Version 2, June 1991"],
}
KNOWN_LICENSES = set(BSD_REQUIRED) | set(GPL_REQUIRED)
# Further licenses of licenses/software.json, by a phrase of their text
OTHER_REQUIRED = {
    "MIT": ["Permission is hereby granted, free of charge"],
    "Apache-2.0": ["Apache License", "Version 2.0"],
    "curl": ["Permission to use, copy, modify, and distribute this software"],
    "Zlib": ["This software is provided 'as-is'"],
}
SOFTWARE_LICENSES = KNOWN_LICENSES | set(OTHER_REQUIRED)

COPYRIGHT_RE = re.compile(r"^\s*Copyright\s*(\(c\)|©)?\s*\d{4}", re.IGNORECASE | re.MULTILINE)
VERSION_RE = re.compile(r"^[0-9A-Za-z.\-_]{1,32}$")


def squash(text: str) -> str:
    """Whitespace-insensitive comparison (licenses wrap lines differently)."""
    return re.sub(r"\s+", " ", text).strip()


def kext_archives(root: Path, errors: list) -> list:
    """Every .zip under payloads/Kexts, as repo-relative POSIX paths. Symlinks are refused."""
    base = root / KEXTS_DIR
    found = []
    if not base.is_dir():
        errors.append((KEXTS_DIR, f"{KEXTS_DIR} is missing"))
        return found
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        for name in filenames:
            if not name.lower().endswith(".zip"):
                continue
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                errors.append((rel, "kext archive is a symlink"))
                continue
            found.append(rel)
    return sorted(found)


def load_manifest(root: Path, errors: list):
    path = root / MANIFEST_PATH
    if not path.is_file():
        errors.append((MANIFEST_PATH, f"{MANIFEST_PATH} is missing"))
        return None
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        errors.append((MANIFEST_PATH, f"not valid JSON: {error}"))
        return None
    if not isinstance(manifest, dict) or not isinstance(manifest.get("open_source"), list) or not isinstance(manifest.get("not_checked"), list):
        errors.append((MANIFEST_PATH, 'needs an "open_source" and a "not_checked" list'))
        return None
    return manifest


def kext_version(root: Path, archive: str, kext: str) -> str | None:
    """CFBundleShortVersionString of <kext>/Contents/Info.plist inside the archive (top level or one folder down)."""
    try:
        with zipfile.ZipFile(root / archive) as zip_file:
            for info in zip_file.infolist():
                parts = PurePosixPath(info.filename).parts
                if len(parts) < 3 or parts[-2:] != ("Contents", "Info.plist") or parts[-3] != kext or len(parts) > 4:
                    continue
                if info.file_size > MAX_PLIST_BYTES:
                    return None
                plist = plistlib.loads(zip_file.read(info))
                version = plist.get("CFBundleShortVersionString") if isinstance(plist, dict) else None
                return version if isinstance(version, str) and VERSION_RE.match(version) else None
    except (zipfile.BadZipFile, OSError, ValueError, plistlib.InvalidFileException):
        return None
    return None


def read_license(root: Path, rel: str, errors: list, where: str) -> str | None:
    if not isinstance(rel, str) or not rel.startswith(LICENSES_DIR) or ".." in PurePosixPath(rel).parts:
        errors.append((MANIFEST_PATH, f"{where}: license_file must be a file in {LICENSES_DIR}"))
        return None
    path = root / rel
    if path.is_symlink() or not path.is_file():
        errors.append((rel, f"{where}: license file is missing"))
        return None
    if path.stat().st_size > MAX_LICENSE_BYTES:
        errors.append((rel, f"{where}: license file is unexpectedly large"))
        return None
    try:
        return path.read_text(encoding="utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError:
        errors.append((rel, f"{where}: license file isn't UTF-8 text"))
        return None


def json_spans(text: str) -> tuple[dict, list]:
    """Containers ({start: (end, children)}) and string literals ([(start, end, parent)]) of a JSON text.

    Children are (start, end) of every value directly inside a container (and the keys of objects).
    """
    containers, strings, stack = {}, [], []
    index = 0
    while index < len(text):
        char = text[index]
        if char == '"':
            end = index + 1
            while text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            if stack:
                stack[-1][1].append((index, end + 1))
            strings.append((index, end + 1, stack[-1][0] if stack else None))
            index = end + 1
            continue
        if char in "[{":
            if stack:
                stack[-1][1].append((index, None))
            stack.append((index, []))
        elif char in "]}":
            start, children = stack.pop()
            containers[start] = (index + 1, children)
            if stack:
                stack[-1][1][-1] = (start, index + 1)
        index += 1
    return containers, strings


def remove_json_value(text: str, start: int, end: int) -> str:
    """Remove one array item or object from a JSON text, with the comma that separates it."""
    before = text[:start].rstrip()
    if before.endswith(","):
        return before[:-1] + text[end:]
    after = text[end:].lstrip()
    if after.startswith(","):
        return text[:start] + after[1:].lstrip()
    return before + text[end:].lstrip()


def prune_manifest(text: str, stale: list) -> str:
    """Remove stale archive patterns from licenses/kexts.json, and entries left without any.

    Works on the text, so the rest of the file keeps its formatting.
    """
    for section, index, pattern in stale:
        containers, strings = json_spans(text)
        literal = json.dumps(pattern)
        hits = [(start, end, parent) for start, end, parent in strings if text[start:end] == literal]
        if len(hits) != 1:
            raise ValueError(f"can't find {pattern!r} exactly once in {MANIFEST_PATH}")
        start, end, array = hits[0]
        if len(containers[array][1]) > 1:
            text = remove_json_value(text, start, end)
            continue
        # Last pattern of the entry: drop the whole entry (the object around the "archives" array)
        entry = max(s for s, (e, _) in containers.items() if s < array and e > containers[array][0] and text[s] == "{")
        text = remove_json_value(text, entry, containers[entry][0])
    return text


def analyse(root: Path, errors: list, stale: list | None = None, removed: list | None = None) -> list:
    """Run checks 1 and 2. Returns the open-source components for the notices file.

    Patterns that match no archive any more are added to stale as (section, index, pattern),
    the names of open-source components left without any archive to removed.
    """
    stale = [] if stale is None else stale
    removed = [] if removed is None else removed
    archives = kext_archives(root, errors)
    manifest = load_manifest(root, errors)
    if manifest is None:
        return []

    entries = []   # (label, patterns, component or None)
    components = []
    for index, item in enumerate(manifest["open_source"]):
        where = f"open_source[{index}]"
        if not isinstance(item, dict):
            errors.append((MANIFEST_PATH, f"{where} is not an object"))
            continue
        name = item.get("name")
        where = f"open_source {name!r}" if isinstance(name, str) else where
        missing = [key for key in ("name", "kext", "archives", "license", "license_file", "source") if not item.get(key)]
        if missing:
            errors.append((MANIFEST_PATH, f"{where}: missing {', '.join(missing)}"))
            continue
        if item["license"] not in KNOWN_LICENSES:
            errors.append((MANIFEST_PATH, f"{where}: unknown license {item['license']!r} (known: {', '.join(sorted(KNOWN_LICENSES))})"))
            continue
        if not isinstance(item["archives"], list) or not all(isinstance(p, str) for p in item["archives"]):
            errors.append((MANIFEST_PATH, f"{where}: archives must be a list of patterns"))
            continue
        component = dict(item, matched=[], versions=set())
        components.append(component)
        entries.append((where, item["archives"], component, ("open_source", index)))

    for index, item in enumerate(manifest["not_checked"]):
        where = f"not_checked[{index}]"
        if not isinstance(item, dict) or not item.get("reason") or not isinstance(item.get("archives"), list) \
                or not all(isinstance(p, str) for p in item["archives"]):
            errors.append((MANIFEST_PATH, f"{where}: needs a reason and a list of archive patterns"))
            continue
        entries.append((f"not_checked ({item['reason']})", item["archives"], None, ("not_checked", index)))

    # 1. Classification
    pattern_hits = {}
    for archive in archives:
        owners = [(label, pattern, component)
                  for label, patterns, component, _ in entries
                  for pattern in patterns if fnmatch.fnmatchcase(archive, pattern)]
        for label, pattern, _ in owners:
            pattern_hits[(label, pattern)] = pattern_hits.get((label, pattern), 0) + 1
        if not owners:
            errors.append((archive, (f"kext archive isn't classified in {MANIFEST_PATH}: add it to open_source (with its license) "
                                     "or to not_checked (Apple, BridgePatcher's own, or no license)")))
        elif len({label for label, _, _ in owners}) > 1:
            errors.append((archive, "kext archive is classified more than once: " + "; ".join(sorted({label for label, _, _ in owners}))))
        elif owners[0][2] is not None:
            owners[0][2]["matched"].append(archive)

    for label, patterns, _, (section, index) in entries:
        for pattern in patterns:
            if not pattern.startswith(KEXTS_DIR + "/"):
                errors.append((MANIFEST_PATH, f"{label}: pattern {pattern!r} is outside {KEXTS_DIR}"))
            elif (label, pattern) not in pattern_hits:
                stale.append((section, index, pattern))

    # A removed kext has no notice to ship any more
    removed.extend(component["name"] for component in components if not component["matched"])
    components = [component for component in components if component["matched"]]

    # 2. Open-source components
    for component in components:
        where = f"open_source {component['name']!r}"
        text = read_license(root, component["license_file"], errors, where)
        if text is not None:
            component["text"] = text
            flat = squash(text)
            required = BSD_REQUIRED.get(component["license"]) or GPL_REQUIRED.get(component["license"])
            absent = [phrase for phrase in required if squash(phrase) not in flat]
            if absent:
                errors.append((component["license_file"], f"{where}: doesn't look like {component['license']} (missing: {absent[0]!r})"))
            if component["license"] in BSD_REQUIRED and not COPYRIGHT_RE.search(text):
                errors.append((component["license_file"], f"{where}: no copyright line - BSD requires reproducing it"))
        if component["license"] in GPL_REQUIRED and "{version}" not in component.get("source_for_version", ""):
            errors.append((MANIFEST_PATH, f"{where}: GPL code needs source_for_version (URL of the exact source, with {{version}})"))
        for archive in component["matched"]:
            version = kext_version(root, archive, component["kext"])
            if version is None:
                errors.append((archive, f"{where}: {component['kext']} with a readable version not found in the archive"))
            else:
                component["versions"].add(version)

    return sorted((c for c in components if "text" in c), key=lambda c: c["name"].lower())


def analyse_software(root: Path, errors: list) -> tuple[list, list]:
    """Run check 5. Returns the components and copyright notices of licenses/software.json for the notices file."""
    path = root / SOFTWARE_PATH
    if not path.is_file():
        errors.append((SOFTWARE_PATH, f"{SOFTWARE_PATH} is missing"))
        return [], []
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        errors.append((SOFTWARE_PATH, f"not valid JSON: {error}"))
        return [], []
    if not isinstance(manifest, dict) or not isinstance(manifest.get("components"), list):
        errors.append((SOFTWARE_PATH, 'needs a "components" list'))
        return [], []
    # Older releases (release_audit.py) don't have the list: check_psp_notice reports that
    if not isinstance(manifest.get("copyright_notices", []), list):
        errors.append((SOFTWARE_PATH, '"copyright_notices" has to be a list'))
        return [], []

    components, copyright_notices, names = [], [], set()
    items = [("components", index, item) for index, item in enumerate(manifest["components"])]
    items += [("copyright_notices", index, item) for index, item in enumerate(manifest.get("copyright_notices", []))]
    for section, index, item in items:
        open_source = section == "components"
        where = f"{SOFTWARE_PATH} {section}[{index}]"
        if not isinstance(item, dict):
            errors.append((SOFTWARE_PATH, f"{where} is not an object"))
            continue
        keys = ("name", "license", "license_file", "source", "shipped_in") if open_source else ("name", "license_file", "source", "shipped_in")
        missing = [key for key in keys if not isinstance(item.get(key), str) or not item[key]]
        if missing:
            errors.append((SOFTWARE_PATH, f"{where}: missing {', '.join(missing)}"))
            continue
        where = f"software {item['name']!r}"
        if item["name"].lower() in names:
            errors.append((SOFTWARE_PATH, f"{where}: listed more than once"))
            continue
        names.add(item["name"].lower())
        if open_source and item["license"] not in SOFTWARE_LICENSES:
            errors.append((SOFTWARE_PATH, f"{where}: unknown license {item['license']!r} (known: {', '.join(sorted(SOFTWARE_LICENSES))})"))
            continue
        text = read_license(root, item["license_file"], errors, where)
        if text is None:
            continue
        if not open_source:
            if not COPYRIGHT_RE.search(text):
                errors.append((item["license_file"], f"{where}: no copyright line"))
                continue
            copyright_notices.append(dict(item, text=text))
            continue
        flat = squash(text)
        required = BSD_REQUIRED.get(item["license"]) or GPL_REQUIRED.get(item["license"]) or OTHER_REQUIRED[item["license"]]
        absent = [phrase for phrase in required if squash(phrase) not in flat]
        if absent:
            errors.append((item["license_file"], f"{where}: doesn't look like {item['license']} (missing: {absent[0]!r})"))
            continue
        components.append(dict(item, text=text))
    return components, copyright_notices


def version_key(version: str):
    return [int(part) if part.isdigit() else part for part in re.split(r"[.\-_]", version)]


def render_notices(components: list, software: list, copyright_notices: list) -> str:
    rule = "-" * 78
    out = [
        "BridgePatcher - third-party notices",
        "=" * 35,
        "",
        "BridgePatcher includes the open-source kernel extensions (kexts) and the other",
        "open-source software listed below. Each one is distributed under its own license,",
        "reproduced in full below.",
        "Apple's kexts and kexts published without a license are not listed here.",
        "BridgePatcher's own license terms are in LICENSE.txt.",
        "",
        f"This file is generated from {MANIFEST_PATH} and {SOFTWARE_PATH} by .github/scripts/check_kext_licenses.py --write.",
        "",
        "Contents:",
    ]
    for component in components:
        versions = ", ".join(sorted(component["versions"], key=version_key))
        out.append(f"  - {component['name']} {versions} ({component['license']})")
    if software:
        out += ["", "Other software:"]
        for component in software:
            out.append(f"  * {component['name']} ({component['license']}): {component['shipped_in']}")
    if copyright_notices:
        out += ["", "Not open source, listed with their own copyright notice. The rights to these files stay",
                "with their respective authors, BridgePatcher claims none of them as its own:"]
        for component in copyright_notices:
            out.append(f"  * {component['name']}: {component['shipped_in']}")
    for component in components:
        versions = sorted(component["versions"], key=version_key)
        out += ["", rule, f"{component['name']} {', '.join(versions)}", f"License: {component['license']}",
                f"Project: {component['source']}"]
        if component["license"] in GPL_REQUIRED and "{version}" in str(component.get("source_for_version", "")):
            for version in versions:
                out.append(f"Complete corresponding source code for {version}: {component['source_for_version'].format(version=version)}")
        out += [rule, "", component["text"].strip("\n")]
    for component in software:
        out += ["", rule, component["name"], f"License: {component['license']}", f"Project: {component['source']}",
                f"Shipped in: {component['shipped_in']}", rule, "", component["text"].strip("\n")]
    for component in copyright_notices:
        out += ["", rule, component["name"], f"Project: {component['source']}",
                f"Shipped in: {component['shipped_in']}", rule, "", component["text"].strip("\n")]
    return "\n".join(out) + "\n"


def without_removed(notices: str, removed: list) -> str:
    """THIRD-PARTY-NOTICES.txt minus the parts of components whose kexts were removed."""
    rule = "-" * 78
    for name in removed:
        notices = "".join(line for line in notices.splitlines(keepends=True) if not line.startswith(f"  - {name} "))
        start = notices.find(f"\n\n{rule}\n{name} ")
        if start != -1:
            end = notices.find(f"\n\n{rule}\n", start + 2)
            notices = notices[:start] + (notices[end:] if end != -1 else "\n")
    return notices


def check_psp_notice(root: Path, copyright_notices: list, errors: list) -> None:
    """Run check 6. release_audit.py knows the finding by PSP_NOTICE_MISSING."""
    path = root / SPEC_PATH
    if any(item["name"] == PSP_NAME for item in copyright_notices) or not path.is_file():
        return
    if PSP_IMAGE in path.read_text(encoding="utf-8"):
        errors.append((SOFTWARE_PATH, f"{PSP_NOTICE_MISSING} ({PSP_IMAGE} is bundled, its LICENSE.txt isn't reproduced)"))


def check_spec(root: Path, errors: list) -> None:
    path = root / SPEC_PATH
    if not path.is_file():
        errors.append((SPEC_PATH, f"Build spec is missing, can't confirm {NOTICES_PATH} is shipped in the app"))
        return
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=SPEC_PATH)
    except SyntaxError as error:
        errors.append((SPEC_PATH, f"Build spec can't be parsed: {error}"))
        return
    # Only real code counts: a commented-out line isn't in the AST.
    if not any(isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.endswith(NOTICES_PATH)
               for node in ast.walk(tree)):
        errors.append((SPEC_PATH, f"{NOTICES_PATH} is not bundled into the app (BSD: notices must ship with the binaries)"))


def main() -> int:
    args = sys.argv[1:]
    write = "--write" in args
    args = [a for a in args if a != "--write"]
    root = Path(args[0] if args else ".").resolve()

    errors: list = []
    stale: list = []
    removed: list = []
    components = analyse(root, errors, stale, removed)
    software, copyright_notices = analyse_software(root, errors)
    notices = render_notices(components, software, copyright_notices) if components else ""

    if write:
        if errors:
            for file, message in errors:
                print(f"error: {file}: {message}")
            print(f"Not writing {MANIFEST_PATH} or {NOTICES_PATH} until the errors above are fixed.")
            return 1
        if stale and not kext_archives(root, []):
            print(f"error: no kext archive under {KEXTS_DIR} at all, not dropping every entry of {MANIFEST_PATH}.")
            return 1
        if stale:
            manifest_path = root / MANIFEST_PATH
            text = manifest_path.read_text(encoding="utf-8")
            try:
                manifest_path.write_text(prune_manifest(text, stale), encoding="utf-8")
                check: list = []
                after: list = []
                if analyse(root, check, after) != components or check or after:
                    raise ValueError("the pruned manifest doesn't check out")
            except (ValueError, KeyError, IndexError) as error:
                print(f"error: {MANIFEST_PATH}: couldn't drop the stale entries ({error}), remove them by hand:")
                for section, _, pattern in stale:
                    print(f"  {section}: {pattern}")
                manifest_path.write_text(text, encoding="utf-8")
                return 1
            for section, _, pattern in stale:
                print(f"{MANIFEST_PATH}: dropped stale {section} pattern {pattern!r} (no such kext archive any more)")
        (root / NOTICES_PATH).write_text(notices, encoding="utf-8")
        print(f"Wrote {NOTICES_PATH} ({len(components)} kexts, {len(software)} other components, {len(copyright_notices)} copyright notices)")
        return 0

    notices_path = root / NOTICES_PATH
    if not notices_path.is_file() or notices_path.is_symlink():
        errors.append((NOTICES_PATH, f"{NOTICES_PATH} is missing - run: python3 .github/scripts/check_kext_licenses.py --write"))
    elif components and without_removed(notices_path.read_text(encoding="utf-8").replace("\r\n", "\n"), removed) != notices:
        errors.append((NOTICES_PATH, (f"{NOTICES_PATH} is out of date (a kext or license changed) - run: "
                                      "python3 .github/scripts/check_kext_licenses.py --write")))
    check_spec(root, errors)
    if not any(file.startswith((SOFTWARE_PATH, LICENSES_DIR + PSP_NAME)) for file, _ in errors):
        check_psp_notice(root, copyright_notices, errors)

    summary = ["## 📜 Open-source kext licenses", ""]
    if stale:
        summary += [(f"⚠️ {len(stale)} manifest pattern(s) match no kext archive any more (kext removed). "
                     "On main, kext-license-prune.yml drops them by itself; locally: "
                     "`python3 .github/scripts/check_kext_licenses.py --write`"), ""]
        for section, _, pattern in stale:
            print(f"::warning file={MANIFEST_PATH}::{section}: pattern {pattern!r} matches no kext archive any more "
                  "(kext removed) - dropped automatically on main, or run check_kext_licenses.py --write")
            summary.append(f"- `{section}`: `{pattern}`")
        summary.append("")
    if errors:
        summary += [f"❌ {len(errors)} problem(s) found:", ""]
        for file, message in errors:
            print(f"::error file={file}::{message}")
            summary.append(f"- `{file}`: {message}")
    else:
        summary.append(f"✅ All kext archives are classified, and the notices of {len(components)} open-source kexts and "
                       f"{len(software)} other open-source components are in {NOTICES_PATH}, which is bundled into the app.")
        print(f"Kext licenses: all checks passed ({len(components)} open-source kexts, {len(software)} other open-source components)")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as file:
            file.write("\n".join(summary) + "\n")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
