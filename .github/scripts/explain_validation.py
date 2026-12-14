#!/usr/bin/env python3
"""
Lists and explains what made BridgePatcher's --validate mode fail, for the issues
validate-report.yml opens.

Reads the validate-result-<arch>/ folders .github/actions/validate uploads
(validate.log and result.json), finds every known kind of failure in the log and
writes:

  --json      {"failing": bool, "new_failing": bool, "archs": [{"arch", "passed",
               "exit_code", "findings": [...]}], "problems": [{"key", "title",
               "severity", "known", "new_subjects"}], "known_map": {key: [subjects]}}
  --markdown  the "What fails" part of the issue: one section per problem, what it
              means for users and where to fix it, with the Macs/files it hits.

For pull requests, --known takes the known_map of the problems main already has
(stored in main's report issue) and --known-ref how to link that issue ("#1061").
A problem counts as already on main if main has it for all the Macs/files it hits
here; it is marked as such, and new_failing only counts the others.

The log comes from a run of possibly untrusted code (a pull request), so it is only
read as text: nothing from it is executed, and everything that goes into the
Markdown is escaped (check_opencore._md / _code).

ocvalidate findings are explained with check_opencore.py's rules, so both checks
say the same about the same OpenCore problem.

Exit code: 0, also when problems are found (the report decides what to do).
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_opencore import NOISE_RE, RISK_LABELS, VERSION_RE, _classify, _code, _md

MAX_LOG_BYTES = 50 * 1024 * 1024
MAX_SUBJECTS = 40

# "[2026-12-14 03:49:00,123] [validation.py   ] [101 ]: message" when logging to a file
PREFIX_RE = re.compile(r"^\[[^\]]*\] \[[^\]]*\] \[[^\]]*\]: ")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

MODEL_RE = re.compile(r"^Validating (?:predefined|dumped) model: (\S+)")
FAILED_MODEL_RE = re.compile(r"^Validation failed for (?:predefined |dumped )?model: (\S+)")
SECOND_PASS = "Validating complex configurations..."
PASS_NAMES = {1: "default settings", 2: "every option on"}

ERROR, WARNING = "error", "warning"
# Never counted as "already on main": two unknown failures needn't be the same problem
UNKNOWN_TITLE = "Validation failed for a reason this report doesn't know"

# Problems the patcher logs itself, first match wins.
# (id, regex, severity, title, what it means, where to fix it). {0} is the regex's
# first group, filled in per occurrence as the subject.
RULES = [
    ("venv", r"^::error::\.bridgepatcher-venv can't start", ERROR,
     "The build environment can't start",
     ("`.bridgepatcher-venv/bin/python` couldn't run on this runner, so nothing was validated. The venv links "
     "to python.org's framework build in /Library/Frameworks; it is missing, a different version than "
     "`.python-version`, or the venv isn't universal2 any more."),
     "Check `.python-version` against `.bridgepatcher-venv/pyvenv.cfg`, or rebuild the venv (update-venv-packages.yml)."),
    ("integrity", r"^Payload integrity verification failed", ERROR,
     "Payload integrity check failed",
     ("The patcher refused to start because its payloads don't match their recorded checksums. A real install "
     "would stop here too: either a payload was changed without updating its checksum, or something was tampered with."),
     "Compare the changed files under `payloads/` with their recorded checksums."),
    ("patchtype", r"^Unknown PatchType: (.+)", ERROR,
     "Root patch set uses an unknown install type",
     ("A patch set in `sys_patch/patchsets` uses an install type the patcher doesn't know. Root patching would "
     "stop (or skip those files) on every Mac that gets this patch set."),
     "Use one of the `PatchType` values in `sys_patch/patchsets`."),
    ("framework-overwrite", r"^(.+?) used with .+? - framework overwrite is prohibited", ERROR,
     "A framework would be overwritten instead of merged",
     ("Overwriting a whole `.framework` replaces Apple's copy, including binaries and resources the patch doesn't "
     "carry. macOS then misses symbols it needs, which crashes apps and WindowServer or stops the Mac from "
     "finishing the boot after root patching."),
     "Install frameworks with `MERGE_SYSTEM_VOLUME` / `MERGE_DATA_VOLUME`, not an OVERWRITE type."),
    ("non-framework-merge", r"^(.+?) used with .+? - non-framework merge is prohibited", ERROR,
     "A file that isn't a framework would be merged",
     ("Merging is meant for `.framework` bundles: anything else should be overwritten so no old copy is left "
      "next to the patched one, otherwise macOS can load a mix of both. Exception: a folder inside a framework "
      "(e.g. `Versions/A` under `OpenCL.framework/Versions`, as in Dortania's `nvidia_kepler.py`) is merged on "
      "purpose - then the check in `support/validation.py` is wrong, not the patch set."),
     ("If the entry is a folder inside a `.framework`, fix the check in `support/validation.py` (it only looks at "
      "the entry's name, not its install directory). Otherwise use an OVERWRITE type for this file."),
     ),
    ("missing-source", r"^Failed to find source file: (.+)", ERROR,
     "A root patch file is missing from Universal-Binaries.dmg",
     ("A patch set wants to install this file, but it isn't in the PatcherSupportPkg payload. Root patching "
     "would fail on every Mac and macOS version that needs it - in the worst case after other files were "
     "already copied, leaving a half-patched system."),
     "Fix the path or macOS version in the patch set, or add the file to PatcherSupportPkg and bump its version in `constants.py`."),
    ("patchset-plist", r"^Failed to generate patchset plist", ERROR,
     "The root patch manifest couldn't be written",
     ("The patcher records what it installed in a plist so it can be undone and updated. If that fails, "
     "reverting root patches and automatic updates break."),
     "See the log lines before it, usually a value in the patch set that plistlib can't write."),
    ("download", r"^Failed to download Universal-Binaries\.dmg", ERROR,
     "Universal-Binaries.dmg couldn't be downloaded",
     ("Without the PatcherSupportPkg payload nothing about root patching could be validated. Users would get the "
     "same error when they root patch."),
     ("Check that the PatcherSupportPkg version in `constants.py` exists as a release with Universal-Binaries.dmg. "
     "If it does, it was a network problem - run the check again.")),
    ("mount", r"^Failed to mount Universal-Binaries\.dmg", ERROR,
     "Universal-Binaries.dmg couldn't be mounted",
     "The payload image is damaged, not a disk image, or uses another password. Root patching would fail the same way.",
     "Re-download it or check the PatcherSupportPkg release."),
    ("detach", r"^Failed to detach (.+?), it is still mounted", WARNING,
     "Universal-Binaries.dmg stayed mounted",
     ("Doesn't fail validation, but on a Mac a payload left mounted makes the next build fail with "
     "\"Resource busy\"."),
     "See the hdiutil output above it."),
    ("swallowed", r"^There was an unexpected error while validating the root patches", ERROR,
     "Root patch validation crashed (and the run still reported success)",
     ("`_validate_sys_patch()` in `support/validation.py` hit an exception and only logged it, so the root patch "
     "checks stopped partway and the exit code stays 0. Everything after the crash is unchecked."),
     "Fix the exception in the stack trace below it."),
    ("unknown-model", r"^- Model '([^']+)' is not a Mac model BridgePatcher has SMBIOS data for", ERROR,
     "EFI builder doesn't know a model",
     "A model in `model_array.SupportedSMBIOS` or the example dumps has no SMBIOS data, so no EFI can be built for it.",
     "Add the model to `datasets/smbios_data.py`, or remove it from the supported list."),
    ("length", r"^LENGTH ISSUE in '([^']*)'", ERROR,
     "Kernel patch with Find/Replace of different length",
     ("OpenCore only applies a patch whose Find and Replace are the same length. This one would be skipped, so "
     "the fix it carries is missing - on Macs that need it, that's a kernel panic."),
     "Make Find, Replace (and their masks) the same length."),
    ("crash", r"^Whoops, the app crashed", ERROR,
     "The patcher crashed",
     ("BridgePatcher stopped with an unhandled error, so everything after it is unchecked. Users would see the "
     "same crash. The exception is listed separately below."),
     "Fix the exception from the stack trace."),
    ("efi-error", r"^(?:Whoops, .*|Your OpenCore EFI for (\S+) is not ready.*|CRITICAL: .*|Critical: .*|Function Error.*|.* failed (?:due to|because of) the following error:?)$",
     ERROR,
     "EFI builder error",
     "Building an EFI stopped with an error. Users of the affected Macs would get no EFI or an incomplete one.",
     "See the error and stack trace in the log."),
]
MODEL_RULES = ("unknown-model", "length", "efi-error")
RULES = [(rid, re.compile(rx), sev, title, why, fix) for rid, rx, sev, title, why, fix in RULES]


def _lines(folder: Path) -> list:
    log = folder / "validate.log"
    if not log.is_file():
        return []
    data = log.read_bytes()[-MAX_LOG_BYTES:]
    return [PREFIX_RE.sub("", ANSI_RE.sub("", line)).rstrip()
            for line in data.decode("utf-8", errors="replace").splitlines()]


def _tracebacks(lines: list) -> list:
    """Every Python traceback: (exception line, innermost File line)."""
    found = []
    for i, line in enumerate(lines):
        if line.strip() != "Traceback (most recent call last):":
            continue
        where, j = None, i + 1
        while j < len(lines) and (lines[j].startswith(" ") or not lines[j].strip()):
            if lines[j].strip().startswith("File "):
                where = lines[j].strip()
            j += 1
        if j < len(lines):
            found.append((lines[j].strip(), where))
    return found


def explain(folder: Path) -> dict:
    try:
        result = json.loads((folder / "result.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        result = {}
    arch = re.sub(r"[^A-Za-z0-9_-]", "", str(result.get("arch") or folder.name.removeprefix("validate-result-")))[:20]
    exit_code = result.get("exit_code") if isinstance(result.get("exit_code"), int) else None
    lines = _lines(folder)

    version = "the shipped version"
    for line in lines:
        m = VERSION_RE.search(line)
        if m:
            version = m.group(1)
            break

    findings = {}

    def add(key, severity, title, why, fix, subject, detail=None):
        f = findings.setdefault(key, {"severity": severity, "title": title, "why": why, "fix": fix,
                                      "detail": detail, "subjects": []})
        if subject and subject not in f["subjects"]:
            f["subjects"].append(subject)

    # ocvalidate: the output follows "Validation failed for model: X" as
    # "Standard Output:" / indented lines, until "Standard Error:" or the next model
    pass_no, model, in_output = 1, None, False
    for line in lines:
        if line == SECOND_PASS:
            pass_no = 2
        m = MODEL_RE.match(line)
        if m:
            model, in_output = m.group(1), False
            continue
        m = FAILED_MODEL_RE.match(line)
        if m:
            model = m.group(1)
            add(("ocvalidate-model",), ERROR, "ocvalidate rejects the generated config.plist", (
                "OpenCore's own config checker found problems in the EFI BridgePatcher builds for these Macs. "
                "Each one is explained below."), "Fix the EFI builder or the config template for the entries below.",
                f"{model} ({PASS_NAMES[pass_no]})")
            continue
        stripped = line.strip()
        if stripped == "Standard Output:":
            in_output = model is not None
            continue
        if stripped.startswith(("Standard Error:", "Command:", "Return Code:")):
            in_output = False
            continue
        if in_output and stripped and not NOISE_RE.match(stripped):
            c = _classify(stripped, {}, version)
            severity = ERROR if c["risk"] in ("kernel-panic", "no-boot") else WARNING
            # subject and cause can quote the log: escaped here, the rest of the text is ours
            add(("ocvalidate", c["detail"]), severity, f"OpenCore: {_md(c['subject'], 200)} ({RISK_LABELS[c['risk']]})",
                _md(c["cause"], 1500), "Fix what the EFI builder writes for this entry.",
                f"{model} ({PASS_NAMES[pass_no]})", detail=c["detail"])
            continue

        for rid, rx, severity, title, why, fix in RULES:
            m = rx.match(stripped)
            if m:
                subject = next((g for g in m.groups() if g), None)
                # EFI builder messages belong to the model being built when they were logged
                if not subject and rid in MODEL_RULES and model:
                    subject = f"{model} ({PASS_NAMES[pass_no]})"
                add((rid,), severity, title, why, fix, subject, detail=stripped if rid == "efi-error" else None)
                break

    for exc, where in _tracebacks(lines):
        add(("traceback", exc), ERROR, "Python exception", (
            "The patcher raised an exception it didn't handle here. If this is the crash that ended the run, "
            "everything after it is unchecked; users would see the same crash."),
            "Fix the code at the location listed under Affected.", where, detail=exc)

    findings = list(findings.values())
    passed = exit_code == 0
    if not passed and not any(f["severity"] == ERROR for f in findings):
        findings.append({"severity": ERROR, "title": UNKNOWN_TITLE,
                         "why": f"The run ended with exit code {exit_code if exit_code is not None else 'unknown'}, "
                                "but no known problem was found in the log. See the log below.",
                         "fix": "If this happens again, add the message to RULES in `.github/scripts/explain_validation.py`.",
                         "detail": None, "subjects": []})
    # Errors first, otherwise in the order they appear in the log
    findings.sort(key=lambda f: f["severity"] != ERROR)
    return {"arch": arch or "?", "passed": passed, "exit_code": exit_code, "findings": findings}


def merge(archs: list, known: dict) -> list:
    """One entry per problem across architectures, with its key and whether main has it."""
    merged = {}
    for a in archs:
        for f in a["findings"]:
            key = hashlib.sha256(f"{f['title']}\0{f['detail'] or ''}".encode()).hexdigest()[:16]
            m = merged.setdefault(key, dict(f, key=key, subjects=[], archs=[]))
            m["archs"].append(a["arch"])
            m["subjects"] += [s for s in f["subjects"] if s not in m["subjects"]]
    for m in merged.values():
        on_main = known.get(m["key"])
        m["new_subjects"] = [s for s in m["subjects"] if on_main is None or s not in on_main]
        m["known"] = on_main is not None and not m["new_subjects"] and m["title"] != UNKNOWN_TITLE
    return list(merged.values())


def to_markdown(merged: list, known_ref: str = "main") -> str:
    if not merged:
        return ""
    errors = sum(1 for f in merged if f["severity"] == ERROR)
    known = sum(1 for f in merged if f["known"])
    out = [f"## What fails ({errors} problem(s), {len(merged) - errors} warning(s)"
           + (f", {known} already on main" if known else "") + ")", ""]

    def tag(f):
        if f["known"]:
            return f" - _already on main ({known_ref})_"
        if f["subjects"] != f["new_subjects"]:
            return f" - _on main ({known_ref}) too, but new here for {len(f['new_subjects'])} more_"
        return ""

    # title, why and fix are this script's own text (log parts escaped when added);
    # detail and subjects come from the log and are escaped here
    out += [f"{i}. {'❌' if f['severity'] == ERROR else '⚠️'} {f['title']}{tag(f)}"
            for i, f in enumerate(merged, 1)]
    for i, f in enumerate(merged, 1):
        out += ["", f"### {i}. {'❌' if f['severity'] == ERROR else '⚠️'} {f['title']}", ""]
        if f["known"]:
            out += [f"> [!NOTE]\n> Already fails on main ({known_ref}) - not caused by this change.", ""]
        if f["detail"]:
            out += [_code(f["detail"]), ""]
        out += [f"**What it means:** {f['why']}", "", f"**Where to fix it:** {f['fix']}", ""]
        if f["subjects"]:
            shown = f["subjects"][:MAX_SUBJECTS]
            more = f" and {len(f['subjects']) - MAX_SUBJECTS} more" if len(f["subjects"]) > MAX_SUBJECTS else ""
            out += ["**Affected:** " + ", ".join(_code(s) for s in shown) + more, ""]
            if not f["known"] and f["subjects"] != f["new_subjects"]:
                out += ["**New here (not on main):** " + ", ".join(_code(s) for s in f["new_subjects"][:MAX_SUBJECTS]), ""]
        out += [f"_Found on: {', '.join(f['archs'])}_"]
    return "\n".join(out) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("results", help="folder with the validate-result-<arch>/ folders")
    parser.add_argument("--json", required=True)
    parser.add_argument("--markdown", required=True)
    parser.add_argument("--known", help="JSON file with main's known_map")
    parser.add_argument("--known-ref", default="main", help='how to link main\'s issue, e.g. "#1061"')
    args = parser.parse_args()

    known = {}
    if args.known:
        try:
            data = json.loads(Path(args.known).read_text(encoding="utf-8"))
            known = {str(k): [str(s) for s in v] for k, v in data.items() if isinstance(v, list)}
        except (OSError, ValueError, AttributeError):
            known = {}
    known_ref = args.known_ref if re.fullmatch(r"#\d+|main", args.known_ref) else "main"

    folders = sorted(p for p in Path(args.results).glob("validate-result-*") if p.is_dir())
    archs = [explain(p) for p in folders]
    merged = merge(archs, known)
    failing = any(not a["passed"] or any(f["severity"] == ERROR for f in a["findings"]) for a in archs)
    # A failed run whose only errors main has too isn't new. A failed exit without any
    # error found is always listed as an (unknown) error, so it is covered here.
    new_failing = any(f["severity"] == ERROR and not f["known"] for f in merged)
    Path(args.json).write_text(json.dumps({
        "failing": failing,
        "new_failing": new_failing,
        "archs": archs,
        "problems": [{"key": f["key"], "title": f["title"], "severity": f["severity"], "known": f["known"],
                      "new_subjects": f["new_subjects"]} for f in merged],
        "known_map": {f["key"]: f["subjects"] for f in merged},
    }, indent=2), encoding="utf-8")
    Path(args.markdown).write_text(to_markdown(merged, known_ref), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
