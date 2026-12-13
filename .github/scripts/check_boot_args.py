#!/usr/bin/env python3
"""
check_boot_args.py: check that the boot-args the EFI builder writes fit.

boot.efi hands boot-args to the kernel in boot_args->CommandLine, a fixed
1024-byte buffer including the terminating NUL (BOOT_LINE_LENGTH in OpenCorePkg
Include/Apple/IndustryStandard/AppleBootArgs.h). Anything longer gets cut off,
possibly in the middle of an argument, so a kext or the kernel can read a wrong
value or miss an argument it needs - which can end in a kernel panic.
OpenCore uses the same limit and silently refuses to append its picker hotkey
arguments (-v, -no_compat_check, kcsuffix=release, slide=0;
OcBootManagementLib/HotKeySupport.c) once there's no room left.

The builder drops whole arguments from the end when boot-args get too long
(utilities.truncate_boot_args() in efi_builder/build.py). That keeps every
remaining argument intact, but the dropped ones are still missing, so every
build where it happens is reported here.

Rules:
  truncated       the builder had to drop arguments for this build
  too-long        the boot-args in config.plist are longer than 1023 characters
                  (doesn't fit the kernel's buffer; also catches a tree without
                  the builder's truncation)
  no-hotkey-room  ... longer than 1023 minus the room OpenCore's picker hotkeys
                  need, so a hotkey (e.g. verbose boot) would do nothing

Note (never fails the check):
  panic-log-cut   boot-args longer than 255 characters. The kernel gets all of
                  them, but the panic report copies them into a 256-byte buffer
                  only to print the "Boot args:" line
                  (panic_display_system_configuration() in xnu
                  osfmk/i386/AT386/model_dep.c), so panic screens and photos show
                  them cut off. That is not a real truncation - `sysctl -n
                  kern.bootargs` on the booted Mac shows the full string.

Builds: every model in model_array.SupportedSMBIOS, once with default settings
and once with every setting that adds boot-args turned on (verbose, kext debug,
power button NMI, and the T2 Installer Workaround on T2 Macs) - the longest
boot-args a user can get from the GUI.

Usage:
  check_boot_args.py --root DIR [--baseline DIR] --json OUT [--summary OUT.md]

Exit code: 0 = OK, 1 = problems (new ones, if --baseline is given),
           2 = the check itself could not run against --root.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_secure_boot_model import _install_stubs, _problem, _use_package

CASE = "boot-args"
WORKER_TIMEOUT = 45 * 60
APPLE_BOOT_GUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"

# Kept here instead of read from the checked tree, so a PR can't loosen the check.
MAX_LENGTH = 1024 - 1
HOTKEY_ARGS = ["-v", "-no_compat_check", "kcsuffix=release", "slide=0"]
BUDGET = MAX_LENGTH - sum(len(a) + 1 for a in HOTKEY_ARGS)
# Size of the buffer the x86_64 panic report prints boot-args from (char buf[256]).
PANIC_LOG_LENGTH = 256 - 1

PROFILES = {
    "default": {},
    "all boot-arg settings": {
        "verbose_debug": True,
        "kext_debug": True,
        "power_button_nmi": True,
        "t2_installer_workaround": True,
    },
}


# ----------------------------------------------------------------------------
# Worker side - runs inside a subprocess, with cwd/sys.path set to the tree
# ----------------------------------------------------------------------------

def _worker(root: str, out_path: str) -> None:
    import copy
    import logging
    import plistlib

    os.chdir(root)
    sys.path.insert(0, root)
    _use_package(root)
    if sys.platform != "darwin":
        _install_stubs()
    logging.disable(logging.CRITICAL)

    from bridgepatcher import constants
    from bridgepatcher.datasets import example_data, model_array, os_data, smbios_data
    from bridgepatcher.efi_builder import build
    from bridgepatcher.support import utilities

    utilities.disable_cls()
    utilities.get_nvram = lambda *args, **kwargs: None
    utilities.get_rom = lambda *args, **kwargs: None

    # Record what the builder drops (trees from before the truncation have no
    # truncate_boot_args(); there, too-long still catches the problem).
    dropped_log = []
    original_truncate = getattr(utilities, "truncate_boot_args", None)
    if original_truncate:
        def _recording_truncate(*args, **kwargs):
            result = original_truncate(*args, **kwargs)
            dropped_log.extend(result[1])
            return result
        utilities.truncate_boot_args = _recording_truncate

    problems, errors, notes, lengths = [], [], [], {}
    checked = 0
    models = [m for m in model_array.SupportedSMBIOS if m in smbios_data.smbios_dictionary]

    for model in models:
        for profile, settings in PROFILES.items():
            subject = f"{model} ({profile})"
            c = constants.Constants()
            c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
            c.detected_os = os_data.os_data.tahoe
            c.validate = True
            c.custom_model = model
            for name, value in settings.items():
                setattr(c, name, value)
            config_path = Path(c.opencore_release_folder) / "EFI" / "OC" / "config.plist"
            if config_path.exists():
                config_path.unlink()
            dropped_log.clear()
            try:
                build.BuildOpenCore(model, c)
                with config_path.open("rb") as f:
                    config = plistlib.load(f)
            except (Exception, SystemExit) as error:
                errors.append({"case": CASE, "subject": subject, "message": f"build failed: {str(error)[:200]}"})
                continue
            checked += 1

            boot_args = config.get("NVRAM", {}).get("Add", {}).get(APPLE_BOOT_GUID, {}).get("boot-args", "")
            lengths[subject] = len(boot_args)
            if dropped_log:
                problems.append(_problem(CASE, subject,
                    f"boot-args were too long, the builder dropped {' '.join(dropped_log)} "
                    f"(kept {len(boot_args)} of the {BUDGET} characters that fit safely)",
                    rule="truncated"))
            if len(boot_args) > MAX_LENGTH:
                problems.append(_problem(CASE, subject,
                    f"boot-args are {len(boot_args)} characters, the kernel's buffer holds {MAX_LENGTH} - "
                    f"everything after '{boot_args[MAX_LENGTH - 20:MAX_LENGTH]}' is cut off",
                    rule="too-long"))
            elif len(boot_args) > BUDGET:
                problems.append(_problem(CASE, subject,
                    f"boot-args are {len(boot_args)} characters, more than the {BUDGET} that leave room for "
                    "OpenCore's picker hotkeys - e.g. verbose boot from the picker would do nothing",
                    rule="no-hotkey-room"))
            if len(boot_args) > PANIC_LOG_LENGTH:
                notes.append(_problem(CASE, subject,
                    f"boot-args are {len(boot_args)} characters; panic screens only print the first "
                    f"{PANIC_LOG_LENGTH} ('...{boot_args[PANIC_LOG_LENGTH - 20:PANIC_LOG_LENGTH]}'). "
                    f"The kernel still gets all of them, so this is display only",
                    rule="panic-log-cut"))

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"case": CASE, "checked": checked, "problems": problems, "errors": errors,
                   "notes": notes, "lengths": lengths}, f)


# ----------------------------------------------------------------------------
# Driver side
# ----------------------------------------------------------------------------

def run_tree(root: Path) -> dict:
    results = {"cases": {}, "problems": [], "errors": [], "notes": [], "fatal": None, "longest": None}
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    start = time.time()
    try:
        proc = subprocess.run([sys.executable, os.path.abspath(__file__), "--worker", "--root", str(root), "--out", out],
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=WORKER_TIMEOUT, check=False)
        data = json.loads(Path(out).read_text(encoding="utf-8")) if proc.returncode == 0 else None
    except subprocess.TimeoutExpired:
        proc, data = None, None
    finally:
        Path(out).unlink(missing_ok=True)

    if data is None:
        tail = proc.stderr.decode("utf-8", "replace")[-1500:] if proc else "timed out"
        results["fatal"] = f"the check could not run ({tail.strip().splitlines()[-1] if tail.strip() else 'no output'})"
        results["cases"][CASE] = {"checked": 0, "problems": 0, "errors": 1, "seconds": round(time.time() - start)}
        print(f"[{CASE}] could not run:\n{tail}", file=sys.stderr)
        return results

    if not data["checked"] and data["errors"]:
        results["fatal"] = f"every EFI build failed (first: {data['errors'][0]['subject']}: {data['errors'][0]['message']})"

    results["cases"][CASE] = {"checked": data["checked"], "problems": len(data["problems"]),
                              "errors": len(data["errors"]), "seconds": round(time.time() - start)}
    results["problems"], results["errors"] = data["problems"], data["errors"]
    results["notes"] = data.get("notes", [])
    if data["lengths"]:
        subject, length = max(data["lengths"].items(), key=lambda item: item[1])
        results["longest"] = {"subject": subject, "length": length}
    print(f"[{CASE}] {data['checked']} builds, problems {len(data['problems'])}, "
          f"could not check {len(data['errors'])} ({round(time.time() - start)}s)")
    return results


def _key(p):
    return (p["subject"], p.get("rule"))


def write_summary(path: str, result: dict) -> None:
    lines = ["## Boot-args length check", ""]
    if result["fatal"]:
        lines.append(f"❌ The check could not run: `{result['fatal']}`")
    elif result["new"]:
        lines.append(f"❌ {len(result['new'])} build(s) with boot-args that don't fit")
    else:
        lines.append("✅ The boot-args of every checked build fit, with room for OpenCore's picker hotkeys.")
    if result.get("longest"):
        lines += ["", (f"Longest boot-args: {result['longest']['length']} characters ({result['longest']['subject']}); "
                       f"limit {MAX_LENGTH}, {BUDGET} with room for the picker hotkeys.")]
    for title, items in (("Problems", result["new"]), ("Already on main", result["known"])):
        if items:
            lines += ["", f"### {title}", "", "| Rule | Build | Problem |", "|---|---|---|"]
            lines += [f"| `{p.get('rule')}` | `{p['subject']}` | {p['message']} |" for p in items[:200]]
    if result["errors"]:
        lines += ["", f"{len(result['errors'])} EFI build(s) failed, so their boot-args weren't checked."]
    if result.get("notes"):
        lines += ["", (f"<details><summary>ℹ️ Note: {len(result['notes'])} build(s) have boot-args longer than "
                       f"{PANIC_LOG_LENGTH} characters (doesn't fail the check)</summary>"), "",
                  ("The kernel still receives all boot-args; only the panic report prints the first "
                   f"{PANIC_LOG_LENGTH} characters, so panic screens and crash logs cut off trailing diagnostic flags. "
                   "That isn't a real truncation (`sysctl -n kern.bootargs` on the booted Mac shows the full string), "
                   f"though staying under {PANIC_LOG_LENGTH} characters keeps trailing flags visible in panic reports."),
                  "", "| Build | Length |", "|---|---|"]
        lines += [f"| `{n['subject']}` | {n['message'].split(' characters')[0].removeprefix('boot-args are ')} |"
                  for n in result["notes"][:200]]
        lines += ["", "</details>"]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--baseline")
    parser.add_argument("--json")
    parser.add_argument("--summary")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--out", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.worker:
        _worker(os.path.abspath(args.root), args.out)
        return 0

    print(f"== Checking {args.root}")
    current = run_tree(Path(args.root).resolve())
    known_keys, fixed, known_note_keys = set(), [], set()
    if args.baseline:
        print(f"== Checking baseline {args.baseline}")
        base = run_tree(Path(args.baseline).resolve())
        if base["fatal"]:
            print(f"baseline could not be checked ({base['fatal']}) - treating every problem as new")
        else:
            known_keys = {_key(p) for p in base["problems"]}
            known_note_keys = {_key(n) for n in base["notes"]}
            current_keys = {_key(p) for p in current["problems"]}
            if not current["fatal"]:
                fixed = [p for p in base["problems"] if _key(p) not in current_keys]

    new = [p for p in current["problems"] if _key(p) not in known_keys]
    known = [p for p in current["problems"] if _key(p) in known_keys]
    result = {"fatal": current["fatal"], "cases": current["cases"], "new": new, "known": known,
              "fixed": fixed, "errors": current["errors"], "notes": current["notes"],
              "new_notes": [n for n in current["notes"] if _key(n) not in known_note_keys],
              "longest": current["longest"], "limit": MAX_LENGTH, "budget": BUDGET,
              "panic_log_length": PANIC_LOG_LENGTH}

    for p in new:
        print(f"PROBLEM [{p.get('rule')}] {p['subject']}: {p['message']}")
    for p in known:
        print(f"already on main [{p.get('rule')}] {p['subject']}: {p['message']}")
    for e in current["errors"][:50]:
        print(f"could not check {e['subject']}: {e['message']}")
    if current["notes"]:
        print(f"note: {len(current['notes'])} build(s) have boot-args over {PANIC_LOG_LENGTH} characters "
              "(panic screens show them cut off; the kernel gets all of them)")
    if current["longest"]:
        print(f"longest boot-args: {current['longest']['length']} ({current['longest']['subject']})")

    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=1), encoding="utf-8")
    if args.summary:
        write_summary(args.summary, result)

    if current["fatal"]:
        return 2
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
