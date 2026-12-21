#!/usr/bin/env python3
"""
List every PatcherSupportPkg file the root patch sets use.

Walks the same patch sets, macOS versions and source paths as the root patch file
checks of --validate (PatcherValidation._root_patch_matrix and
_root_patch_source_files), without building EFIs or mounting
Universal-Binaries.dmg, and says which of the files are missing from a
Universal-Binaries folder. update_patcher_support_pkg.py runs it on stand-ins of
that folder made from PatcherSupportPkg's git tree (empty files, same layout), to
see which paths a new release removes or moves. The other --validate rules (merge
and overwrite types, ...) are left to --validate.

Has to run with BridgePatcher's own Python (.bridgepatcher-venv on macOS), since
it imports the bridgepatcher package. The host is the one it runs on and the
hardware is the one --validate ends with (the last of its example dumps), so the
result is meant to be compared between two runs, not with a real Mac.

  patchset_references.py --payloads DIR --json OUT

DIR has to contain the Universal-Binaries folder. OUT gets:
  {"files": ["<source>/<install path>/<file>", ...], "missing": [...]}
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from bridgepatcher import constants
from bridgepatcher.datasets import example_data
from bridgepatcher.detections import os_probe
from bridgepatcher.support import validation
from bridgepatcher.sys_patch.patchsets import HardwarePatchsetDetection


def main() -> int:
    parser = argparse.ArgumentParser(description="List the PatcherSupportPkg files the root patch sets use.")
    parser.add_argument("--payloads", required=True, help="folder that contains Universal-Binaries")
    parser.add_argument("--json", required=True, help="write the result to this file")
    args = parser.parse_args()

    payloads = Path(args.payloads).resolve()
    if not (payloads / "Universal-Binaries").is_dir():
        print(f"{payloads} has no Universal-Binaries folder", file=sys.stderr)
        return 2

    global_constants = constants.Constants()
    global_constants.payload_path = payloads
    global_constants.validate = True
    # The host's macOS, as the app sets it before --validate runs
    host_os = os_probe.OSProbe()
    global_constants.detected_os = host_os.detect_kernel_major()
    global_constants.detected_os_minor = host_os.detect_kernel_minor()
    global_constants.detected_os_build = host_os.detect_os_build()
    global_constants.detected_os_version = host_os.detect_os_version()
    # The hardware --validate ends with, see PatcherValidation.valid_dumps
    global_constants.computer = example_data.MacPro.MacPro41_51_Flashed_NVIDIA_WEB_DRIVERS
    global_constants.custom_model = ""

    # Only the path helpers: __init__ would run the whole validation
    validator = validation.PatcherValidation.__new__(validation.PatcherValidation)
    validator.constants = global_constants

    root = Path(global_constants.payload_local_binaries_root_path)
    files = set()
    for major_kernel, minor_kernel in validator._root_patch_matrix():
        patchset = HardwarePatchsetDetection(global_constants, xnu_major=major_kernel, xnu_minor=minor_kernel, validation=True).patches
        for _, _, _, source_file in validator._root_patch_source_files(patchset):
            files.add(source_file)

    used = sorted(str(f.relative_to(root)) for f in files)
    missing = sorted(str(f.relative_to(root)) for f in files if not f.exists())
    Path(args.json).write_text(json.dumps({"files": used, "missing": missing}, indent=1), encoding="utf-8")
    print(f"{len(used)} file(s) used by the patch sets, {len(missing)} missing")
    for path in missing:
        print(f"MISSING: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
