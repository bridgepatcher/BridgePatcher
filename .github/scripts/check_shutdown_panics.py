#!/usr/bin/env python3
"""
check_shutdown_panics.py: catch T2 EFI builds after which a forced power-off can
end in a kernel panic on the next boot.

A forced power-off (holding the power button, or a panic that halts instead of
rebooting) leaves the T2's SEP keystore wedged. The next macOS boot then panics
with "AppleKeyStore: sks request timeout" (see .github/self-service/rules/applekeystore-timeout.js).
The check looks for EFI settings that make that happen:

  halt-on-panic     boot-args with a non-zero debug= that lacks DB_REBOOT_ALWAYS
                    (0x100000). With csr-active-config 0x0803 XNU then sets
                    _panicDebugging, skips AppleSMC kPEPanicEnd and halts after
                    any panic until the user forces a power-off - which wedges
                    the keystore, so the next boot panics too (a panic loop).
                    build.py and misc._debug_handling() are written to avoid
                    this; the check makes sure every option combination still
                    does.
A missing T2ShutdownFix.efi (github.com/cook0001/T2-Drivers) is not reported
(the former no-shutdown-fix rule is paused): v0.1.0-beta.1 was an experimental
A/B build, and on #1037 Shut Down in the picker with it loaded still ended in
"sks request timeout" on the next boot. Turn the rule back on once there is a
hardware-verified fix for the post-forced-shutdown wedge.

When a build does ship T2ShutdownFix.efi, it is still checked for bugs that
stop it from doing its job or crash the Mac at shutdown/restart:

  shutdown-fix-order      loaded before OpenRuntime.efi (order or LoadEarly)
  shutdown-fix-missing-file  enabled in config.plist but not in EFI/OC/Drivers

  shutdown-fix-image      not a loadable PE32+ x86-64 UEFI image
  shutdown-fix-subsystem  not built as a runtime driver (subsystem 12)
  shutdown-fix-alignment  sections not 4 KiB aligned (required for runtime drivers)
  shutdown-fix-relocs     relocations stripped, so it can't be relocated
  shutdown-fix-wx         a section that is both writable and executable
  shutdown-fix-dry-run    Arguments has --dry-run, so it hooks nothing
  shutdown-fix-steps      Arguments runs only some of the pre-shutdown steps
  shutdown-fix-unknown-arg  Arguments has a flag the driver silently ignores

T2TahoeFixup.kext (github.com/cook0001/T2TahoeFixup) hooks the T2's credential
manager, which talks to the SEP. The check looks for builds where it can get the
keystore stuck or panic the Mac (which then halts until a forced power-off):

  t2tahoefixup-acm-fallback  boot-args turn on -t2acmfallback (without
                             -t2noacmfix): AppleCredentialManager leaves the SEP's
                             power management, a test-only setting
  t2tahoefixup-kernel-range  the kext can load before macOS Tahoe (MinKernel
                             below 25.0.0); there older versions hung AppleKeyStore
  t2tahoefixup-known-panic   the EFI ships a version with a known kernel panic

Stale macOS hibernation state on T2 Macs can push Tahoe's boot.efi into a
broken dehibernation path or a forced cold reboot (#1081):

  t2-hibernate-mode          HibernateMode is not None or HibernateSkipsPicker
                             is not False
  t2-force-booter-signature  ForceBooterSignature is True on a T2 target
  t2-hibernate-nvram-delete  NVRAM > Delete > Apple GUID omits boot-image,
                             boot-image-key, boot-signature, or
                             IOHibernateRTCVariables

On a fresh BridgeOSBootSessionUUID (forced power-off, battery/AC loss, or SMC
reset), T2 bridgeOS keeps SEP SKS (EP 7) gated until Apple UEFI MacBoot
(#[MB:C]) commits a BridgeVersion.bin next to the launched EFI binary (#1081,
#1037):

  t2-bridge-version-missing  System/Library/CoreServices/BridgeVersion.bin,
                             EFI/OC/BridgeVersion.bin, or (for Dual DisplayPort
                             T2 iMacs with root boot.efi) BridgeVersion.bin is
                             absent from the built T2 EFI
  t2-bridge-version-invalid  BridgeVersion.bin does not match the 32-byte
                             15.16.0.0 floor payload

Memory errors in T2TahoeFixup's code are covered by check_t2tahoefixup_panics.py,
and its board lists by check_t2tahoefixup.py. Bugs in the kext itself have to be
fixed in cook0001/T2TahoeFixup.

The binary checks run on the copy in the built EFI and, with --upstream-zip, on
the latest cook0001/T2-Drivers release (downloaded and verified by the
workflow), so bugs show up before the driver is added. Bugs in the driver
itself have to be fixed in cook0001/T2-Drivers.

Like check_secure_boot_model.py, this runs the real EFI builder for every T2
model (off macOS with the same inert stubs) for these option sets:

  default           what a user gets without touching any setting
  debug-options     verbose boot, power button NMI and debug kexts all on

Usage:
  check_shutdown_panics.py --root DIR [--baseline DIR] --json OUT [--summary OUT.md]
                           [--upstream-zip ZIP --upstream-tag TAG | --upstream-unavailable]

Exit code: 0 = OK, 1 = problems (new ones, if --baseline is given),
           2 = the check itself could not run against --root.
"""

import argparse
import hashlib
import json
import os
import plistlib
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path, PurePosixPath

CASES = ["default", "debug-options"]

APPLE_NVRAM_UUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"
T2_HIBERNATE_DELETE_KEYS = ("boot-image", "boot-image-key", "boot-signature", "IOHibernateRTCVariables")
T2_BRIDGE_VERSION_BIN = struct.pack("<IIIIIIII", 0x00000101, 15, 16, 0, 0, 0, 0, 0)
DB_REBOOT_ALWAYS = 0x100000
SHUTDOWN_FIX     = "T2ShutdownFix.efi"
OPEN_RUNTIME     = "OpenRuntime.efi"
SHIPPED_FIX      = f"EFI/OC/Drivers/{SHUTDOWN_FIX}"

# T2ShutdownFix.efi Arguments, from T2ParseLoadOptions() in
# cook0001/T2-Drivers Drivers/T2ShutdownFix/T2ShutdownFix.c (matched case-insensitively)
SHUTDOWN_FIX_STEP_ARGS  = ["--osinfo", "--hbkp", "--lw-events", "--wlf", "--debuglog"]
SHUTDOWN_FIX_KNOWN_ARGS = set(SHUTDOWN_FIX_STEP_ARGS) | {"--all", "--dry-run", "--verbose", "-v"}

IMAGE_FILE_MACHINE_AMD64   = 0x8664
IMAGE_FILE_RELOCS_STRIPPED = 0x0001
PE32_PLUS_MAGIC            = 0x020B
EFI_RUNTIME_DRIVER         = 12
RUNTIME_SECTION_ALIGNMENT  = 0x1000
IMAGE_SCN_MEM_EXECUTE      = 0x20000000
IMAGE_SCN_MEM_WRITE        = 0x80000000
MAX_DRIVER_SIZE            = 16 * 1024 * 1024

T2TAHOEFIXUP     = "T2TahoeFixup.kext"
TAHOE_KERNEL     = 25  # Darwin 25 = macOS 26 Tahoe
# T2TahoeFixup releases with a known kernel panic (see CHANGELOG.md)
T2TAHOEFIXUP_PANIC_VERSIONS = {
    "1.0.26": "its AppleImage4 hooks use the wrong signature and write into AppleImage4's memory, which can "
              "break Cryptex and AMFI checks",
    "1.1.7":  "the down-level Safari Cryptex that Safari 27.2 stages panics the next boot (BORD: 13, "
              "ignite() returned 80)",
    "1.1.8":  "the down-level Safari Cryptex that Safari 27.2 stages panics the next boot (BORD: 13, "
              "ignite() returned 80)",
}

WORKER_TIMEOUT = 30 * 60


# ----------------------------------------------------------------------------
# Worker side - runs inside a subprocess, with cwd/sys.path set to the tree
# ----------------------------------------------------------------------------

def _problem(case, subject, rule, message):
    return {"case": case, "subject": subject, "rule": rule, "message": message}


def _halting_debug_values(boot_args: str) -> list:
    halting = []
    for token in boot_args.split():
        if not token.startswith("debug="):
            continue
        value = token.split("=", 1)[1]
        try:
            flags = int(value, 0)
        except ValueError:
            halting.append(value)
            continue
        if flags and not flags & DB_REBOOT_ALWAYS:
            halting.append(value)
    return halting


def _check_shutdown_fix_binary(case: str, subject: str, data: bytes, fix_hint: str) -> list:
    """
    Static checks of the T2ShutdownFix.efi PE image. It hooks gRT->ResetSystem,
    so it has to stay a valid runtime image after ExitBootServices and
    SetVirtualAddressMap - otherwise macOS calls into broken code on every
    restart and shutdown.
    """
    problems = []
    sha = hashlib.sha256(data).hexdigest()[:12]

    def add(rule, message):
        problems.append(_problem(case, subject, rule, f"{message} (sha256 {sha}…). {fix_hint}"))

    def bad_image(why):
        add("shutdown-fix-image",
            f"{SHUTDOWN_FIX} isn't a loadable UEFI driver ({why}): OpenCore can't start it, so Shut Down in the "
            "picker can't clear the wedged keystore")
        return problems

    if len(data) < 0x40 or data[:2] != b"MZ":
        return bad_image("no MZ header")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return bad_image("no PE signature")
    machine, num_sections, _, _, _, opt_size, characteristics = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    if machine != IMAGE_FILE_MACHINE_AMD64:
        return bad_image(f"machine 0x{machine:04x}, not x86-64")
    opt_off = pe_off + 24
    if opt_size < 112 or opt_off + opt_size > len(data):
        return bad_image("truncated optional header")
    if struct.unpack_from("<H", data, opt_off)[0] != PE32_PLUS_MAGIC:
        return bad_image("not PE32+")
    section_align = struct.unpack_from("<I", data, opt_off + 32)[0]
    subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]

    sections = []
    sec_off = opt_off + opt_size
    if sec_off + num_sections * 40 > len(data):
        return bad_image("truncated section table")
    for i in range(num_sections):
        off = sec_off + i * 40
        name = data[off:off + 8].rstrip(b"\x00").decode("ascii", "replace")
        raw_size, raw_ptr = struct.unpack_from("<II", data, off + 16)
        flags = struct.unpack_from("<I", data, off + 36)[0]
        if raw_size and raw_ptr + raw_size > len(data):
            return bad_image(f"section {name} runs past the end of the file")
        sections.append((name, flags))

    if subsystem != EFI_RUNTIME_DRIVER:
        add("shutdown-fix-subsystem",
            f"{SHUTDOWN_FIX} is built with PE subsystem {subsystem}, not {EFI_RUNTIME_DRIVER} (runtime driver): the "
            "firmware frees its code at ExitBootServices, so if gRT->ResetSystem still points at its hook (for "
            "example because another driver wrapped ResetSystem after it), macOS jumps into freed memory on "
            "restart and shutdown")
    elif section_align < RUNTIME_SECTION_ALIGNMENT:
        add("shutdown-fix-alignment",
            f"{SHUTDOWN_FIX} has SectionAlignment 0x{section_align:x}; runtime drivers need 0x{RUNTIME_SECTION_ALIGNMENT:x} "
            "so the firmware can map their code and data with separate permissions (Memory Attributes Table) - "
            "otherwise the mapping macOS gets for it can be wrong when it calls ResetSystem")
    if characteristics & IMAGE_FILE_RELOCS_STRIPPED:
        add("shutdown-fix-relocs",
            f"{SHUTDOWN_FIX} has its relocations stripped: it only loads at its preferred address and can't be "
            "relocated when macOS calls SetVirtualAddressMap")
    for name, flags in sections:
        if flags & IMAGE_SCN_MEM_EXECUTE and flags & IMAGE_SCN_MEM_WRITE:
            add("shutdown-fix-wx",
                f"{SHUTDOWN_FIX} section {name or '(unnamed)'} is both writable and executable: its runtime "
                "memory can't be mapped W^X, and firmware that enforces the Memory Attributes Table can fault on it")
    return problems


def _check_shutdown_fix_entry(case: str, model: str, entry: dict) -> list:
    """
    The driver silently ignores flags it doesn't know, and --dry-run or a
    single step flag (meant for A/B tests on hardware) leave it doing nothing
    or only part of boot.efi's pre-shutdown steps.
    """
    problems = []
    tokens = [t.lower() for t in str(entry.get("Arguments") or "").split()]
    if "--dry-run" in tokens:
        problems.append(_problem(case, model, "shutdown-fix-dry-run",
            f"{SHUTDOWN_FIX} has --dry-run in Arguments: it only checks for a T2 and doesn't hook ResetSystem, so "
            "Shut Down in the picker still can't clear the wedged keystore"))
    steps = [t for t in tokens if t in SHUTDOWN_FIX_STEP_ARGS]
    if steps and "--all" not in tokens:
        missing = [s for s in SHUTDOWN_FIX_STEP_ARGS if s not in steps]
        problems.append(_problem(case, model, "shutdown-fix-steps",
            f"{SHUTDOWN_FIX} Arguments only select {' '.join(steps)}, so {' '.join(missing)} don't run: these "
            "flags are for A/B tests on hardware, and without all of boot.efi's pre-shutdown steps Shut Down may "
            "not clear the wedged keystore"))
    unknown = [t for t in tokens if t not in SHUTDOWN_FIX_KNOWN_ARGS]
    if unknown:
        problems.append(_problem(case, model, "shutdown-fix-unknown-arg",
            f"{SHUTDOWN_FIX} ignores unknown Arguments without any warning: {' '.join(unknown)} "
            f"(known: {' '.join(sorted(SHUTDOWN_FIX_KNOWN_ARGS))})"))
    return problems


def _darwin_major(version: str) -> int:
    try:
        return int(str(version or "0").split(".")[0])
    except ValueError:
        return 0


def _check_t2tahoefixup(case: str, model: str, config: dict, boot_args: str, kexts_dir: Path) -> list:
    problems = []
    tokens = boot_args.split()
    if "-t2acmfallback" in tokens and "-t2noacmfix" not in tokens:
        problems.append(_problem(case, model, "t2tahoefixup-acm-fallback",
            "boot-args has -t2acmfallback: T2TahoeFixup then takes AppleCredentialManager out of the SEP's power "
            "management (shouldJoinPMtreeOnSEPManager returns false), so the SEP isn't powered down in step with "
            "the credential manager - a test-only setting that can leave the keystore stuck ('sks request timeout')"))

    if case != "default":
        return problems  # the kext entry doesn't depend on the debug options

    entry = next((k for k in config.get("Kernel", {}).get("Add", [])
                  if isinstance(k, dict) and k.get("BundlePath") == T2TAHOEFIXUP and k.get("Enabled") is True), None)
    if entry is None:
        return problems
    if _darwin_major(entry.get("MinKernel")) < TAHOE_KERNEL:
        problems.append(_problem(case, model, "t2tahoefixup-kernel-range",
            f"{T2TAHOEFIXUP} has MinKernel '{entry.get('MinKernel', '')}', so OpenCore also loads it on macOS before "
            "Tahoe (Darwin 25). There older versions hung AppleKeyStore or panicked T2 Macs that run those versions "
            "natively; set MinKernel to 25.0.0 instead of relying on the kext's own check"))

    info_plist = kexts_dir / T2TAHOEFIXUP / "Contents" / "Info.plist"
    if info_plist.is_file():
        with info_plist.open("rb") as f:
            version = str(plistlib.load(f).get("CFBundleShortVersionString", ""))
        if version in T2TAHOEFIXUP_PANIC_VERSIONS:
            problems.append(_problem(case, model, "t2tahoefixup-known-panic",
                f"{T2TAHOEFIXUP} {version} is in the EFI: {T2TAHOEFIXUP_PANIC_VERSIONS[version]}. A panic halts "
                "until a forced power-off, which wedges the keystore. Ship a fixed cook0001/T2TahoeFixup release"))
    return problems


def _load_order(drivers: list) -> list:
    # OpenCore starts LoadEarly drivers first, then the rest, each in list order
    return ([d.get("Path") for d in drivers if d.get("LoadEarly") is True] +
            [d.get("Path") for d in drivers if d.get("LoadEarly") is not True])


def _check_t2_hibernate(case: str, model: str, config: dict) -> list:
    """
    Verify T2 EFI configs discard stale hibernation state cleanly (#1081).
    """
    if case != "default":
        return []
    problems = []
    boot = config.get("Misc", {}).get("Boot", {})
    quirks = config.get("Booter", {}).get("Quirks", {})
    delete_apple = set(config.get("NVRAM", {}).get("Delete", {}).get(APPLE_NVRAM_UUID, []) or [])

    if boot.get("HibernateMode") != "None" or boot.get("HibernateSkipsPicker") is not False:
        problems.append(_problem(
            case,
            model,
            "t2-hibernate-mode",
            f"Misc > Boot has HibernateMode={boot.get('HibernateMode')!r}, "
            f"HibernateSkipsPicker={boot.get('HibernateSkipsPicker')!r}: on T2 MacBooks, "
            "HibernateMode=Auto synthesizes volatile boot-signature/boot-image-key from RTC "
            "even after SMC HBKP is cleared, pushing boot.efi into broken dehibernation (#1081)",
        ))
    if quirks.get("ForceBooterSignature") is True:
        problems.append(_problem(
            case,
            model,
            "t2-force-booter-signature",
            "Booter > Quirks > ForceBooterSignature is True on a T2 target while hibernation "
            "wake is disabled (and LauncherPath=Default hashes OpenCore.efi rather than the "
            "24 KB boot.efi/BOOTx64.efi shim)",
        ))
    missing_delete = [k for k in T2_HIBERNATE_DELETE_KEYS if k not in delete_apple]
    if missing_delete:
        problems.append(_problem(
            case,
            model,
            "t2-hibernate-nvram-delete",
            f"NVRAM > Delete > {APPLE_NVRAM_UUID} is missing {', '.join(missing_delete)}: "
            "with HibernateMode=None alone, a leftover boot-image triggers boot.efi "
            "#[EB|H:FAIL] -> #[EB|STOP] 0x1C (forced cold reboot) (#1081)",
        ))
    return problems


def _check_t2_bridge_version(case: str, model: str, release_dir: Path) -> list:
    """
    Verify T2 EFI builds place the 32-byte 15.16.0.0 BridgeVersion.bin next to
    each staged EFI entry binary (#1081, #1037).
    """
    if case != "default":
        return []
    required = [
        "System/Library/CoreServices/BridgeVersion.bin",
        "EFI/OC/BridgeVersion.bin",
    ]
    if (release_dir / "boot.efi").is_file():
        required.append("BridgeVersion.bin")

    missing = []
    invalid = []
    for rel in required:
        path = release_dir / rel
        if not path.is_file():
            missing.append(rel)
            continue
        data = path.read_bytes()
        if data != T2_BRIDGE_VERSION_BIN:
            invalid.append(f"{rel} ({len(data)} bytes)")

    problems = []
    if missing:
        problems.append(_problem(
            case,
            model,
            "t2-bridge-version-missing",
            f"Built T2 EFI is missing {', '.join(missing)}: without BridgeVersion.bin next to "
            "the launched EFI binary, Apple UEFI MacBoot skips #[MB:C] on a fresh "
            "BridgeOSBootSessionUUID (forced power-off, battery/AC loss, or SMC reset) and "
            "leaves SEP SKS (EP 7) gated (#1081, #1037)",
        ))
    if invalid:
        problems.append(_problem(
            case,
            model,
            "t2-bridge-version-invalid",
            f"Unexpected BridgeVersion.bin payload in {', '.join(invalid)}: expected the "
            f"32-byte 15.16.0.0 floor struct ({T2_BRIDGE_VERSION_BIN.hex()})",
        ))
    return problems


def _check_config(case: str, model: str, config: dict, drivers_dir: Path) -> list:
    problems = []

    boot_args = config.get("NVRAM", {}).get("Add", {}).get(APPLE_NVRAM_UUID, {}).get("boot-args", "")
    for value in _halting_debug_values(boot_args):
        problems.append(_problem(case, model, "halt-on-panic",
            f"boot-args has debug={value} without DB_REBOOT_ALWAYS (0x100000): with SIP at 0x0803 every panic "
            "halts until a forced power-off, which wedges the T2 keystore so the next boot panics with "
            "'sks request timeout' as well"))

    problems.extend(_check_t2_hibernate(case, model, config))
    problems.extend(_check_t2tahoefixup(case, model, config, boot_args, drivers_dir.parent / "Kexts"))

    if case != "default":
        return problems  # the driver list doesn't depend on the debug options

    drivers = [d for d in config.get("UEFI", {}).get("Drivers", []) if isinstance(d, dict)]
    fix = next((d for d in drivers if d.get("Path") == SHUTDOWN_FIX and d.get("Enabled") is True), None)
    fix = fix or next((d for d in drivers if d.get("Path") == SHUTDOWN_FIX), None)
    if fix is None or fix.get("Enabled") is not True:
        # no-shutdown-fix is paused: no hardware-verified fix exists yet (#1037), so a build
        # without T2ShutdownFix.efi isn't reported. Only a driver that is shipped gets checked.
        return problems
    if not (drivers_dir / SHUTDOWN_FIX).is_file():
        problems.append(_problem(case, model, "shutdown-fix-missing-file",
            f"{SHUTDOWN_FIX} is enabled in UEFI > Drivers but missing from EFI/OC/Drivers, so OpenCore "
            "fails to load it"))
        return problems

    order = _load_order([d for d in drivers if d.get("Enabled") is True])
    if OPEN_RUNTIME in order and order.index(SHUTDOWN_FIX) < order.index(OPEN_RUNTIME):
        problems.append(_problem(case, model, "shutdown-fix-order",
            f"{SHUTDOWN_FIX} is loaded before {OPEN_RUNTIME} (check the order and LoadEarly), so it can't unhook "
            "ResetSystem cleanly at ExitBootServices"))
    problems.extend(_check_shutdown_fix_entry(case, model, fix))
    return problems


def _worker(root: str, case: str, out_path: str) -> None:
    import copy
    import logging
    import plistlib

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import check_secure_boot_model as sbm  # shared stubs and package alias

    os.chdir(root)
    sys.path.insert(0, root)
    sbm._use_package(root)
    if sys.platform != "darwin":
        sbm._install_stubs()
    logging.disable(logging.CRITICAL)

    from bridgepatcher import constants
    from bridgepatcher.datasets import example_data, model_array, os_data, smbios_data
    from bridgepatcher.efi_builder import build
    from bridgepatcher.support import utilities

    utilities.disable_cls()
    utilities.get_nvram = lambda *args, **kwargs: None
    utilities.get_rom = lambda *args, **kwargs: None

    problems, checked, errors = [], 0, []
    shipped_seen = set()
    for model in [m for m in model_array.T2Macs if m in smbios_data.smbios_dictionary]:
        c = constants.Constants()
        c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
        c.detected_os = os_data.os_data.tahoe
        c.validate = True
        c.custom_model = model
        if case == "debug-options":
            c.verbose_debug = True
            c.power_button_nmi = True
            c.kext_debug = True

        release_dir = Path(c.opencore_release_folder)
        efi = release_dir / "EFI" / "OC"
        config_path = efi / "config.plist"
        if config_path.exists():
            config_path.unlink()
        try:
            build.BuildOpenCore(model, c)
            if not config_path.exists():
                raise RuntimeError("builder did not write EFI/OC/config.plist")
            with config_path.open("rb") as f:
                config = plistlib.load(f)
        except SystemExit as e:
            errors.append({"case": case, "subject": model, "message": f"builder exited with code {e.code}"})
            continue
        except Exception as e:  # noqa: BLE001 - any builder failure is reported as "couldn't check"
            errors.append({"case": case, "subject": model, "message": str(e)[:300]})
            continue
        checked += 1
        if case == "debug-options" and not any(t.startswith("debug=") for t in
                config.get("NVRAM", {}).get("Add", {}).get(APPLE_NVRAM_UUID, {}).get("boot-args", "").split()):
            errors.append({"case": case, "subject": model,
                           "message": "power button NMI is on but the build has no debug= boot-arg to check"})
        problems.extend(_check_config(case, model, config, efi / "Drivers"))
        problems.extend(_check_t2_bridge_version(case, model, release_dir))

        # The same binary ships to every model: check each distinct copy once
        shipped = efi / "Drivers" / SHUTDOWN_FIX
        if case == "default" and shipped.is_file():
            data = shipped.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            if digest not in shipped_seen:
                shipped_seen.add(digest)
                problems.extend(_check_shutdown_fix_binary(case, SHIPPED_FIX, data,
                    "Update it to a fixed cook0001/T2-Drivers release, or report the bug there."))

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"case": case, "checked": checked, "problems": problems, "errors": errors}, f)


# ----------------------------------------------------------------------------
# Driver side
# ----------------------------------------------------------------------------

def run_tree(root: Path) -> dict:
    results = {"cases": {}, "problems": [], "errors": [], "fatal": None}
    for case in CASES:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            out = tmp.name
        start = time.time()
        try:
            proc = subprocess.run(
                [sys.executable, os.path.abspath(__file__), "--worker", "--root", str(root), "--case", case, "--out", out],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=WORKER_TIMEOUT, check=False,
            )
            data = json.loads(Path(out).read_text(encoding="utf-8")) if proc.returncode == 0 else None
        except subprocess.TimeoutExpired:
            proc, data = None, None
        finally:
            Path(out).unlink(missing_ok=True)

        if data is None:
            tail = (proc.stderr.decode("utf-8", "replace")[-1500:] if proc else "timed out")
            results["fatal"] = results["fatal"] or f"{case}: the check could not run ({tail.strip().splitlines()[-1] if tail.strip() else 'no output'})"
            results["cases"][case] = {"checked": 0, "problems": 0, "errors": 1, "seconds": round(time.time() - start)}
            print(f"[{case}] could not run:\n{tail}", file=sys.stderr)
            continue

        results["cases"][case] = {"checked": data["checked"], "problems": len(data["problems"]),
                                  "errors": len(data["errors"]), "seconds": round(time.time() - start)}
        results["problems"].extend(data["problems"])
        results["errors"].extend(data["errors"])
        print(f"[{case}] checked {data['checked']}, problems {len(data['problems'])}, "
              f"could not check {len(data['errors'])} ({round(time.time() - start)}s)")

    if not results["fatal"] and not any(c["checked"] for c in results["cases"].values()):
        results["fatal"] = "nothing could be checked - every build failed"
    return results


def check_upstream(zip_path: str, tag: str) -> dict:
    """
    Check T2ShutdownFix.efi from a cook0001/T2-Drivers release zip. The
    workflow downloads it and verifies its checksum and build provenance
    first; the driver is only parsed here, never extracted or run.
    """
    subject = f"cook0001/T2-Drivers {tag}"
    result = {"checked": 0, "problems": [], "errors": []}
    try:
        with zipfile.ZipFile(zip_path) as archive:
            members = [m for m in archive.infolist() if PurePosixPath(m.filename).name == SHUTDOWN_FIX]
            if len(members) != 1:
                raise ValueError(f"expected one {SHUTDOWN_FIX} in the release zip, found {len(members)}")
            member = members[0]
            name = PurePosixPath(member.filename)
            if name.is_absolute() or ".." in name.parts or member.file_size > MAX_DRIVER_SIZE:
                raise ValueError(f"refusing suspicious zip entry {member.filename!r} ({member.file_size} bytes)")
            data = archive.read(member)
    except (OSError, zipfile.BadZipFile, ValueError) as e:
        result["errors"].append({"case": "upstream", "subject": subject, "message": str(e)[:300]})
        return result
    result["checked"] = 1
    result["problems"] = _check_shutdown_fix_binary("upstream", subject, data,
        "This is a bug in the driver itself and has to be fixed in cook0001/T2-Drivers; don't add this release.")
    return result


def _key(p):
    return (p["case"], p["subject"], p["rule"])


def write_summary(path: str, result: dict) -> None:
    lines = ["## Forced power-off panic check (T2)", ""]
    if result["fatal"]:
        lines.append(f"❌ The check could not run: `{result['fatal']}`")
    elif result["new"]:
        lines.append(f"❌ {len(result['new'])} problem(s)")
    else:
        lines.append("✅ No T2 build found after which a forced power-off can end in a kernel panic.")
    lines += ["", "| Case | Checked | Problems | Couldn't check |", "|---|---|---|---|"]
    for case, c in result["cases"].items():
        lines.append(f"| `{case}` | {c['checked']} | {c['problems']} | {c['errors']} |")
    for title, items in (("Problems", result["new"]), ("Already on main", result["known"])):
        if items:
            lines += ["", f"### {title}", "", "| Case | Model | Rule | Problem |", "|---|---|---|---|"]
            lines += [f"| `{p['case']}` | `{p['subject']}` | `{p['rule']}` | {p['message']} |" for p in items[:200]]
    lines += ["", "<sub>Runs the real EFI builder with simulated hardware; it can't show that a build boots on a real T2 Mac.</sub>"]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--baseline")
    parser.add_argument("--json")
    parser.add_argument("--summary")
    parser.add_argument("--upstream-zip", help="verified cook0001/T2-Drivers *-Release.zip to check as well")
    parser.add_argument("--upstream-tag", default="latest release")
    parser.add_argument("--upstream-unavailable", action="store_true",
                        help="the workflow couldn't download or verify the upstream release")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--case", help=argparse.SUPPRESS)
    parser.add_argument("--out", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.worker:
        _worker(os.path.abspath(args.root), args.case, args.out)
        return 0

    print(f"== Checking {args.root}")
    current = run_tree(Path(args.root).resolve())

    known_keys = set()
    if args.baseline:
        print(f"== Checking baseline {args.baseline}")
        base = run_tree(Path(args.baseline).resolve())
        if base["fatal"]:
            print(f"baseline could not be checked ({base['fatal']}) - treating every problem as new")
        else:
            known_keys = {_key(p) for p in base["problems"]}

    # The upstream release doesn't depend on the tree, so a PR never introduces its bugs
    if args.upstream_zip or args.upstream_unavailable:
        if args.upstream_zip:
            up = check_upstream(args.upstream_zip, args.upstream_tag)
        else:
            up = {"checked": 0, "problems": [], "errors": [{"case": "upstream", "subject": "cook0001/T2-Drivers",
                  "message": "the latest release couldn't be downloaded or its checksum/provenance didn't verify"}]}
        current["cases"]["upstream"] = {"checked": up["checked"], "problems": len(up["problems"]),
                                        "errors": len(up["errors"]), "seconds": 0}
        current["problems"].extend(up["problems"])
        current["errors"].extend(up["errors"])
        if args.baseline:
            known_keys |= {_key(p) for p in up["problems"]}
        print(f"[upstream] checked {up['checked']}, problems {len(up['problems'])}, could not check {len(up['errors'])}")

    new =[p for p in current["problems"] if _key(p) not in known_keys]
    known = [p for p in current["problems"] if _key(p) in known_keys]
    result = {"fatal": current["fatal"], "cases": current["cases"], "new": new, "known": known,
              "errors": current["errors"]}

    for p in new:
        print(f"PROBLEM [{p['case']}] {p['subject']} {p['rule']}: {p['message']}")
    for p in known:
        print(f"already on main [{p['case']}] {p['subject']} {p['rule']}")
    for e in current["errors"][:50]:
        print(f"could not check [{e['case']}] {e['subject']}: {e['message']}")

    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=1), encoding="utf-8")
    if args.summary:
        write_summary(args.summary, result)

    if current["fatal"]:
        return 2
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
