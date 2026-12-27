#!/usr/bin/env python3
"""
build_t2_backup_efis.py: Build and validate per-model USB Recovery EFI archives
for the 10 Intel T2 Macs dropped from macOS Tahoe.

Only dropped T2 models are eligible: their OpenCore configs use authentic SMBIOS
pass-through (UpdateSMBIOS=False, zero serials/MLB/ROM/UUID) and do not depend on
live PCIe hardware probing or non-T2 root-patch lineage. Non-T2 Macs and native
Tahoe T2 Macs are explicitly excluded.

Each generated archive sets NVRAM->WriteFlash=False and
Misc->Boot->LauncherOption=Disabled so booting it from a FAT32 USB flash drive
recovers an existing macOS Tahoe installation without touching internal NVRAM
flash or firmware boot entries, and validates config.plist against ocvalidate.
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import os
import platform
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

APPLE_BOOT_NVRAM_GUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"
APPLE_SECURE_BOOT_GUID = "94B73556-2197-4702-82A8-3E1337DAFBFB"

EXPECTED_DROPPED_T2_MODELS = (
    "MacBookAir8,1",
    "MacBookAir8,2",
    "MacBookAir9,1",
    "MacBookPro15,1",
    "MacBookPro15,2",
    "MacBookPro15,3",
    "MacBookPro15,4",
    "MacBookPro16,3",
    "Macmini8,1",
    "iMacPro1,1",
)

DROPPED_WIFI_MODELS = frozenset(
    {
        "MacBookAir8,1",
        "MacBookAir8,2",
        "MacBookAir9,1",
        "MacBookPro15,4",
        "MacBookPro16,3",
    }
)

PROVIDE_CURRENT_CPU_INFO_MODELS = frozenset(
    {
        "MacBookAir8,1",
        "MacBookAir8,2",
    }
)

DUAL_DP_MODELS = frozenset(
    {
        "iMacPro1,1",
    }
)

FIXED_ZIP_DATE = (2025, 1, 1, 0, 0, 0)


def model_slug(model: str) -> str:
    """GitHub-Release-safe model identifier (dots instead of commas)."""
    return model.replace(",", ".")


def recovery_archive_name(model: str) -> str:
    return f"BridgePatcher-T2-Recovery-EFI-{model_slug(model)}.zip"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _install_headless_stubs() -> None:
    """Install inert pyobjc/wx stubs only when macOS GUI frameworks are absent."""
    if sys.platform == "darwin":
        try:
            import objc  # noqa: F401, PLC0415
            import wx  # noqa: F401, PLC0415
            return
        except ImportError:
            pass
    scripts_dir = str(REPO_ROOT / ".github" / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    from check_secure_boot_model import _install_stubs  # noqa: PLC0415

    _install_stubs()


def _load_bridgepatcher_modules():
    _install_headless_stubs()
    repo_str = str(REPO_ROOT)
    if repo_str not in sys.path:
        sys.path.insert(0, repo_str)

    from bridgepatcher import constants  # noqa: PLC0415
    from bridgepatcher.datasets import model_array, os_data  # noqa: PLC0415
    from bridgepatcher.efi_builder import build, security  # noqa: PLC0415
    from bridgepatcher.support import defaults  # noqa: PLC0415

    return constants, model_array, os_data, build, security, defaults


def dropped_t2_models() -> list[str]:
    _, model_array, _, _, security, _ = _load_bridgepatcher_modules()
    models = sorted(m for m in model_array.T2Macs if security.is_unsupported_t2_mac(m))
    if tuple(models) != EXPECTED_DROPPED_T2_MODELS:
        raise RuntimeError(
            f"Dropped T2 model set drifted: got {models}, expected {list(EXPECTED_DROPPED_T2_MODELS)}"
        )
    return models


def resolve_ocvalidate(payloads_dir: Path) -> Path | None:
    system = platform.system().lower()
    if system == "darwin":
        candidate = payloads_dir / "OpenCore" / "ocvalidate"
    elif system == "linux":
        candidate = payloads_dir / "OpenCore" / "ocvalidate.linux"
    else:
        return None
    return candidate if candidate.is_file() else None


def _simulated_computer(model: str):
    return type(
        "SimulatedHost",
        (),
        {
            "real_model": "iMac20,1",
            "build_model": model,
            "t2_chip": True,
            "gpus": [],
            "dgpu": None,
            "igpu": None,
            "wifi": None,
            "ethernet": [],
            "storage": [],
            "usb_controllers": [],
            "internal_keyboard_type": None,
            "trackpad_type": None,
            "pcie_webcam": False,
            "rosetta_active": False,
            "sys_patch_signed": None,
            "sys_patch_version": None,
            "sys_patch_psp_version": None,
            "sys_patch_psp_source": None,
            "ioregistry": None,
        },
    )()


def _render_recovery_readme(model: str, patcher_version: str, t2fixup_version: str) -> str:
    dual_dp = model in DUAL_DP_MODELS
    wifi = model in DROPPED_WIFI_MODELS
    copy_items = "`EFI`, `System`, `boot.efi`, and `BridgeVersion.bin`" if dual_dp else "`EFI` and `System`"
    extras = []
    if wifi:
        extras.append(
            "- Includes T2WLANInjector.kext and T2WLANHashstore.kext for SSV-safe Broadcom Wi-Fi "
            "(uses staged firmware in /usr/local/share/firmware/wifi/)."
        )
    if model in PROVIDE_CURRENT_CPU_INFO_MODELS:
        extras.append("- Enables Kernel -> Quirks -> ProvideCurrentCpuInfo for Amber Lake CPU topology.")
    if dual_dp:
        extras.append("- Includes the iMacPro1,1 5K Dual-DisplayPort diags.efi (boot.efi) chainloader.")
    extras_block = ("\n" + "\n".join(extras) + "\n") if extras else ""

    return (
        f"BridgePatcher {patcher_version} - T2 USB Recovery EFI for {model}\n"
        f"==================================================================\n\n"
        f"Target model:    {model}\n"
        f"T2TahoeFixup:    {t2fixup_version}\n"
        f"USB safety:      NVRAM->WriteFlash=false, Misc->Boot->LauncherOption=Disabled\n"
        f"SMBIOS:          Authentic pass-through (UpdateSMBIOS=false, zero serials/MLB/ROM/UUID)\n"
        f"{extras_block}\n"
        f"IMPORTANT - EXISTING TAHOE INSTALLS ONLY\n"
        f"----------------------------------------\n"
        f"1. This archive is a USB recovery EFI for an EXISTING macOS Tahoe installation\n"
        f"   on a {model}. Use it to boot back into macOS if an update or internal EFI\n"
        f"   change prevents booting.\n"
        f"2. Do NOT use this pre-built EFI for a first-time macOS Tahoe installation.\n"
        f"   Run the BridgePatcher application first so the T2 pre-flight gate verifies\n"
        f"   bridgeOS firmware (>= 22P), Startup Security Utility (No Security), and\n"
        f"   disk/partition safety.\n"
        f"3. Booting this EFI from a USB flash drive leaves your internal EFI partition\n"
        f"   and persistent SPI NVRAM untouched.\n\n"
        f"HOW TO USE ON A USB FLASH DRIVE\n"
        f"-------------------------------\n"
        f"1. Format a USB flash drive as MS-DOS (FAT) / FAT32 with GUID Partition Map.\n"
        f"2. Copy {copy_items} from this folder to the ROOT of the USB flash drive\n"
        f"   (or to the USB drive's EFI partition).\n"
        f"3. Eject the USB drive, plug it into your {model}, hold Option (Alt) while\n"
        f"   powering on, select 'EFI Boot' for the USB drive, and choose macOS Tahoe.\n"
        f"4. Once booted back into macOS, open BridgePatcher to rebuild and reinstall\n"
        f"   OpenCore onto your internal disk if needed.\n\n"
        f"RECOVERY NOTE (AppleKeyStore: sks timeout strike)\n"
        f"-------------------------------------------------\n"
        f"If an unclean shutdown or panic wedged the T2 Secure Enclave:\n"
        f"  1. Boot native macOS Recovery (Command+R, without OpenCore).\n"
        f"  2. Choose Apple menu -> Restart (do not run 'nvram -c').\n"
        f"  3. Boot macOS Tahoe again through OpenCore.\n"
    )


def _strip_macos_junk(root: Path) -> None:
    for path in list(root.rglob("*")):
        if path.name == "__MACOSX" and path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
        elif path.name == ".DS_Store" or path.name.startswith("._"):
            if path.is_file() or path.is_symlink():
                path.unlink(missing_ok=True)


def _write_deterministic_zip(source_dir: Path, top_folder_name: str, zip_path: Path) -> None:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in sorted(source_dir.rglob("*")):
            if path.is_dir():
                continue
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing non-regular file in built EFI: {path}")
            rel = path.relative_to(source_dir).as_posix()
            arcname = f"{top_folder_name}/{rel}"
            zi = zipfile.ZipInfo(arcname, date_time=FIXED_ZIP_DATE)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = (stat.S_IFREG | (st.st_mode & 0o777)) << 16
            zf.writestr(zi, path.read_bytes())


def verify_recovery_efi_zip(
    zip_path: Path,
    model: str,
    *,
    bridge_version_bytes: bytes,
    ocvalidate_bin: Path | None,
) -> None:
    slug = model_slug(model)
    prefix = f"BridgePatcher-T2-Recovery-EFI-{slug}/"
    with zipfile.ZipFile(zip_path) as zf:
        names = set(zf.namelist())
        if not names:
            raise AssertionError(f"{zip_path.name}: empty archive")
        for name in names:
            if not name.startswith(prefix):
                raise AssertionError(f"{zip_path.name}: unexpected top-level entry {name!r}")
            if name.endswith(".DS_Store") or "/__MACOSX/" in name or "/._" in name:
                raise AssertionError(f"{zip_path.name}: stray macOS metadata {name!r}")

        config_bytes = zf.read(f"{prefix}EFI/OC/config.plist")
        cfg = plistlib.loads(config_bytes)

        # BridgeVersion.bin checks
        bv_paths = [
            f"{prefix}EFI/OC/BridgeVersion.bin",
            f"{prefix}System/Library/CoreServices/BridgeVersion.bin",
        ]
        if model in DUAL_DP_MODELS:
            bv_paths.append(f"{prefix}BridgeVersion.bin")
        for bv in bv_paths:
            if zf.read(bv) != bridge_version_bytes:
                raise AssertionError(f"{zip_path.name}: {bv} payload mismatch")

        # Dual-DP vs standard boot.efi checks
        if model in DUAL_DP_MODELS:
            for req in (
                f"{prefix}boot.efi",
                f"{prefix}System/Library/CoreServices/.diagnostics/Drivers/HardwareDrivers/Product.efi",
            ):
                if req not in names:
                    raise AssertionError(f"{zip_path.name}: missing dual-DP file {req}")
            if cfg["Misc"]["Boot"]["LauncherPath"] != "\\boot.efi":
                raise AssertionError(f"{zip_path.name}: iMacPro1,1 LauncherPath must be \\boot.efi")
        else:
            if f"{prefix}System/Library/CoreServices/boot.efi" not in names:
                raise AssertionError(f"{zip_path.name}: missing System/Library/CoreServices/boot.efi")

        # Kext checks
        enabled_kexts = [k["BundlePath"] for k in cfg["Kernel"]["Add"] if k.get("Enabled")]
        expected_kexts = ["Lilu.kext", "T2TahoeFixup.kext"]
        if model in DROPPED_WIFI_MODELS:
            expected_kexts.extend(["T2WLANInjector.kext", "T2WLANHashstore.kext"])
        expected_kexts.append("EFICheckDisabler.kext")
        if enabled_kexts != expected_kexts:
            raise AssertionError(f"{zip_path.name}: enabled kexts {enabled_kexts} != {expected_kexts}")

        for k in cfg["Kernel"]["Add"]:
            if not k.get("Enabled"):
                continue
            plist_member = f"{prefix}EFI/OC/Kexts/{k['BundlePath']}/{k['PlistPath']}"
            if plist_member not in names:
                raise AssertionError(f"{zip_path.name}: missing {plist_member}")
            if k.get("ExecutablePath"):
                exe_member = f"{prefix}EFI/OC/Kexts/{k['BundlePath']}/{k['ExecutablePath']}"
                if exe_member not in names:
                    raise AssertionError(f"{zip_path.name}: missing {exe_member}")

        # Strict T2 and USB-safety invariants
        if cfg["Misc"]["Security"]["SecureBootModel"] != "Disabled":
            raise AssertionError(f"{zip_path.name}: SecureBootModel must be Disabled")
        if cfg["Misc"]["Security"]["ApECID"] != 0 or cfg["Misc"]["Security"]["DmgLoading"] != "Any":
            raise AssertionError(f"{zip_path.name}: ApECID/DmgLoading mismatch")
        if cfg["PlatformInfo"]["Automatic"] is not False or cfg["PlatformInfo"]["UpdateSMBIOS"] is not False:
            raise AssertionError(f"{zip_path.name}: PlatformInfo must preserve authentic SMBIOS")
        gen = cfg["PlatformInfo"]["Generic"]
        for field in ("SystemProductName", "SystemSerialNumber", "MLB", "SystemUUID"):
            if gen.get(field) != "":
                raise AssertionError(f"{zip_path.name}: PlatformInfo.Generic.{field} must be empty")
        if gen.get("ROM") != b"":
            raise AssertionError(f"{zip_path.name}: PlatformInfo.Generic.ROM must be empty")
        if cfg["Kernel"]["Quirks"]["DisableIoMapper"] is not False or cfg["Kernel"]["Quirks"]["DisableIoMapperMapping"] is not False:
            raise AssertionError(f"{zip_path.name}: AppleVTD quirks must stay False")
        if cfg["Kernel"]["Quirks"]["ProvideCurrentCpuInfo"] is not (model in PROVIDE_CURRENT_CPU_INFO_MODELS):
            raise AssertionError(f"{zip_path.name}: ProvideCurrentCpuInfo mismatch for {model}")
        if cfg["NVRAM"]["WriteFlash"] is not False:
            raise AssertionError(f"{zip_path.name}: NVRAM.WriteFlash must be False for USB recovery EFI")
        if cfg["Misc"]["Boot"]["LauncherOption"] != "Disabled":
            raise AssertionError(f"{zip_path.name}: Misc.Boot.LauncherOption must be Disabled for USB recovery EFI")
        if cfg["Misc"]["Boot"]["HibernateMode"] != "None":
            raise AssertionError(f"{zip_path.name}: Misc.Boot.HibernateMode must be None")
        if cfg["UEFI"]["ProtocolOverrides"]["DataHub"] is not False:
            raise AssertionError(f"{zip_path.name}: UEFI.ProtocolOverrides.DataHub must be False")
        if cfg["UEFI"]["APFS"]["EnableJumpstart"] is not False:
            raise AssertionError(f"{zip_path.name}: UEFI.APFS.EnableJumpstart must be False")

        enabled_booter_patches = {p["Comment"] for p in cfg["Booter"]["Patch"] if p.get("Enabled")}
        if "Redirect T2 ARV root-hash manifest to x86legacyap" not in enabled_booter_patches:
            raise AssertionError(f"{zip_path.name}: missing enabled ARV root-hash redirect patch")
        for section in ("Add", "Delete", "Block"):
            if APPLE_SECURE_BOOT_GUID in cfg["NVRAM"].get(section, {}):
                raise AssertionError(f"{zip_path.name}: NVRAM.{section} must never touch {APPLE_SECURE_BOOT_GUID}")
        if cfg["NVRAM"]["Add"][APPLE_BOOT_NVRAM_GUID].get("csr-active-config") != b"\x03\x08\x00\x00":
            raise AssertionError(f"{zip_path.name}: expected T2 default csr-active-config 0x0803")

        # Validate with ocvalidate (copy to temp file with +x so payloads/ is never mutated).
        if ocvalidate_bin is not None:
            with tempfile.TemporaryDirectory(prefix="bp-t2-ocvalidate-") as td:
                td_path = Path(td)
                ocv_copy = td_path / ocvalidate_bin.name
                shutil.copy2(ocvalidate_bin, ocv_copy)
                ocv_copy.chmod(0o755)
                plist_tmp = td_path / "config.plist"
                plist_tmp.write_bytes(config_bytes)
                proc = subprocess.run(
                    [str(ocv_copy), str(plist_tmp)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=60,
                )
                if proc.returncode != 0:
                    raise AssertionError(
                        f"{zip_path.name}: ocvalidate failed (exit {proc.returncode}):\n"
                        f"{proc.stdout}\n{proc.stderr}"
                    )


def build_model_recovery_efi(
    model: str,
    out_dir: Path,
    *,
    ocvalidate_bin: Path | None = None,
) -> Path:
    constants, _, os_data, build, _, defaults = _load_bridgepatcher_modules()
    if model not in EXPECTED_DROPPED_T2_MODELS:
        raise ValueError(f"Refusing to build pre-built recovery EFI for unsupported/non-dropped model: {model}")

    archive_path = out_dir / recovery_archive_name(model)
    top_folder = f"BridgePatcher-T2-Recovery-EFI-{model_slug(model)}"

    with tempfile.TemporaryDirectory(prefix=f"bp-t2-recovery-{model_slug(model)}-") as td:
        stage_dir = Path(td) / "efi"
        c = constants.Constants()
        c.custom_model = model
        c.validate = True
        c.detected_os = os_data.os_data.tahoe
        c.computer = _simulated_computer(model)
        defaults.GenerateDefaults(model, False, c, ignore_settings_file=True)
        # USB recovery isolation: never write persistent SPI NVRAM flash.
        c.nvram_write = False
        c.oc_build_path = stage_dir
        # BuildOpenCore._build_efi() calls utilities.cls() -> check_cli_args(),
        # which runs argparse over sys.argv; clear caller flags while building.
        saved_argv = sys.argv
        sys.argv = [saved_argv[0]]
        try:
            build.BuildOpenCore(model, c)
        finally:
            sys.argv = saved_argv

        # USB recovery isolation: never register a firmware boot entry for a removable drive.
        plist_path = stage_dir / "EFI" / "OC" / "config.plist"
        cfg = plistlib.loads(plist_path.read_bytes())
        cfg["Misc"]["Boot"]["LauncherOption"] = "Disabled"
        cfg.setdefault("#Revision", {})["Build-Type"] = "BridgePatcher T2 USB Recovery EFI"
        plist_path.write_bytes(plistlib.dumps(cfg, sort_keys=True))

        _strip_macos_junk(stage_dir)
        (stage_dir / "README.txt").write_text(
            _render_recovery_readme(model, c.patcher_version, c.t2tahoefixup_version),
            encoding="utf-8",
        )

        _write_deterministic_zip(stage_dir, top_folder, archive_path)

    verify_recovery_efi_zip(
        archive_path,
        model,
        bridge_version_bytes=build.T2_BRIDGE_VERSION_BIN,
        ocvalidate_bin=ocvalidate_bin,
    )
    return archive_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for T2 Recovery EFI zip files")
    parser.add_argument("--models", nargs="*", default=None, help="Optional subset of the 10 dropped T2 models")
    parser.add_argument("--skip-ocvalidate", action="store_true", help="Skip ocvalidate verification")
    parser.add_argument("--verbose", action="store_true", help="Show BridgePatcher EFI builder log output")
    args = parser.parse_args()

    if not args.verbose:
        logging.disable(logging.CRITICAL)

    allowed = dropped_t2_models()
    if args.models:
        invalid = [m for m in args.models if m not in allowed]
        if invalid:
            print(f"ERROR: Only the 10 dropped T2 models are allowed; rejected: {invalid}", file=sys.stderr)
            return 2
        selected = list(args.models)
    else:
        selected = allowed

    payloads_dir = REPO_ROOT / "payloads"
    ocvalidate_bin = None if args.skip_ocvalidate else resolve_ocvalidate(payloads_dir)
    if not args.skip_ocvalidate and ocvalidate_bin is None:
        print(f"ERROR: ocvalidate binary not found for platform {platform.system()}", file=sys.stderr)
        return 2

    args.out_dir.mkdir(parents=True, exist_ok=True)
    for model in selected:
        zip_path = build_model_recovery_efi(model, args.out_dir, ocvalidate_bin=ocvalidate_bin)
        digest = sha256_file(zip_path)
        print(f"OK: {zip_path.name} ({zip_path.stat().st_size:,} B, sha256={digest[:12]}...)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
