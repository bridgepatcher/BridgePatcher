"""
t2_preflight.py: Read-only pre-flight checks for Apple T2 Macs before macOS Tahoe
OpenCore builds and installations.
"""

from __future__ import annotations

import json
import logging
import re
import subprocess
from dataclasses import dataclass, field

from ..detections import ioreg
from . import t2_wifi_firmware, utilities

logger = logging.getLogger(__name__)

APPLE_SECURE_BOOT_GUID = "94B73556-2197-4702-82A8-3E1337DAFBFB"
APPLE_STARTUP_MGR_GUID = "5EEB160F-45FB-4CE9-B4E3-610359ABF6F8"
APPLE_IGNITION_GUID = "40A0DDD2-77F8-4392-B4A3-1E7304206516"
APPLE_BOOT_GUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"

T2_COPROCESSOR_VERSION = 0x20000
# 22P = macOS 15 Sequoia / macOS 14 Sonoma 14.7+, 23P/24P (e.g. 23P2048, 24P6005) =
# Sonoma 14.8+ / Sequoia / Tahoe. Pre-22P bridgeOS (Catalina 17P through early Sonoma 21P)
# breaks Tahoe LocalAuthentication / AppleCredentialManager GUI auth.
MIN_SUPPORTED_BRIDGE_TRAIN = 22
_MIN_DOTTED_BRIDGE_TRAIN = 15
_MAX_DOTTED_BRIDGE_TRAIN = 99

_BRIDGE_BUILD_RE = re.compile(r"^(\d+)[A-Z]")
_IBRIDGE_PREFIX_RE = re.compile(r"iBridge:\s*(\d+)\.\d+")
_DOTTED_VERSION_RE = re.compile(r"^(\d{2})\.\d+")


@dataclass(frozen=True)
class T2HostState:
    """Snapshot of read-only T2 hardware, firmware, and NVRAM state."""

    host_model: str
    coprocessor_version: int | None = None
    secure_boot_policy: int | None = None
    external_boot_allowed: bool | None = None
    hardware_model: str | None = None
    bridge_build: str | None = None
    boot_rom_version: str | None = None
    bos_update_started: bool = False
    ignition_failure_present: bool = False
    failed_boot_policy: int | None = None
    failed_boot_volume_uuid: str | None = None
    activation_lock_present: bool = False
    apple_vtd_attached: bool | None = None
    wifi_firmware_staged: bool | None = None


@dataclass
class T2PreflightResult:
    """Evaluated T2 pre-flight status with hard blockers and warnings."""

    status: str  # "not_applicable", "pass", "warn", "block"
    blocks: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    bridge_train: int | None = None
    app_store_link: str | None = None

    @property
    def blocked(self) -> bool:
        return self.status == "block" or bool(self.blocks)


def parse_bridge_train(bridge_build: str | None, boot_rom_version: str | None = None) -> int | None:
    """Extract numeric bridgeOS major train from build or Boot ROM version strings.

    Handles '22P6105', '24P6005', '22.16.15391.0.0,0', and '2075.140.4.0.0 (iBridge: 22.16.15391.0.0,0)'.
    Ignores bare 3- or 4-digit x86 EFI Boot ROM strings such as '2075.140.4.0.0'.
    """
    for raw in (bridge_build, boot_rom_version):
        if not raw:
            continue
        text = raw.strip()
        match = _BRIDGE_BUILD_RE.match(text)
        if match:
            return int(match.group(1))
        match = _IBRIDGE_PREFIX_RE.search(text)
        if match:
            return int(match.group(1))
        match = _DOTTED_VERSION_RE.match(text)
        if match:
            train = int(match.group(1))
            if _MIN_DOTTED_BRIDGE_TRAIN <= train <= _MAX_DOTTED_BRIDGE_TRAIN:
                return train
    return None


def _nvram_int(variable: str, guid: str) -> int | None:
    raw = utilities.get_nvram(variable, guid, decode=False)
    if isinstance(raw, bytes) and raw:
        return int.from_bytes(raw, byteorder="little")
    if isinstance(raw, int):
        return raw
    return None


def _read_coprocessor_version() -> int | None:
    entry = ioreg.IORegistryEntryFromPath(ioreg.kIOMasterPortDefault, b"IODeviceTree:/efi/platform")
    if not entry:
        return None
    try:
        value = ioreg.IORegistryEntryCreateCFProperty(
            entry, "apple-coprocessor-version", ioreg.kCFAllocatorDefault, ioreg.kNilOptions
        )
        if value is None:
            return None
        native = ioreg.corefoundation_to_native(value)
        if isinstance(native, bytes) and native:
            return int.from_bytes(native, byteorder="little")
        if isinstance(native, int):
            return native
        return None
    finally:
        ioreg.IOObjectRelease(entry)


def _parse_external_boot(raw: object) -> bool | None:
    if not isinstance(raw, str):
        return None
    lowered = raw.strip().lower()
    if "disallow" in lowered or "disabled" in lowered:
        return False
    if "allow" in lowered or "enabled" in lowered or "external" in lowered:
        return True
    return None


def _probe_sp_hardware_ibridge_rom() -> str | None:
    try:
        proc = subprocess.run(
            ["/usr/sbin/system_profiler", "SPHardwareDataType", "-json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        entries = json.loads(proc.stdout).get("SPHardwareDataType") or []
        if not entries:
            return None
        rec = entries[0]
        for key in ("boot_rom_version", "system_firmware_version"):
            val = rec.get(key)
            if isinstance(val, str) and _IBRIDGE_PREFIX_RE.search(val):
                return val
    except (subprocess.SubprocessError, OSError, json.JSONDecodeError, ValueError) as exc:
        logger.debug("t2_preflight: SPHardwareDataType fallback probe failed: %s", exc)
    return None


def _probe_sp_ibridge() -> tuple[str | None, str | None, bool | None]:
    bridge_build: str | None = None
    boot_rom: str | None = None
    ext_boot: bool | None = None
    try:
        proc = subprocess.run(
            ["/usr/sbin/system_profiler", "SPiBridgeDataType", "-json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            entries = json.loads(proc.stdout).get("SPiBridgeDataType") or []
            if entries:
                rec = entries[0]
                bridge_build = rec.get("ibridge_build") or None
                boot_rom = rec.get("ibridge_boot_rom_version") or None
                ext_boot = _parse_external_boot(rec.get("ibridge_external_boot"))
    except (subprocess.SubprocessError, OSError, json.JSONDecodeError, ValueError) as exc:
        logger.debug("t2_preflight: SPiBridgeDataType probe failed: %s", exc)

    if bridge_build is None and boot_rom is None:
        boot_rom = _probe_sp_hardware_ibridge_rom()

    return bridge_build, boot_rom, ext_boot


def _probe_apple_vtd_attached() -> bool | None:
    try:
        # -r starts at matching AppleVTD entries; without -r, -d 1 stops at Root.
        proc = subprocess.run(
            ["/usr/sbin/ioreg", "-r", "-c", "AppleVTD", "-d", "1"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0:
            return "<class AppleVTD," in proc.stdout
    except (subprocess.SubprocessError, OSError) as exc:
        logger.debug("t2_preflight: AppleVTD probe failed: %s", exc)
    return None


def probe_t2_host_state(host_model: str) -> T2HostState:
    """Collect read-only T2 hardware, NVRAM, bridgeOS, Wi-Fi staging, and IOMMU state."""
    coproc = _read_coprocessor_version()
    sb_policy = _nvram_int("AppleSecureBootPolicy", APPLE_SECURE_BOOT_GUID)
    hw_model = utilities.get_nvram("HardwareModel", APPLE_SECURE_BOOT_GUID, decode=True)
    bos_started = (
        utilities.get_nvram("BOSUpdateStarted", APPLE_BOOT_GUID, decode=False) is not None
        or utilities.get_nvram("BOSUpdateStarted", APPLE_IGNITION_GUID, decode=False) is not None
    )
    ignition_failure = any(
        utilities.get_nvram(key, APPLE_IGNITION_GUID, decode=False) is not None
        for key in (
            "ignition-failure-boot",
            "ignition-failure-code",
            "ignition-failure-reason",
            "ignition-failure-stage",
            "ignition-failure-volume",
        )
    )
    failed_policy = _nvram_int("AppleFailedBootPolicy", APPLE_STARTUP_MGR_GUID)
    failed_uuid = utilities.get_nvram("AppleFailedBootVolumeUUID", APPLE_STARTUP_MGR_GUID, decode=True)
    activation_lock = (
        utilities.get_nvram("fmm-mobileme-token-FMM-BridgeHasAccount", APPLE_BOOT_GUID, decode=False) is not None
    )
    bridge_build, boot_rom, ext_boot = _probe_sp_ibridge()
    vtd_attached = _probe_apple_vtd_attached()

    wifi_staged: bool | None = None
    if t2_wifi_firmware.get_model_wifi_spec(host_model) is not None:
        wifi_staged = t2_wifi_firmware.is_firmware_staged(host_model)

    return T2HostState(
        host_model=host_model,
        coprocessor_version=coproc,
        secure_boot_policy=sb_policy,
        external_boot_allowed=ext_boot,
        hardware_model=hw_model if isinstance(hw_model, str) else None,
        bridge_build=bridge_build,
        boot_rom_version=boot_rom,
        bos_update_started=bos_started,
        ignition_failure_present=ignition_failure,
        failed_boot_policy=failed_policy,
        failed_boot_volume_uuid=failed_uuid if isinstance(failed_uuid, str) else None,
        activation_lock_present=activation_lock,
        apple_vtd_attached=vtd_attached,
        wifi_firmware_staged=wifi_staged,
    )


def _resolve_target_os_info(target_model: str) -> tuple[int | None, str | None, str | None]:
    """Return (max_os_kernel, marketing_name, app_store_link) for target_model."""
    from ..datasets import os_data, smbios_data

    entry = smbios_data.smbios_dictionary.get(target_model)
    if not entry:
        return None, None, None

    last_supported = entry.get("Max OS Supported")
    if last_supported is None or last_supported == os_data.os_data.max_os:
        return last_supported, None, None

    last_name = (
        f"macOS {os_data.os_conversion.convert_kernel_to_marketing_name(last_supported)} "
        f"{os_data.os_conversion.kernel_to_os(last_supported)}"
    )
    app_store_link = os_data.app_store_installer_links.get(last_supported)
    return last_supported, last_name, app_store_link


def evaluate_t2_preflight(
    state: T2HostState,
    target_model: str,
    include_unreadable_bridge_warning: bool = True,
    host_is_hackintosh: bool = False,
) -> T2PreflightResult:
    """Evaluate T2 pre-install gates for a target model against probed host state."""
    if host_is_hackintosh or not utilities.is_t2_mac(target_model) or target_model != state.host_model:
        return T2PreflightResult(status="not_applicable")

    if state.coprocessor_version is not None and state.coprocessor_version != T2_COPROCESSOR_VERSION:
        return T2PreflightResult(status="not_applicable")

    from ..datasets import os_data

    last_supported, last_name, model_app_store_link = _resolve_target_os_info(target_model)
    is_native_tahoe_mac = last_supported == os_data.os_data.max_os
    is_sonoma_capped = last_supported == os_data.os_data.sonoma

    blocks: list[str] = []
    warnings: list[str] = []
    block_app_store_link: str | None = None

    bridge_train = parse_bridge_train(state.bridge_build, state.boot_rom_version)
    if bridge_train is not None:
        if bridge_train < MIN_SUPPORTED_BRIDGE_TRAIN:
            label = state.bridge_build or state.boot_rom_version or f"{bridge_train}P"
            if is_native_tahoe_mac:
                warnings.append(
                    f"T2 bridgeOS firmware ({label}) is older than bridgeOS 22P (22.16). "
                    "Before installing macOS Tahoe on this Mac, update macOS natively via "
                    "System Settings -> Software Update (or run a DFU Revive from a second Mac) "
                    "so bridgeOS is up to date."
                )
            elif is_sonoma_capped:
                blocks.append(
                    f"T2 bridgeOS firmware ({label}) is older than bridgeOS 22P (22.16) required for macOS Tahoe. "
                    "Unsupported T2 Macs do not receive bridgeOS updates during a Tahoe install, "
                    "and pre-22P firmware breaks Tahoe GUI password prompts, iCloud sign-in, and Touch ID. "
                    f"Update natively to the latest {last_name} release first "
                    "(macOS Sonoma 14.7+ / 14.8+ includes 22P/23P bridgeOS via System Settings -> Software Update "
                    "or the Mac App Store), or run a DFU Revive from a second Mac before installing macOS Tahoe."
                )
                block_app_store_link = model_app_store_link
            else:
                target_os_text = last_name or "the latest natively supported macOS"
                blocks.append(
                    f"T2 bridgeOS firmware ({label}) is older than bridgeOS 22P (22.16) required for macOS Tahoe. "
                    "Unsupported T2 Macs do not receive bridgeOS updates during a Tahoe install, "
                    "and pre-22P firmware breaks Tahoe GUI password prompts, iCloud sign-in, and Touch ID. "
                    f"Update natively to {target_os_text} first (via System Settings -> Software Update "
                    "or the Mac App Store), or run a DFU Revive from a second Mac before installing macOS Tahoe."
                )
                block_app_store_link = model_app_store_link
    elif include_unreadable_bridge_warning:
        if is_sonoma_capped:
            source_hint = f" (from {last_name} 14.7+ / 14.8+ or DFU Revive)"
        elif last_name:
            source_hint = f" (from {last_name} or DFU Revive)"
        else:
            source_hint = ""
        warnings.append(
            "Could not read the T2 bridgeOS firmware version from SPiBridgeDataType. "
            "Verify with `system_profiler SPiBridgeDataType` that your T2 is updated to "
            f"bridgeOS 22.16 / 22P or newer{source_hint} before installing macOS Tahoe."
        )

    # Secure Boot & External Boot are reminders (not build blockers) so new T2 users can follow
    # BridgePatcher's standard flow: build/install OpenCore first, then disable Secure Boot in
    # native Recovery on reboot.
    if state.secure_boot_policy is None:
        warnings.append(
            "AppleSecureBootPolicy could not be read under 94B73556-... in NVRAM. "
            "Keep OpenCore SecureBootModel set to Disabled and ensure Startup Security Utility "
            "is set to No Security in native Recovery before booting OpenCore."
        )
    elif state.secure_boot_policy != 0:
        policy_label = {1: "Medium Security", 2: "Full Security"}.get(
            state.secure_boot_policy, f"0x{state.secure_boot_policy:02x}"
        )
        warnings.append(
            f"Startup Security Utility is currently set to {policy_label}. After installing OpenCore, "
            "boot native macOS Recovery (Command+R), open Startup Security Utility, set Secure Boot "
            "to No Security, and allow booting from external media before booting macOS Tahoe."
        )

    if state.external_boot_allowed is False and state.secure_boot_policy == 0:
        warnings.append(
            "External boot is disallowed in Startup Security Utility. Enable "
            "'Allow booting from external or removable media' in native Recovery if booting OpenCore from USB."
        )

    if state.hardware_model and "x86legacy" in state.hardware_model.lower() and state.secure_boot_policy != 0:
        warnings.append(
            "HardwareModel reports x86legacyap without No Security (0x00), indicating an existing "
            "OpenCore SecureBootModel override. Rebuilding OpenCore with SecureBootModel=Disabled "
            "and setting No Security in Recovery will clear this conflict."
        )

    if state.bos_update_started or state.ignition_failure_present:
        warnings.append(
            "Interrupted bridgeOS update state (BOSUpdateStarted / ignition-failure) is present in NVRAM. "
            "Finish updating your last supported native macOS or perform a DFU Revive (not Restore) "
            "before installing macOS Tahoe."
        )

    if state.failed_boot_policy is not None:
        warnings.append(
            f"Startup Manager recorded AppleFailedBootPolicy=0x{state.failed_boot_policy:02x} under "
            "5EEB160F-... (can trigger Boot Recovery Assistant's software update prompt). "
            "Ensure native macOS / bridgeOS is up to date before booting the Tahoe installer."
        )

    if state.apple_vtd_attached is False:
        warnings.append(
            "AppleVTD IOMMU is not attached on the current boot (often caused by an older OpenCore "
            "config with DisableIoMapper or DisableIoMapperMapping enabled). Rebuilding OpenCore now "
            "will correct this; perform a clean restart afterward."
        )

    if state.activation_lock_present:
        warnings.append(
            "Find My Mac / Activation Lock is active on this T2 chip. If you ever need to update "
            "bridgeOS from a second Mac, use DFU Revive only, never DFU Restore, which erases the "
            "internal SSD and triggers Activation Lock."
        )

    wifi_spec = t2_wifi_firmware.get_model_wifi_spec(target_model)
    if wifi_spec is not None:
        chip, _, verified = wifi_spec
        if verified and state.wifi_firmware_staged is False:
            warnings.append(
                f"{target_model} ({chip}) Wi-Fi firmware is not staged yet. Use "
                "macOS -> Stage T2 Wi-Fi Firmware (Fetch from Apple ~60 MB or local installer) "
                "to enable Wi-Fi on Tahoe without breaking SSV, FileVault, or Touch ID."
            )

    if blocks:
        status = "block"
    elif warnings:
        status = "warn"
    else:
        status = "pass"

    return T2PreflightResult(
        status=status,
        blocks=blocks,
        warnings=warnings,
        bridge_train=bridge_train,
        app_store_link=block_app_store_link,
    )


def run_t2_preflight(
    target_model: str,
    host_model: str,
    include_unreadable_bridge_warning: bool = True,
    host_is_hackintosh: bool = False,
) -> T2PreflightResult:
    """Probe the live host (only when targeting the same T2 model) and evaluate pre-flight gates."""
    if host_is_hackintosh or not utilities.is_t2_mac(target_model) or target_model != host_model:
        return T2PreflightResult(status="not_applicable")
    state = probe_t2_host_state(host_model)
    return evaluate_t2_preflight(
        state,
        target_model,
        include_unreadable_bridge_warning=include_unreadable_bridge_warning,
        host_is_hackintosh=host_is_hackintosh,
    )


def format_preflight_summary(result: T2PreflightResult) -> str:
    """Render blockers and warnings into concise plain text for logs and dialogs."""
    lines: list[str] = []
    if result.blocks:
        lines.append("Required before continuing:")
        for item in result.blocks:
            lines.append(f"- {item}")
    if result.warnings:
        if lines:
            lines.append("")
        lines.append("Notes & warnings:")
        for item in result.warnings:
            lines.append(f"- {item}")
    return "\n".join(lines)


def firmware_update_notice(host_model: str | None) -> str:
    """
    Explain what to check before a native macOS update, which can also update bridgeOS.

    A power cut while the T2 is being updated can leave the Mac unbootable until it
    is revived from a second Mac. BridgePatcher can't detect planned outages, so this
    is a reminder and not a check. Returns "" for models without a T2.
    """
    if not host_model or not utilities.is_t2_mac(host_model):
        return ""

    if host_model.startswith("MacBook"):
        power_notes = [
            "Charge your MacBook to at least 50% and keep it connected to its charger until the update is finished.",
        ]
    else:
        power_notes = [
            (
                "This Mac has no battery. Check that no power outages are planned in your area, and don't "
                "update during a storm or if your power is unreliable."
            ),
            "If you have a UPS, connect your Mac to it.",
        ]

    notes = "\n".join(f"- {note}" for note in [*power_notes, "Back up your data first."])
    return (
        "Installing this macOS update can also update the T2 firmware (bridgeOS). Your Mac may shut down and "
        "turn back on by itself. Don't unplug it or turn it off, even if the screen stays black for several "
        "minutes.\n\n"
        "If the power fails during the firmware update, your Mac may not start anymore until you revive it "
        "from a second Mac.\n\n"
        f"{notes}"
    )
