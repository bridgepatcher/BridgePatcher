"""
security.py: Class for handling macOS Security Patches, invocation from build.py
"""

import logging
import binascii
import sys

from . import support
from .. import constants
from ..support import utilities
from ..datasets import (
    model_array,
    smbios_data,
    os_data
)

# T2 Macs macOS Tahoe supports natively.
_TAHOE_NATIVE_T2_MODELS = ("MacBookPro16,1", "MacBookPro16,2", "MacBookPro16,4", "iMac20,1", "iMac20,2", "MacPro7,1")


def is_unsupported_t2_mac(model: str) -> bool:
    """
    True if `model` is a T2 Mac that Apple does not support on macOS Tahoe
    (e.g. Macmini8,1, MacBookPro16,3, iMacPro1,1). Such models only ever use
    BridgePatcher to run Tahoe and newer, so they must always be treated as a Tahoe target,
    regardless of which macOS the build host is currently running.

    Indexes smbios_dictionary directly on purpose: every model in T2Macs must have
    an entry, and a missing one should fail loudly instead of being silently
    classified as "natively supported".
    """
    if model not in model_array.T2Macs:
        return False
    return smbios_data.smbios_dictionary[model]["Max OS Supported"] < os_data.os_data.tahoe


class BuildSecurity:
    """
    Build Library for Security Patch Support
    Invoke from build.py
    """

    def __init__(self, model: str, global_constants: constants.Constants, config: dict) -> None:
        self.model: str = model
        self.config: dict = config
        self.constants: constants.Constants = global_constants

        # ── Global Hardware & OS Targets Scopes ───────────────────────
        # Tahoe target detection.
        # detected_os is the macOS the build host is running, not the build target, so an
        # unsupported T2 Mac building from native Sequoia must be caught via the model.
        self.is_tahoe_target: bool = (
            self.constants.detected_os >= os_data.os_data.tahoe
            or is_unsupported_t2_mac(self.model)
        )

        self._build()

    # ------------------------------------------------------------------
    # NVRAM helpers
    # ------------------------------------------------------------------

    def _read_nvram_string(self, uuid: str, key: str) -> str:
        """Utility helper to read an existing NVRAM string safely."""
        if uuid in self.config.get("NVRAM", {}).get("Add", {}):
            return self.config["NVRAM"]["Add"][uuid].get(key, "")
        return ""

    def _update_nvram_string(self, uuid: str, key: str, value: str) -> None:
        """
        Merges boot-arg tokens into an NVRAM string variable. Flags are only
        added once; key=value tokens replace an existing token with the same key.
        """
        if "NVRAM" not in self.config:
            self.config["NVRAM"] = {"Add": {}}
        if "Add" not in self.config["NVRAM"]:
            self.config["NVRAM"]["Add"] = {}
        if uuid not in self.config["NVRAM"]["Add"]:
            self.config["NVRAM"]["Add"][uuid] = {}

        current_value = self.config["NVRAM"]["Add"][uuid].get(key, "")
        merged = utilities.merge_boot_args(current_value, value)
        if merged or key in self.config["NVRAM"]["Add"][uuid]:
            self.config["NVRAM"]["Add"][uuid][key] = merged

    def _set_nvram_value(self, uuid: str, key: str, value: any, overwrite: bool = False) -> None:
        """
        Sets an NVRAM variable. If overwrite is False, only sets if the
        key is absent.
        """
        if "NVRAM" not in self.config:
            self.config["NVRAM"] = {"Add": {}}
        if "Add" not in self.config["NVRAM"]:
            self.config["NVRAM"]["Add"] = {}
        if uuid not in self.config["NVRAM"]["Add"]:
            self.config["NVRAM"]["Add"][uuid] = {}

        if overwrite or key not in self.config["NVRAM"]["Add"][uuid]:
            self.config["NVRAM"]["Add"][uuid][key] = value

    # ------------------------------------------------------------------
    # Model detection helpers
    # ------------------------------------------------------------------

    def _is_t2_mac(self) -> bool:
        """Return True if the current model has a T2 security chip."""
        return utilities.is_t2_mac(self.model, self.constants)

    # ------------------------------------------------------------------
    # T2 security helpers
    # ------------------------------------------------------------------

    def _apply_t2_memory_descriptor_overrides(self, apple_nvram_uuid: str) -> None:
        if not self.model in model_array.T2Macs:
            logging.error(f"By accident, we executed logic for T2 Macs while {self.model} doesn't have the T2 chip. Aborting.")
            sys.exit(3) # # sollte normalerweise niemals hier erreichen - falls die Programme durch einen Angreifer ausgetrickst wurde, dass es nicht um T2 Mac handelt statt um ein T2 Mac, nur denn wird es hier erreichen
        else:
            """Apply mandatory security overrides required for T2 Macs to boot."""
            logging.info("- Applying T2 memory descriptor overrides (T2 ONLY)")

            # Configure raw boundaries cleanly
            self.config["Misc"]["Security"]["SecureBootModel"] = "Disabled"
            self.config["Misc"]["Security"]["DmgLoading"]      = "Any"
            self.config["Misc"]["Security"]["ApECID"]          = 0

            # FIX: Keyword-Typo korrigiert
            self._update_nvram_string(apple_nvram_uuid, "boot-args", "ipc_control_port_options=0 -v keepsyms=1 nvme_shutdown_timestamp=0")

    # ------------------------------------------------------------------
    # Main build entry point
    # ------------------------------------------------------------------

    def _build(self) -> None:
        """Kick off Security Build Process."""
        APPLE_NVRAM_UUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"
        PATCHER_NVRAM_UUID = constants.NVRAM_GUID

        # ==============================================================
        # GLOBAL EVALUATION: Universal AMFIPass Injection Engine
        # ==============================================================
        # The value depends only on the model and the target OS, so compute it
        # up front; the actual kext injection still happens at the end.
        # It decides whether AMFIPass is injected, not whether amfi=0x80 is set
        # (that is disable_amfi's job, see the non-T2 branch below).
        needs_amfipass = False

        if self._is_t2_mac():
            if self.is_tahoe_target:
                needs_amfipass = True
        else:
            if self.model in model_array.T2Macs:
                logging.error(f"By accident, we executed logic for non-T2 Macs while {self.model} has the T2 chip. Aborting. Try reinstalling BridgePatcher.")
                sys.exit(3) # sollte normalerweise niemals hier erreichen - falls die Programme durch einen Angreifer ausgetrickst wurde, dass ein T2 Mac nicht ein T2 Mac ist, nur denn wird es hier erreichen
            else:
                if smbios_data.smbios_dictionary[self.model]["Max OS Supported"] < os_data.os_data.sonoma:
                    needs_amfipass = True

        # ==============================================================
        # Branch A: T2 Mac Consolidated Security Configuration
        # ==============================================================
        if self._is_t2_mac():
            if not self.model in model_array.T2Macs:
                logging.error(f"By accident, we executed logic for T2 Macs while {self.model} doesn't have the T2 chip. Aborting.")
                sys.exit(3) # # sollte normalerweise niemals hier erreichen - falls die Programme durch einen Angreifer ausgetrickst wurde, dass es nicht um T2 Mac handelt statt um ein T2 Mac, nur denn wird es hier erreichen
            else:
                logging.info("- T2 Mac detected — applying consolidated T2 security settings")
                logging.info(f"{self.model} has a T2 chip.")

                # 1. Base initialization & OS Target Checks (Zwingend als Erstes!)
                self._apply_t2_memory_descriptor_overrides(APPLE_NVRAM_UUID)

                # 2. Preserve Apple firmware Intel iGPU DeviceProperties on all T2 Macs:
                # macOS 26 Tahoe's AppleIntel{CFL,KBL,ICLLP}GraphicsFramebuffer and
                # AppleIntel{KBL,ICL}Graphics kexts still match every T2 Intel PCI device ID
                # (0x3E9B, 0x3EA5, 0x3EA6, 0x87C0, 0x8A52/0x8A53/0x8A5C) and include all of
                # their native AAPL,ig-platform-id tables without board-id checks. Overriding
                # them on-device corrupted con0 (0x0 on MBP15,1/15,3; 0x400 DP instead of LVDS
                # 0x2 on single-iGPU T2 MacBooks), spoofed Amber Lake 0x87C0 to Coffee Lake
                # 0x3EA5 on MacBookAir8,1/8,2, and added igfxgl=1 igfxmetal=1 (which strips
                # MetalPluginClassName and MetalStatisticsName in WhateverGreen).

                # 3./4. Removed boot-args (no effect on T2 Macs):
                #  - -disable_sidecar_mac: FeatureUnlock arg, but FeatureUnlock is only injected
                #    for models with Max OS Supported < Sonoma, i.e. never on a T2 Mac.
                #  - -disable_media_analysis: not read by FeatureUnlock or the kernel.
                #  - igfxonln=1 forceRenderStandby=0: misc.py _t2_handling() adds
                #    them for every T2 Mac anyway.
                #  - agdpmod=vit9696: authentic-SMBIOS T2 Macs keep native AppleGraphicsDevicePolicy
                #    (Config4 on iMacPro1,1, Config3 on iMac20,1/20,2, Default on all others);
                #    misc.py only adds agdpmod when SMBIOS spoofing is explicitly enabled.
                #  - -amfipassbeta: added by the AMFIPass block below whenever AMFIPass.kext
                #    is actually injected (Tahoe target); without the kext it does nothing.

                if self.is_tahoe_target:
                    logging.info("- Injecting T2TahoeFixup for macOS Tahoe bypass on T2")
                    support.BuildSupport(self.model, self.constants, self.config).enable_t2tahoefixup()

                    # SIP 0x803 (CSR_ALLOW_UNTRUSTED_KEXTS | CSR_ALLOW_UNRESTRICTED_FS |
                    # CSR_ALLOW_UNAUTHENTICATED_ROOT). Without CSR_ALLOW_UNAUTHENTICATED_ROOT,
                    # authenticated-root stays enabled and APFS / UpdateBrainService insist on
                    # Apple's sealed snapshot verification, failing Stage 2 at
                    # "MSU: Starting prepare" with Error -81 (#639).
                    # misc.py _t2_handling() also sets it for every T2 Mac, but build.py
                    # swallows per-module exceptions, so an earlier failure in misc.py would
                    # silently drop it. Set it here too so Tahoe targets always get it.
                    logging.info("- Set SIP to allow unauthenticated root on T2 for macOS Tahoe (03080000)")
                    self._set_nvram_value(APPLE_NVRAM_UUID, "csr-active-config", binascii.unhexlify("03080000"), overwrite=True)

                    if is_unsupported_t2_mac(self.model):
                        # macOS Tahoe dropped per-model OS.dmg.root_hash.<model>ap.im4m
                        # manifests for 2018-2019 T2 Macs (e.g. j174ap on Macmini8,1).
                        # boot.efi's SBGMFNS reads the real T2 HardwareModel UEFI variable
                        # and fails EB.RH.LRH with Err(0xE), leaving gARV_payload_bytes NULL
                        # and panicking apfs_vfsop_mount with Need authenticator (81).
                        # Redirecting SBGMFNS to x86legacyap loads OS.dmg.root_hash.x86legacyap.im4m,
                        # which AppleImage4's __chip_x86_ap_void validates natively under
                        # AppleSecureBootPolicy = 0 (No Security).
                        logging.info("- Redirecting T2 ARV root-hash manifest lookup to x86legacyap")
                        support.BuildSupport(self.model, self.constants, self.config).get_item_by_kv(
                            self.config["Booter"]["Patch"],
                            "Comment",
                            "Redirect T2 ARV root-hash manifest to x86legacyap",
                        )["Enabled"] = True

                    # T2TahoeFixup (replaces SpoofVMM) needs no boot-args: it detects the
                    # T2 Macs Apple dropped from Tahoe by their bridge board itself, keeps
                    # the native board-id and only reports the J214kAP bridge-model /
                    # Mac-5F9802EFE386AA28 (MacBookPro16,2) to the installer processes.
                    # Its own boot-args are for testing only (-t2tahoefixupoff / -t2off,
                    # -t2tahoefixupdbg / -t2dbg, -t2tahoefixupbeta / -t2beta,
                    # -t2tahoeforce, -t2tahoedormant, -t2acmfallback, -t2noacmfix,
                    # -t2spoofboard, -t2noapboardfix, -t2novfs, -t2nobtcoexfix,
                    # t2tahoe-bridge=, t2tahoe-board=), so BridgePatcher doesn't add any. The old
                    # SpoofVMM args (-spoofvmmbid etc.) are scrubbed in build.py.

                if self.constants.t2_installer_workaround is True:
                    logging.info("- Enabling T2 Installer Workarounds")
                    # Models macOS Tahoe supports natively. T2TahoeFixup 1.0.22+ detects them
                    # (model + board-id) and stays dormant, but -t2tahoeforce skips that check
                    # entirely and forces its Stage 1/2 hooks on, which brings back the Stage 1
                    # duplicate extraction (Code=1004) 1.0.22 fixed on MacBookPro16,1/16,4.
                    # So these models never get -t2tahoeforce (a leftover one is removed).
                    tahoe_native_t2 = self.model in _TAHOE_NATIVE_T2_MODELS
                    removed_args = ("igfxgl=1", "igfxmetal=1", "igfxfw=2") + (("-t2tahoeforce",) if tahoe_native_t2 else ())
                    current_args = self._read_nvram_string(APPLE_NVRAM_UUID, "boot-args").split()
                    cleaned_args = [arg for arg in current_args if arg not in removed_args]
                    if "NVRAM" in self.config and "Add" in self.config["NVRAM"] and APPLE_NVRAM_UUID in self.config["NVRAM"]["Add"]:
                        self.config["NVRAM"]["Add"][APPLE_NVRAM_UUID]["boot-args"] = " ".join(cleaned_args)

                    t2_force_arg = "" if tahoe_native_t2 else " -t2tahoeforce"
                    # Discrete-GPU T2 models (dual-GPU MacBookPros/iMacs and dGPU-only iMacPro1,1/MacPro7,1)
                    # use -wegoff during installer/recovery passes so WhateverGreen does not interfere with
                    # gmux/dGPU display output (-igfxvesa is a no-op on models with no Intel iGPU).
                    # Single-iGPU models require -igfxvesa to bypass the unaccelerated console hang at cons[.
                    if self.model in (
                        "MacBookPro15,1", "MacBookPro15,3", "MacBookPro16,1", "MacBookPro16,4",
                        "iMacPro1,1", "iMac20,1", "iMac20,2", "MacPro7,1",
                    ):
                        self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", f"-wegoff{t2_force_arg} -amfipassbeta")
                    else:
                        self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", f"-igfxvesa{t2_force_arg} -amfipassbeta")

                # 5. Hard Structural Boundaries Pass
                logging.info("- Final T2 verification pass (Enforcing absolute boundaries)")
                self.config["Misc"]["Security"]["SecureBootModel"] = "Disabled"
                self.config["Misc"]["Security"]["ApECID"]          = 0
                self.config["Misc"]["Security"]["DmgLoading"]      = "Any"

                logging.info("  > Final T2 verification complete. ")

        # ==============================================================
        # Branch B: Non-T2 Mac Configuration (PROTECTED VIA ELSE)
        # ==============================================================
        else:
            if self.model in model_array.T2Macs:
                logging.error(f"By accident, we executed logic for non-T2 Macs while {self.model} has the T2 chip. Aborting. Try reinstalling BridgePatcher.")
                sys.exit(3) # sollte normalerweise niemals hier erreichen - falls die Programme durch einen Angreifer ausgetrickst wurde, dass ein T2 Mac nicht ein T2 Mac ist, nur denn wird es hier erreichen
            else:
                logging.info("- Non-T2 Mac detected — isolating legacy environment execution chain")
                logging.info(f"{self.model} has no T2 chip.")
                if self.constants.sip_status is False or self.constants.custom_sip_value:
                    logging.info("- Non-T2 Mac: SIP lowered — applying SIP-related settings")

                    self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", "ipc_control_port_options=0")

                    if self.constants.wxpython_variant is True:
                        support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                            "AutoPkgInstaller.kext", self.constants.autopkg_version, self.constants.autopkg_path
                        )

                    if self.constants.custom_sip_value:
                        logging.info(f"- Setting SIP value to: {self.constants.custom_sip_value}")
                        sip_hex = utilities.string_to_hex(self.constants.custom_sip_value.lstrip("0x"))
                        self._set_nvram_value(APPLE_NVRAM_UUID, "csr-active-config", sip_hex, overwrite=True)
                    elif self.constants.sip_status is False:
                        logging.info("- Set SIP to allow Root Volume patching")
                        self._set_nvram_value(APPLE_NVRAM_UUID, "csr-active-config", binascii.unhexlify("03080000"), overwrite=True)

                    logging.info("- Allowing FileVault on Root Patched systems")
                    support.BuildSupport(self.model, self.constants, self.config).get_item_by_kv(
                        self.config["Kernel"]["Patch"], "Comment", "Force FileVault on Broken Seal"
                    )["Enabled"] = True
                    self._update_nvram_string(PATCHER_NVRAM_UUID, f"{constants.NVRAM_PREFIX}Settings", "-allow_fv")

                    logging.info("- Enabling KC UUID mismatch patch")
                    self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", "-nokcmismatchpanic")
                    support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                        "RSRHelper.kext", self.constants.rsrhelper_version, self.constants.rsrhelper_path
                    )

                # Non-T2 Macs get the same AMFI / Library Validation settings as Dortania's
                # builder: nothing unless the hardware probes ask for it (disable_cs_lv),
                # no attestation bypass (-oas_skip_attestation / IAS_ENV_SKIP_ATTESTATION)
                # and no -amfipassbeta (issue #788).
                #
                # amfi=0x80 is decided by the hardware probes in defaults.py (disable_amfi),
                # not by whether AMFIPass gets injected: AMFIPass only trusts root patches
                # signed by Dortania's CA, and BridgePatcher signs them with its own
                # certificate, so AMFIPass alone can't load them (issue #788). That is also
                # why defaults.py _check_amfipass_supported() no longer resets disable_amfi.
                # Gating this on 'not needs_amfipass' dropped amfi=0x80 for every
                # pre-Sonoma Mac (e.g. MacBookPro7,1).
                if self.constants.disable_cs_lv is True:
                    if self.constants.disable_amfi is True:
                        logging.info("- Disabling AMFI (non-T2)")
                        self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", "amfi=0x80")
                    else:
                        logging.info("- Disabling Library Validation (non-T2)")
                    support.BuildSupport(self.model, self.constants, self.config).get_item_by_kv(
                        self.config["Kernel"]["Patch"], "Comment", "Disable Library Validation Enforcement"
                    )["Enabled"] = True
                    support.BuildSupport(self.model, self.constants, self.config).get_item_by_kv(
                        self.config["Kernel"]["Patch"], "Comment", "Disable _csr_check() in _vnode_check_signature"
                    )["Enabled"] = True
                    self._update_nvram_string(PATCHER_NVRAM_UUID, f"{constants.NVRAM_PREFIX}Settings", "-allow_amfi")

                # Root patching rebuilds the Boot/System Kernel Collections, which breaks
                # their .im4m (x86legacyap) signature. With SecureBootModel left at
                # "Default", Apple's boot.efi then fails to verify BootKernelExtensions.kc
                # (Err(0x1A) MKRN/MKRD) and resets straight into Recovery (Issue #465,
                # iMac19,1). secure_status alone is not reliable for this - a stale
                # "GUI:secure_status" from the settings file can override the probed value -
                # so a lowered SIP always disables Apple Secure Boot here as well.
                _sip_lowered = self.constants.sip_status is False or bool(self.constants.custom_sip_value)
                if self.constants.secure_status is False or _sip_lowered:
                    if self.constants.secure_status is not False:
                        logging.warning("- SecureBootModel was requested, but SIP is lowered for root patching - patched Kernel Collections can't pass Apple Secure Boot, disabling it")
                        self.constants.secure_status = False
                    logging.info("- Disabling SecureBootModel (non-T2)")
                    self.config["Misc"]["Security"]["SecureBootModel"] = "Disabled"
                    self.config["Misc"]["Security"]["ApECID"]          = 0

        # ==============================================================
        # AMFIPass injection (evaluation happens at the top of _build())
        # ==============================================================
        if needs_amfipass:
            logging.info("- Enabling AMFIPass Framework Kext injection context natively.")
            support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                "AMFIPass.kext", self.constants.amfipass_version, self.constants.amfipass_path
            )
            # T2 Macs: make sure -amfipassbeta is present in boot-args.
            # Non-T2 Macs get AMFIPass without extra boot-args, same as Dortania's builder.
            if self._is_t2_mac():
                self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", "-amfipassbeta ipc_control_port_options=0")
