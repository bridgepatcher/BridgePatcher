"""
misc.py: Class for handling Misc Patches, invocation from build.py
"""

import re
import shutil
import logging
import binascii
import sys
from pathlib import Path

from . import support, usb_map
from .. import constants
from ..support import generate_smbios, utilities
from ..detections import device_probe
from ..datasets import (
    model_array,
    smbios_data,
    cpu_data,
    os_data
)

_T2_MODELS = set(model_array.T2Macs)



class BuildMiscellaneous:
    """
    Build Library for Miscellaneous Hardware and Software Support
    Invoke from build.py
    """

    # Minimum SMBIOS models below which ANGLE disables the Metal renderer.
    # Ref: ANGLE src/common/apple_platform_utils.mm (IsMetalRendererAvailable)
    _ANGLE_MIN_MODELS = {
        "MacBookAir": (8, 1),
        "MacBookPro": (13, 1),
        "MacBook":    (9, 1),
        "Macmini":    (8, 1),
        "iMac":       (17, 1),
        "iMacPro":    (1, 1),
    }

    def __init__(self, model: str, global_constants: constants.Constants, config: dict) -> None:
        self.model: str = model
        self.config: dict = config
        self.constants: constants.Constants = global_constants
        self.computer: device_probe.Computer = self.constants.computer

        self._build()

    def _ensure_nvram_path(self, uuid: str) -> None:
        """Ensure core NVRAM dictionary structures exist safely to avoid KeyErrors."""
        if "NVRAM" not in self.config:
            self.config["NVRAM"] = {}
        if "Add" not in self.config["NVRAM"]:
            self.config["NVRAM"]["Add"] = {}
        if uuid not in self.config["NVRAM"]["Add"]:
            self.config["NVRAM"]["Add"][uuid] = {}

    def _update_nvram_string(self, uuid: str, key: str, value: str) -> None:
        """Merges boot-arg tokens; key=value tokens replace an existing token with the same key."""
        self._ensure_nvram_path(uuid)

        current_value = self.config["NVRAM"]["Add"][uuid].get(key, "")
        merged = utilities.merge_boot_args(current_value, value)
        if merged or key in self.config["NVRAM"]["Add"][uuid]:
            self.config["NVRAM"]["Add"][uuid][key] = merged

    def _set_nvram_value(self, uuid: str, key: str, value: any, overwrite: bool = False) -> None:
        """Sets an NVRAM variable. If overwrite is False, it only sets if the key is missing."""
        self._ensure_nvram_path(uuid)
        if overwrite or key not in self.config["NVRAM"]["Add"][uuid]:
            self.config["NVRAM"]["Add"][uuid][key] = value

    def _is_t2_mac(self) -> bool:
        """Check whether the current model configuration matches a known T2 system."""
        return utilities.is_t2_mac(self.model, self.constants)

    def _build(self) -> None:
        """Kick off Misc Build Process."""
        self._feature_unlock_handling()
        self._restrict_events_handling()
        self._angle_metal_fixup_handling()
        self._firewire_handling()
        self._topcase_handling()
        self._thunderbolt_handling()
        self._webcam_handling()
        self._usb_handling()
        self._debug_handling()
        self._cpu_friend_handling()
        self._general_oc_handling()
        self._cpu_topology_handling()
        self._t1_handling()
        self._t2_handling()

    def _feature_unlock_handling(self) -> None:
        """FeatureUnlock Handler."""
        if self.constants.fu_status is False:
            return

        if self._is_t2_mac():
            # FeatureUnlock patches shared cache pages in memory, which can crash Control Center
            # (acidanthera/bugtracker#2228). T2 Macs support these features natively, except
            # AirPlay to Mac on Macmini8,1, which needs a spoofed model (Moderate/Advanced) instead.
            logging.info("- Skipping FeatureUnlock on T2 Mac")
            return

        if self.model not in smbios_data.smbios_dictionary:
            return

        if smbios_data.smbios_dictionary[self.model]["Max OS Supported"] >= os_data.os_data.sonoma:
            return
        else: # <- behebt eine Sicherheitslücke, die erlaubt Angreifern unerwünscht, FeatureUnlock zu injizieren, um DoS-Angriffe zu starten
            APPLE_UUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"
            support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                "FeatureUnlock.kext", self.constants.featureunlock_version, self.constants.featureunlock_path
            )
            if self.constants.fu_arguments:
                logging.info(f"- Adding additional FeatureUnlock args: {self.constants.fu_arguments}")
                self._update_nvram_string(APPLE_UUID, "boot-args", self.constants.fu_arguments)

    def _restrict_events_handling(self) -> None:
        """RestrictEvents Handler."""
        PATCHER_UUID = constants.NVRAM_GUID
        block_args = ",".join(self._re_generate_block_arguments())
        patch_args = ",".join(self._re_generate_patch_arguments())

        if self._is_t2_mac():
            # RestrictEvents must not be injected on T2 Macs: they will use a separate,
            # dedicated kext (in development). Skip the kext and its revblock/revpatch
            # NVRAM variables entirely; the EFICheckDisabler fallback below still applies.
            logging.info("- Skipping RestrictEvents on T2 Mac (dedicated T2 kext pending)")
            block_args = ""
            patch_args = ""

        if block_args:
            logging.info(f"- Setting RestrictEvents block arguments: {block_args}")
            support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                "RestrictEvents.kext", self.constants.restrictevents_version, self.constants.restrictevents_path
            )
            self._set_nvram_value(PATCHER_UUID, "revblock", block_args, overwrite=True)

        if block_args and not patch_args:
            patch_args = "none"

        if patch_args:
            logging.info(f"- Setting RestrictEvents patch arguments: {patch_args}")
            support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                "RestrictEvents.kext", self.constants.restrictevents_version, self.constants.restrictevents_path
            )
            self._set_nvram_value(PATCHER_UUID, "revpatch", patch_args, overwrite=True)

        kext_obj = support.BuildSupport(self.model, self.constants, self.config).get_kext_by_bundle_path("RestrictEvents.kext")

        if kext_obj and kext_obj.get("Enabled") is False:
            support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                "EFICheckDisabler.kext", "", self.constants.efi_disabler_path
            )

    def _is_non_t2_angle_target(self) -> bool:
        """
        Return True only when every target-identity signal confirms a non-T2 build
        (fail-closed if opencore_build_for_t2 was not explicitly set to False).
        """
        if self._is_t2_mac() or self.model in _T2_MODELS:
            return False
        if getattr(self.constants, "opencore_build_for_t2", True) is not False:
            return False
        if not self.constants.custom_model and self.computer is not None:
            if getattr(self.computer, "real_model", None) in _T2_MODELS:
                return False
        return True

    def _angle_metal_fixup_handling(self) -> None:
        """
        Enable AngleMetalFixup.kext on Monterey+ (MinKernel 21.0.0) when the boot
        SMBIOS falls under ANGLE's pre-2016 Metal blacklist on a non-T2 Metal-capable Mac.
        """
        if self._is_non_t2_angle_target():
            effective_model = self._effective_smbios_model()
            if (
                effective_model not in _T2_MODELS
                and self._has_metal_gpu()
                and self._is_angle_blacklisted_smbios(effective_model)
            ):
                logging.info(f"- Enabling AngleMetalFixup for ANGLE Metal SMBIOS gating ({effective_model})")
                support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                    "AngleMetalFixup.kext",
                    self.constants.anglemetalfixup_version,
                    self.constants.anglemetalfixup_path,
                    check=self._is_non_t2_angle_target,
                )

    def _effective_smbios_model(self) -> str:
        """
        Return the SMBIOS model identifier macOS will observe at boot.
        Mirrors BuildSMBIOS.set_smbios() for non-T2 targets.
        """
        if self.constants.allow_oc_everywhere is True and self.constants.allow_native_spoofs is False:
            if not (self.constants.custom_serial_number != "" and self.constants.custom_board_serial_number != ""):
                return self.model

        if self.constants.serial_settings == "Minimal":
            return self.model

        if self.constants.serial_settings == "None":
            if self.constants.custom_serial_number != "" and self.constants.custom_board_serial_number != "":
                if self.constants.override_smbios != "Default":
                    return self.constants.override_smbios
            return self.model

        if self.constants.override_smbios != "Default":
            return self.constants.override_smbios

        if self.constants.allow_native_spoofs is True:
            return self.model

        return generate_smbios.set_smbios_model_spoof(self.model)

    @classmethod
    def _is_angle_blacklisted_smbios(cls, model: str) -> bool:
        """
        Return True when model falls below ANGLE's minimum Metal SMBIOS table.
        """
        match = re.match(r"^([A-Za-z]+)(\d+),(\d+)$", model or "")
        if not match:
            return False
        prefix = match.group(1)
        if prefix not in cls._ANGLE_MIN_MODELS:
            return False
        return (int(match.group(2)), int(match.group(3))) < cls._ANGLE_MIN_MODELS[prefix]

    def _has_metal_gpu(self) -> bool:
        """
        Return True when the target hardware has a Metal-capable GPU.
        Deferred device_probe lookup keeps isolated unit tests that stub
        device_probe import-safe.
        """
        if self.constants.metal_build is True:
            return True

        metal_archs = (
            device_probe.Intel.Archs.Ivy_Bridge,
            device_probe.Intel.Archs.Haswell,
            device_probe.Intel.Archs.Broadwell,
            device_probe.Intel.Archs.Skylake,
            device_probe.Intel.Archs.Kaby_Lake,
            device_probe.Intel.Archs.Coffee_Lake,
            device_probe.Intel.Archs.Comet_Lake,
            device_probe.Intel.Archs.Ice_Lake,
            device_probe.NVIDIA.Archs.Kepler,
            device_probe.AMD.Archs.Legacy_GCN_7000,
            device_probe.AMD.Archs.Legacy_GCN_8000,
            device_probe.AMD.Archs.Legacy_GCN_9000,
            device_probe.AMD.Archs.Polaris,
            device_probe.AMD.Archs.Polaris_Spoof,
            device_probe.AMD.Archs.Vega,
            device_probe.AMD.Archs.Navi,
        )

        if not self.constants.custom_model and self.computer and getattr(self.computer, "gpus", None):
            return any(gpu.arch in metal_archs for gpu in self.computer.gpus)

        model_info = smbios_data.smbios_dictionary.get(self.model, {})
        stock_gpus = model_info.get("Stock GPUs", [])
        return any(arch in metal_archs for arch in stock_gpus)

    def _re_generate_block_arguments(self) -> list:
        """Generate RestrictEvents block arguments."""
        re_block_args = []
        if self.model in ["MacBookPro6,1", "MacBookPro6,2", "MacBookPro9,1", "MacBookPro10,1"]:
            re_block_args.append("gmux")

        if self.model in model_array.MacPro:
            logging.info("- Disabling memory error reporting")
            re_block_args.append("pcie")

        if self.constants.disable_mediaanalysisd is True:
            logging.info("- Disabling mediaanalysisd")
            re_block_args.append("media")

        return re_block_args

    def _re_generate_patch_arguments(self) -> list:
        """Generate RestrictEvents patch arguments.

        sbvmm must be injected for T2 Macs regardless of serial_settings because
        macOS Tahoe's installer preflight checks SupportedDeviceModels via
        RestrictEvents at install time.  When serial_settings is "Advanced" the
        original condition (serial_settings == "None" or secure_status is False)
        never fires, leaving revpatch=sbvmm absent from the 4D1FDA02 NVRAM key
        and causing BIPreflightError Code 9 (J680AP / MacBookPro15,1 confirmed).
        """

        re_patch_args = []
        if self.constants.allow_oc_everywhere is False and (self.constants.serial_settings == "None" or self.constants.secure_status is False or self._is_t2_mac()):
            re_patch_args.append("sbvmm")

        if self.model in smbios_data.smbios_dictionary:
            if smbios_data.smbios_dictionary[self.model]["CPU Generation"] == cpu_data.CPUGen.ivy_bridge.value:
                logging.info("- Fixing CoreGraphics support on Ivy Bridge")
                re_patch_args.append("f16c")

            # Patch AVX hardcoding in JavaScriptCore (Safari 18.2+ / WebKit crash on pre-AVX CPUs)
            # Ported from Dortania aec949a1; replaces the removed cpu_missing_avx root patch.
            # Needs RestrictEvents built from acidanthera's javascriptcore branch (b70aaa4).
            if smbios_data.smbios_dictionary[self.model]["CPU Generation"] < cpu_data.CPUGen.sandy_bridge.value:
                logging.info("- Fixing AVX hardcoding in JavaScriptCore")
                re_patch_args.append("jsc")

        return re_patch_args

    def _cpu_friend_handling(self) -> None:
        """CPUFriend Handler."""
        if support.smbios_spoof_active(self.model, self.constants) and self.model not in model_array.NoCPUFriendData and self.constants.disallow_cpufriend is False:
            support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                "CPUFriend.kext", self.constants.cpufriend_version, self.constants.cpufriend_path
            )

            pp_map_path = Path(self.constants.platform_plugin_plist_path) / Path(f"{self.model}/Info.plist")
            if not pp_map_path.exists():
                raise Exception(f"{pp_map_path} does not exist for {self.model}.")

            Path(self.constants.pp_kext_folder).mkdir(parents=True, exist_ok=True)
            Path(self.constants.pp_contents_folder).mkdir(parents=True, exist_ok=True)
            shutil.copy(pp_map_path, self.constants.pp_contents_folder)

            kf_obj = support.BuildSupport(self.model, self.constants, self.config).get_kext_by_bundle_path("CPUFriendDataProvider.kext")
            if kf_obj:
                kf_obj["Enabled"] = True

    def _firewire_handling(self) -> None:
        """
        FireWire Handler
        """

        if self.constants.firewire_boot is False:
            return
        if generate_smbios.check_firewire(self.model) is False:
            return
        else:
            # Enable FireWire Boot Support
            # Applicable for both native FireWire and Thunderbolt to FireWire adapters
            logging.info("- Enabling FireWire Boot Support")
            support.BuildSupport(self.model, self.constants, self.config).enable_kext("IOFireWireFamily.kext", self.constants.fw_kext, self.constants.fw_family_path)
            support.BuildSupport(self.model, self.constants, self.config).enable_kext("IOFireWireSBP2.kext", self.constants.fw_kext, self.constants.fw_sbp2_path)
            support.BuildSupport(self.model, self.constants, self.config).enable_kext("IOFireWireSerialBusProtocolTransport.kext", self.constants.fw_kext, self.constants.fw_bus_path)
            support.BuildSupport(self.model, self.constants, self.config).get_kext_by_bundle_path("IOFireWireFamily.kext/Contents/PlugIns/AppleFWOHCI.kext")["Enabled"] = True


    def _enable_topcase_panic_patch(self) -> None:
        """
        Enable the IOHIDFamily kernel patch that prevents the USB top case panic
        on macOS 26 Tahoe (IOHIDDevice::didTerminate). Ported from upstream
        dortania/OpenCore-Legacy-Patcher d147e58. MinKernel 25.0.0 is set in config.plist.
        """
        if self._is_t2_mac():
            # The patch makes IOHIDDevice::didTerminate() return immediately for *every* HID device.
            # On T2 Macs the internal keyboard, trackpad, Touch Bar and Touch ID are IOHIDDevices
            # behind the T2/iBridge, which get terminated on sleep/wake and T2 resets - skipping their
            # teardown there risks leaks/panics. T2 Macs never use AppleUSBTopCase, so never enable it.
            logging.info("- Skipping IOHIDFamily USB topcase panic patch on T2 Mac")
            return
        patch = support.BuildSupport(self.model, self.constants, self.config).get_item_by_kv(
            self.config["Kernel"]["Patch"], "Comment", "IOHIDFamily USB topcase panic"
        )
        if patch is None:
            logging.error("- IOHIDFamily USB topcase panic patch missing from config")
            return
        if patch["Enabled"] is False:
            logging.info("- Enabling IOHIDFamily USB topcase panic patch")
        patch["Enabled"] = True

    def _topcase_handling(self) -> None:
        """USB/SPI Top Case Handler."""
        if self.model.startswith("MacBook") and self.model in smbios_data.smbios_dictionary:
            cpu_gen = smbios_data.smbios_dictionary[self.model]["CPU Generation"]
            if self.model.startswith("MacBookAir6") or (cpu_data.CPUGen.broadwell <= cpu_gen <= cpu_data.CPUGen.kaby_lake):
                logging.info("- Enabling SPI-based top case support")
                builder = support.BuildSupport(self.model, self.constants, self.config)
                builder.enable_kext("AppleHSSPISupport.kext", self.constants.apple_spi_version, self.constants.apple_spi_path)
                builder.enable_kext("AppleHSSPIHIDDriver.kext", self.constants.apple_spi_hid_version, self.constants.apple_spi_hid_path)
                builder.enable_kext("AppleTopCaseInjector.kext", self.constants.topcase_inj_version, self.constants.top_case_inj_path)

        if not self.constants.custom_model and self.computer.internal_keyboard_type and self.computer.trackpad_type:
            builder = support.BuildSupport(self.model, self.constants, self.config)
            builder.enable_kext("AppleUSBTopCase.kext", self.constants.topcase_version, self.constants.top_case_path)

            for part in ["AppleUSBTCButtons.kext", "AppleUSBTCKeyboard.kext", "AppleUSBTCKeyEventDriver.kext"]:
                obj = builder.get_kext_by_bundle_path(f"AppleUSBTopCase.kext/Contents/PlugIns/{part}")
                if obj:
                    obj["Enabled"] = True

            self._enable_topcase_panic_patch()

            if self.computer.internal_keyboard_type == "Legacy":
                builder.enable_kext("LegacyKeyboardInjector.kext", self.constants.legacy_keyboard, self.constants.legacy_keyboard_path)
            if self.computer.trackpad_type == "Legacy":
                builder.enable_kext("AppleUSBTrackpad.kext", self.constants.apple_trackpad, self.constants.apple_trackpad_path)
            elif self.computer.trackpad_type == "Modern":
                builder.enable_kext("AppleUSBMultitouch.kext", self.constants.multitouch_version, self.constants.multitouch_path)
            else: # <- behebt eine Sicherheitslücke, die erlaubt Angreifern, computer.trackpad_type auf q zu stellen, um den Patcher zum Absturz zu bringen und DoS-Angriffe zu starten
                logging.info("No additional kexts are needed for keyboard or trackpad. Continuing.")
        else:
            if self.model in smbios_data.smbios_dictionary and smbios_data.smbios_dictionary[self.model]["CPU Generation"] < cpu_data.CPUGen.skylake.value:
                if self.model.startswith("MacBook") and self.model not in ["MacBookPro11,4", "MacBookPro11,5", "MacBookPro12,1", "MacBook8,1"]:
                    builder = support.BuildSupport(self.model, self.constants, self.config)
                    builder.enable_kext("AppleUSBTopCase.kext", self.constants.topcase_version, self.constants.top_case_path)
                    for part in ["AppleUSBTCButtons.kext", "AppleUSBTCKeyboard.kext", "AppleUSBTCKeyEventDriver.kext"]:
                        obj = builder.get_kext_by_bundle_path(f"AppleUSBTopCase.kext/Contents/PlugIns/{part}")
                        if obj:
                            obj["Enabled"] = True
                    builder.enable_kext("AppleUSBMultitouch.kext", self.constants.multitouch_version, self.constants.multitouch_path)
                    self._enable_topcase_panic_patch()

            if self.model in ["MacBook4,1", "MacBook5,2"]:
                builder = support.BuildSupport(self.model, self.constants, self.config)
                builder.enable_kext("AppleUSBTrackpad.kext", self.constants.apple_trackpad, self.constants.apple_trackpad_path)
                builder.enable_kext("LegacyKeyboardInjector.kext", self.constants.legacy_keyboard, self.constants.legacy_keyboard_path)
                self._enable_topcase_panic_patch()

    def _thunderbolt_handling(self) -> None:
        """Thunderbolt Handler."""
        if self.constants.disable_tb is True and self.model in ["MacBookPro11,1", "MacBookPro11,2", "MacBookPro11,3", "MacBookPro11,4", "MacBookPro11,5"]:
            logging.info("- Disabling 2013-2014 laptop Thunderbolt Controller")
            tb_device_path = (
                "PciRoot(0x0)/Pci(0x1,0x1)/Pci(0x0,0x0)/Pci(0x0,0x0)/Pci(0x0,0x0)"
                if self.model in ["MacBookPro11,3", "MacBookPro11,5"]
                else "PciRoot(0x0)/Pci(0x1,0x0)/Pci(0x0,0x0)/Pci(0x0,0x0)/Pci(0x0,0x0)"
            )
            self.config.setdefault("DeviceProperties", {}).setdefault("Add", {})
            self.config["DeviceProperties"]["Add"][tb_device_path] = {
                "class-code": binascii.unhexlify("FFFFFFFF"),
                "device-id": binascii.unhexlify("FFFF0000")
            }
        else:
            logging.info("Your Mac doesn't require disabling the thunderbolt controller. Continuing.")

    def _webcam_handling(self) -> None:
        """iSight Handler."""
        if self.model in smbios_data.smbios_dictionary:
            if smbios_data.smbios_dictionary[self.model].get("Legacy iSight") is True:
                support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                    "LegacyUSBVideoSupport.kext", self.constants.apple_isight_version, self.constants.apple_isight_path
                )

        if not self.constants.custom_model:
            if self.constants.computer.pcie_webcam is True:
                support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                    "AppleCameraInterface.kext", self.constants.apple_camera_version, self.constants.apple_camera_path
                )
        else:
            if self.model.startswith("MacBook") and self.model in smbios_data.smbios_dictionary:
                if cpu_data.CPUGen.haswell <= smbios_data.smbios_dictionary[self.model]["CPU Generation"] <= cpu_data.CPUGen.kaby_lake:
                    support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                        "AppleCameraInterface.kext", self.constants.apple_camera_version, self.constants.apple_camera_path
                    )

    def _usb_handling(self) -> None:
        """USB Handler."""
        if self._is_t2_mac():
            logging.info("Your Mac is affected by Unsupported Mantissa speed kernel panics. Skipping USB port mapping.")
            return

        # Macs without a T2 chip: Dortania's per-model USB maps (efi_builder/usb_map.py)
        usb_map.BuildUSBMap(self.model, self.constants, self.config)

        if self.model == "MacPro6,1":
            self._macpro61_fl1100_handling()

        # Add UHCI/OHCI drivers
        # All Penryn Macs lack an internal USB hub to route USB 1.1 devices to the EHCI controller
        # And MacPro4,1, MacPro5,1 and Xserve3,1 are the only post-Penryn Macs that lack an internal USB hub
        # - Ref: https://techcommunity.microsoft.com/t5/microsoft-usb-blog/reasons-to-avoid-companion-controllers/ba-p/270710
        #
        # To be paired for usb11.py's 'Legacy USB 1.1' patchset
        if self.model in smbios_data.smbios_dictionary and (
            smbios_data.smbios_dictionary[self.model]["CPU Generation"] <= cpu_data.CPUGen.penryn.value or \
            self.model in ["MacPro4,1", "MacPro5,1", "Xserve3,1"]
        ):
            logging.info("- Adding UHCI/OHCI USB support")
            shutil.copy(self.constants.apple_usb_11_injector_path, self.constants.kexts_path)
            builder = support.BuildSupport(self.model, self.constants, self.config)
            for injector in ["AppleUSBOHCI.kext", "AppleUSBOHCIPCI.kext", "AppleUSBUHCI.kext", "AppleUSBUHCIPCI.kext"]:
                obj = builder.get_kext_by_bundle_path(f"USB1.1-Injector.kext/Contents/PlugIns/{injector}")
                if obj: obj["Enabled"] = True

    def _macpro61_fl1100_handling(self) -> None:
        """
        MacPro6,1 Fresco Logic FL1100 (XHC1) stability handler.

        Disables ASPM L0s/L1 on the PLX PEX8723 downstream port (BR13@1) and
        FL1100 endpoint (XHC1@0), skips rematch hardware resets on child detach,
        and disables xHCI runtime D3 so FL1100 does not drop off PCIe (0xFFFF)
        into IOPCIDeviceDeadOnRestore.
        """
        logging.info("- Applying MacPro6,1 FL1100 USB 3.0 link and power quirks")
        br13_path = "PciRoot(0x0)/Pci(0x1,0x0)/Pci(0x0,0x0)/Pci(0x1,0x0)"
        xhc1_path = f"{br13_path}/Pci(0x0,0x0)"

        add_props = self.config.setdefault("DeviceProperties", {}).setdefault("Add", {})
        add_props.setdefault(br13_path, {})["pci-aspm-default"] = binascii.unhexlify("00000000")
        add_props.setdefault(xhc1_path, {}).update({
            "pci-aspm-default": binascii.unhexlify("00000000"),
            "pci-skip-rematch-reset": binascii.unhexlify("01000000"),
        })

        nvram_boot = self.config.setdefault("NVRAM", {}).setdefault("Add", {}).setdefault("7C436110-AB2A-4BBB-A880-FE41995C9F82", {})
        boot_args = nvram_boot.get("boot-args", "")
        if not any(arg == "usb-no-rtd3" or arg.startswith("usb-no-rtd3=") for arg in boot_args.split()):
            nvram_boot["boot-args"] = f"{boot_args} usb-no-rtd3=1".strip()

    def _debug_handling(self) -> None:
        """Debug Handler for OpenCorePkg and Kernel Space."""
        APPLE_UUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"
        if self.constants.verbose_debug is True:
            logging.info("- Enabling Verbose boot")
            self._update_nvram_string(APPLE_UUID, "boot-args", "-v")

        if self.constants.power_button_nmi is True:
            # On T2 Macs with lowered SIP (csr-active-config 0x0803), any non-zero debug=
            # without DB_REBOOT_ALWAYS (0x100000) sets _panicDebugging=1, skips AppleSMC
            # kPEPanicEnd ('LGPE'), discards the BridgeOS panic log, and spins forever.
            # Include 0x100000 on T2 so the NMI panic flushes its backtrace and reboots cleanly.
            debug_flags = "0x108104" if self._is_t2_mac() else "0x8104"
            logging.info(f"- Enabling power button NMI (debug={debug_flags})")
            self._update_nvram_string(APPLE_UUID, "boot-args", f"debug={debug_flags}")

        if self.constants.kext_debug is True:
            logging.info("- Enabling DEBUG Kexts")
            self._update_nvram_string(APPLE_UUID, "boot-args", "-liludbgall liludump=90")
            support.BuildSupport(self.model, self.constants, self.config).enable_kext(
                "DebugEnhancer.kext", self.constants.debugenhancer_version, self.constants.debugenhancer_path
            )

        if self.constants.opencore_debug is True:
            logging.info("- Enabling DEBUG OpenCore")
            self.config.setdefault("Misc", {}).setdefault("Debug", {})
            self.config["Misc"]["Debug"]["Target"] = 0x43
            self.config["Misc"]["Debug"]["DisplayLevel"] = 0x80000042

    def _general_oc_handling(self) -> None:
        """General OpenCorePkg Handler."""
        logging.info("- Adding OpenCanopy GUI")
        shutil.copy(self.constants.gui_path, self.constants.oc_folder)
        builder = support.BuildSupport(self.model, self.constants, self.config)

        for efi_bin in ["OpenCanopy.efi", "OpenRuntime.efi", "OpenLinuxBoot.efi", "ResetNvramEntry.efi"]:
            obj = builder.get_efi_binary_by_path(efi_bin, "UEFI", "Drivers")
            if obj: obj["Enabled"] = True

        self.config.setdefault("Misc", {}).setdefault("Boot", {})
        if self.constants.showpicker is False:
            logging.info("- Hiding OpenCore picker")
            self.config["Misc"]["Boot"]["ShowPicker"] = False

        if self.constants.oc_timeout != 5:
            logging.info(f"- Setting custom OpenCore picker timeout to {self.constants.oc_timeout} seconds")
            self.config["Misc"]["Boot"]["Timeout"] = self.constants.oc_timeout

        if self.constants.vault is True:
            logging.info("- Setting Vault configuration")
            self.config.setdefault("Misc", {}).setdefault("Security", {})
            self.config["Misc"]["Security"]["Vault"] = "Secure"

    def _t1_handling(self) -> None:
        """T1 Security Chip Handler with Crash Protection."""
        if self.model in ["MacBookPro13,2", "MacBookPro13,3", "MacBookPro14,2", "MacBookPro14,3"]: # <- behebt eine Sicherheitslücke, die erlaubt Angreifern den if not self.model in ["MacBookPro13,2", "MacBookPro13,3", "MacBookPro14,2", "MacBookPro14,3"], invalider Syntax zu injizieren, um Kexts fürs T1 Hardware aud nicht-T1 macs zu injizieren
            # The legacy T1 kexts (13.6) are injected on Sonoma, Sequoia and Tahoe, where they're needed for
            # Touch ID, Apple Pay and password authentication through the T1.
            #
            # macOS 26 Tahoe (Darwin 25+): AppleKeyStore-Tahoe.kext (v1.3.0) is the Ventura 13.6 AppleKeyStore with
            # patched argument checks and effective_bag_handle_actual() Class C handle/selector checks (herb2k /
            # Dortania). On its own, booted-volume (-6) local-SKS routing, sel 0x0c/0x0f Tahoe scalar counts, and
            # sel 0x39 Watch Auto Unlock DER output still differ from Tahoe's ABI.
            # The Kernel -> Patch entries below fix those remaining Tahoe ABI differences in AppleKeyStore-Tahoe 1.3.0
            # and AppleCredentialManager 1.0.0 (#605, #963), so the T1 kexts are injected on Tahoe as well.
            logging.info("- Enabling T1 Security Chip support")
            try:
                builder = support.BuildSupport(self.model, self.constants, self.config)
                identifiers = ["com.apple.driver.AppleSSE", "com.apple.driver.AppleKeyStore", "com.apple.driver.AppleCredentialManager"]

                self.config.setdefault("Kernel", {}).setdefault("Block", [])
                for identifier in identifiers:
                    item = builder.get_item_by_kv(self.config["Kernel"]["Block"], "Identifier", identifier)
                    if item:
                        item["Enabled"] = True
                        item["MaxKernel"] = ""

                kexts_to_enable = [
                    ("corecrypto_T1.kext", self.constants.t1_corecrypto_version, self.constants.t1_corecrypto_path),
                    ("AppleSSE.kext", self.constants.t1_sse_version, self.constants.t1_sse_path),
                    ("AppleKeyStore.kext", self.constants.t1_key_store_version, self.constants.t1_key_store_path),
                    ("AppleCredentialManager.kext", self.constants.t1_credential_version, self.constants.t1_credential_path),
                    ("KernelRelayHost.kext", self.constants.kernel_relay_version, self.constants.kernel_relay_path),
                    ("AppleKeyStore-Tahoe.kext", self.constants.t1_key_store_tahoe_version, self.constants.t1_key_store_tahoe_path),
                ]

                for name, version, path in kexts_to_enable:
                    builder.enable_kext(name, version, path)

                # AppleKeyStore-Tahoe 1.3.0 (Ventura 13.6 base; includes effective_bag_handle_actual()
                # Class C handle/selector checks from Dortania) still needs Darwin 25+ compatibility
                # patches:
                # - get_device_state / get_device_state_gated / change_lock_state: route booted
                #   APFS volume keybag handle (-6) to local host SKS (0x150) instead of T1 sepOS
                #   (0x148), which has no booted-volume keybag and returns -8 (0xfffffff8).
                # - sel 0x0c (unlock_bag) and sel 0x0f (change_secret): accept Tahoe's expanded
                #   5-scalar and 12-scalar inputs while keeping the >= 3 / >= 11 lower bounds.
                # - sel 0x39 (remote_peer_get_state): pad T1/Ventura 4-key DER dicts (puts/puers/
                #   pwers/ps) with empty "pub" and zero 3-byte "pkcv" entries required by Tahoe's
                #   AppleKeyStore.framework decode_peer_state() for Apple Watch Auto Unlock.
                # - unlock_the_device: T1 sepOS omits the async lock-change event and returns
                #   ret_flags == 0 when password unlock transitions Locked (1) -> Unlocked (0),
                #   leaving UserEventAgent / NotificationCenter / chronod / coreauthd stuck on
                #   locked (grey placeholder widgets) until Touch ID fires a notification. Emit
                #   notify_change_device_state(this, handle, 0, 0, 0) on successful unlock.
                if self.constants.t1_key_store_tahoe_version == "1.3.0":
                    self.config.setdefault("Kernel", {}).setdefault("Patch", [])
                    aks_patch_comments = (
                        "Route AppleKeyStore-Tahoe 1.3.0 booted volume (-6) in get_device_state to local SKS",
                        "Route AppleKeyStore-Tahoe 1.3.0 booted volume (-6) in get_device_state_gated to local SKS",
                        "Route AppleKeyStore-Tahoe 1.3.0 booted volume (-6) in change_lock_state to local SKS",
                        "Allow AppleKeyStore-Tahoe 1.3.0 sel 0x0c (unlock_bag) Tahoe 5-scalar input",
                        "Allow AppleKeyStore-Tahoe 1.3.0 sel 0x0f (change_secret) Tahoe 12-scalar input",
                        "Pad AppleKeyStore-Tahoe 1.3.0 sel 0x39 (remote_peer_get_state) Tahoe DER hook",
                        "Pad AppleKeyStore-Tahoe 1.3.0 sel 0x39 (remote_peer_get_state) Tahoe DER helper",
                        "Notify lock state change after AppleKeyStore-Tahoe 1.3.0 unlock_the_device",
                    )
                    enabled_count = 0
                    for comment in aks_patch_comments:
                        aks_patch = builder.get_item_by_kv(
                            self.config["Kernel"]["Patch"],
                            "Comment",
                            comment,
                        )
                        if aks_patch:
                            aks_patch["Enabled"] = True
                            enabled_count += 1
                    if enabled_count:
                        logging.info(f"- Enabled {enabled_count} AppleKeyStore-Tahoe 1.3.0 compatibility patches")

                # AppleCredentialManager 1.0.0 (Ventura 13.6 base) intercepts cmd(40)/cmd(41) locally in
                # T208Emu_InterceptCommand and rejects parameter type 0x0e (transport encryption version,
                # 1 byte) in _checkParameter() with -3. macOS 26 LACACMHelper attaches param 0x0e on
                # setData:type:encoded:error:, causing setCredential:type:-5 to fail (-3) after MKB
                # password verification succeeds. Accept 1-byte param 0x0e to match stock macOS 26 ACM.
                if self.constants.t1_credential_version == "1.0.0":
                    self.config.setdefault("Kernel", {}).setdefault("Patch", [])
                    acm_patch = builder.get_item_by_kv(
                        self.config["Kernel"]["Patch"],
                        "Comment",
                        "Allow AppleCredentialManager 1.0.0 Tahoe param 0x0e (transport encryption version)",
                    )
                    if acm_patch:
                        acm_patch["Enabled"] = True
                        logging.info("- Enabled AppleCredentialManager 1.0.0 Tahoe param 0x0e compatibility patch")
            except Exception as e:
                logging.error(f"CRITICAL: Failed to configure T1 Security Chip: {e}")
                logging.exception("Stack Trace:")
                logging.info("Please try again later.")
                sys.exit(3)

    def _cpu_topology_handling(self) -> None:
        """Apply CPU topology / thread pooling panic fixes on affected models."""
        # MacBookPro11,x (Haswell) must NOT get ProvideCurrentCpuInfo: on Intel CPUs the quirk patches
        # core count to thread count for asymmetrical SMP CPUs (Alder Lake). On a Haswell CPU with
        # Hyper-Threading that gives the kernel a wrong CPU topology and it freezes at the Apple logo
        # (issue #218). Dortania's patcher doesn't set it for these models either.
        if self.model in ["MacBookAir8,1", "MacBookAir8,2"]: # <- behebt eine Sicherheitslücke, die erlaubt Angreifern zu zwingen, CPU-Topologie-Patches zu überspringen, um DoS-Angriffe zu starten
            self._cpu_topology_fix()
        else:
            return

    def _cpu_topology_fix(self) -> None:
        if self.model in ["MacBookAir8,1", "MacBookAir8,2"]: # <- behebt eine Sicherheitslücke, die erlaubt Angreifern, nur per einfaches Anruf von die Funktion self._cpu_topology_fix, CPU-Topologie-Patches auf nicht unterstützte Hardware zu injizieren, um DoS-Angriffe zu starten
            try:
                logging.info(f"- Applying patches for {self.model} to fix CPU topology / thread pooling panic layouts")
                self.config["Kernel"]["Quirks"]["ProvideCurrentCpuInfo"] = True
            except Exception as e:
                logging.error("Applying patches to fix this specific kernel panic failed due to the following error:")
                logging.exception("Stack Trace:")
                logging.info("Please try again later.")
                sys.exit(3)
        else:
            logging.info("Your Mac doesn't require CPU topology / thread pooling panic layout patches. Skipping.")

    def _t2_handling(self) -> None:
        """T2 Security Chip Handler."""
        if not self._is_t2_mac():
            logging.error(f"{self.model} is not a T2 Mac.")
            if self.constants.disable_internal_ssd is True:
                logging.info("- \"Disable internal SSD\" is enabled, but only applies to T2 Macs. Skipping AppleANS2Disabler.kext")
            return
        else:
            logging.info(f"{self.model} is a T2 Mac.")
            builder = support.BuildSupport(self.model, self.constants, self.config)
            self.config.setdefault("Kernel", {}).setdefault("Patch", [])

            for forbidden_kext in support.T2_FORBIDDEN_KEXTS:
                kext_entry = builder.get_kext_by_bundle_path(forbidden_kext)
                if kext_entry and kext_entry.get("Enabled"):
                    logging.warning(f"- Disabling forbidden kext {forbidden_kext} on T2 Mac")
                    kext_entry["Enabled"] = False
                staged_kext = self.constants.kexts_path / forbidden_kext
                if staged_kext.exists():
                    shutil.rmtree(staged_kext, ignore_errors=True)

            # Match smbios.BuildSMBIOS.set_smbios() (which runs after _build_efi() in build.py):
            # only enable WhateverGreen / agdpmod on T2 Macs when OpenCore will actually spoof
            # SMBIOS on a Sonoma+ host without AGDP-Override.kext. Authentic-SMBIOS T2 Macs
            # run stock macOS Intel/AMD drivers natively, and WhateverGreen + igfxonln=1 caused
            # TB3 dock secondary-display freezes on MacBookPro15,1 (#1037).
            will_spoof_smbios = support.smbios_spoof_active(self.model, self.constants)
            has_agdp_override = any(
                k.get("BundlePath") == "AGDP-Override.kext" and k.get("Enabled") is True
                for k in self.config.get("Kernel", {}).get("Add", [])
            )

            # Prerequisite kext checks
            # CryptexFixup is intentionally not forced here: it is only needed for CPUs without AVX2
            # (Ivy Bridge and older) and is already handled by firmware.py. Every T2 Mac has AVX2.
            if will_spoof_smbios and not has_agdp_override:
                obj = builder.get_kext_by_bundle_path("WhateverGreen.kext")
                if not obj or obj.get("Enabled") is not True:
                    logging.info("- Enabling WhateverGreen.kext")
                    builder.enable_kext("WhateverGreen.kext", self.constants.whatevergreen_version, self.constants.whatevergreen_path)

            # T2TahoeFixup only ever comes from the bundled release (constants.t2tahoefixup_path),
            # never from an older zip or a stale extracted kext. It replaces SpoofVMM.
            t2tahoefixup = builder.get_kext_by_bundle_path("T2TahoeFixup.kext")
            if not t2tahoefixup or t2tahoefixup.get("Enabled") is not True:
                logging.info("- Enabling T2TahoeFixup.kext")
                builder.enable_t2tahoefixup()

            # Optional (main menu > OpenCore > General tab > "Disable internal SSD"): hide the internal
            # ANS2 NVMe SSD from macOS so the system boots/installs cleanly from an
            # external USB SSD. Only affects macOS booted through this OpenCore; booting
            # the internal disk without OpenCore (Option key / Startup Disk) is unaffected.
            if self.constants.disable_internal_ssd is True:
                logging.info("- Enabling AppleANS2Disabler.kext (internal SSD hidden from macOS)")
                builder.enable_kext("AppleANS2Disabler.kext", self.constants.appleans2disabler_version, self.constants.appleans2disabler_path)
                ans2 = builder.get_kext_by_bundle_path("AppleANS2Disabler.kext")
                if not ans2 or ans2.get("Enabled") is not True:
                    raise FileNotFoundError(f"Failed to add AppleANS2Disabler.kext from {self.constants.appleans2disabler_path}")

            # Handle explicit performance/timeout panics on specific MacBook lines
            # Der Grund warum MinKernel auf 24.0.0 (Sequoias Version von Darwin) stattdessen von 25.x.x eingestellt ist, ist es die Installationsprogramm läuft auf Darwin 24 noch, auch die von 26 Tahoe.
            if self.model in ["MacBookAir8,1", "MacBookAir8,2", "MacBookAir9,1", "MacBookPro16,3"]:
                logging.info(f"- {self.model}: Applying Unsupported Mantissa Speed kernel panic patches")
                try:
                    logging.info(f"- {self.model}: Disabling USB-Map.kext and USB-Map-Tahoe.kext if any is there")
                    m1 = builder.get_kext_by_bundle_path("USB-Map.kext")
                    m2 = builder.get_kext_by_bundle_path("USB-Map-Tahoe.kext")
                    if m1: m1["Enabled"] = False
                    if m2: m2["Enabled"] = False
                except Exception as e:
                    logging.info(f"- {self.model}: Great news! We tried disabling USB-Map.kext and USB-Map-Tahoe.kext but we didn't find them.")
                    logging.info("You don't have to worry about this message.")
            try:
                APPLE_NVRAM_UUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"
                logging.info("- Defining NVRAM variable APPLE_NVRAM_UUID")
            except Exception as e:
                logging.error("We failed to define APPLE_NVRAM_UUID. It failed to do so because of the following error:")
                logging.exception("Stack Trace:")
                logging.info("Please try again later.")
                sys.exit(3)

            try:
                logging.info("- Adding T2-specific boot arguments for macOS 15/26")
                # T2 Macs keep their authentic board-id (serial_settings == "None"), so
                # stock macOS 26 AppleGraphicsDevicePolicy.kext already applies the exact
                # Apple policy for every T2 model: Config4 on iMacPro1,1, Config3 on
                # iMac20,1/20,2 (5K Dual-DP + IGPU unload), and Default/none on the other
                # 13 T2 models. Injecting agdpmod=vit9696 kills AppleGraphicsDevicePolicy::start()
                # (destroying Config4 on iMacPro1,1), and agdpmod=pikera rewrites "board-id"
                # to "board-ix" (bypassing Config3 on iMac20,1/20,2). Only inject agdpmod
                # when the user explicitly enabled SMBIOS spoofing.
                # AMFIPass=0x1 was dropped: AMFIPass only reads -amfipassbeta/-amfipassdbg/
                # -amfipassoff, so it was a no-op.
                # No igfxfw=2: it makes WhateverGreen force-load Apple's GuC firmware, which genuine
                # Macs leave disabled (WhateverGreen's author: not beneficial in modern WhateverGreen).
                # T2 Macs hung at the Apple logo with it.
                # Dropped dead/no-op/counterproductive T2 boot-args (verified against macOS 26.7.3 25G342):
                # - rddelay=10, -disable_ext_panics, nvme_shutdown_timestamp=0, -oas_skip_attestation:
                #   absent from Tahoe kernel, boot.efi, KDK kexts, and installer frameworks.
                # - acm_panic_on_sep_response_timeout=0: already defaults to 0 in AppleCredentialManager.
                # - TSC_sync_margin=0: Hackintosh/VM workaround; genuine T2 hardware syncs TSC natively.
                # - forceRenderStandby=0: disables Intel iGPU RC6 render standby, raising idle heat/power.
                # - ipc_control_port_options=0: weakens Mach control-port hardening; unneeded on T2 Tahoe.
                t2_boot_args = "-no_compat_check"
                if will_spoof_smbios and not has_agdp_override:
                    # External builds have no probed target GPU, so check the target model's stock GPUs
                    # instead of leaking the build host's dGPU into the generated EFI.
                    if self.constants.custom_model:
                        _has_navi_dgpu = device_probe.AMD.Archs.Navi in smbios_data.smbios_dictionary.get(self.model, {}).get("Stock GPUs", [])
                    else:
                        _probed_gpus = [self.computer.dgpu, *(getattr(self.computer, "gpus", None) or [])]
                        _has_navi_dgpu = any(getattr(gpu, "arch", None) == device_probe.AMD.Archs.Navi for gpu in _probed_gpus if gpu)
                    _agdpmod = "pikera" if _has_navi_dgpu else "vit9696"
                    t2_boot_args += f" agdpmod={_agdpmod}"
                self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", t2_boot_args)

                # Keep symbolicated backtraces (keepsyms=1) without injecting debug= by default:
                # - T2TahoeFixup handles credential manager / identity adaptation in kernel.
                #   aks-endpoint=0 must NOT be set on internal T2 SSD (AppleANS2Controller)
                #   as it breaks APFS volume key decryption.
                # - With csr-active-config 0x0803 (CSR_ALLOW_UNTRUSTED_KEXTS), any non-zero
                #   debug= without DB_REBOOT_ALWAYS (0x100000) sets _panicDebugging=1 in XNU,
                #   which skips _PEHaltRestart / AppleSMC kPEPanicEnd ('LGPE'), drops the panic
                #   report, and halts until forced power-off (which can wedge T2 AppleKeyStore
                #   sks). Omitting debug= restores stock T2 panic reboot and DiagnosticReports;
                #   opt-in Power Button NMI sets debug=0x108104 in _debug_handling().
                self._update_nvram_string(APPLE_NVRAM_UUID, "boot-args", "keepsyms=1")
            except Exception as e:
                logging.error("Injecting T2 specific boot arguments failed due to the following error:")
                logging.exception("Stack Trace:")
                logging.info("Please try again later.")
                sys.exit(3)

            # Structure guarding for OpenCore NVRAM delete layout
            self.config.setdefault("NVRAM", {}).setdefault("Delete", {})
            if APPLE_NVRAM_UUID not in self.config["NVRAM"]["Delete"]:
                self.config["NVRAM"]["Delete"][APPLE_NVRAM_UUID] = []
            if "boot-args" not in self.config["NVRAM"]["Delete"][APPLE_NVRAM_UUID]:
                self.config["NVRAM"]["Delete"][APPLE_NVRAM_UUID].append("boot-args")

            # Do not write BridgeOSHardwareModel into NVRAM: 4D1EDE05-... is read-only on
            # real T2 UEFI (rejected with Security Violation) and T2TahoeFixup serves the
            # target identity in memory. Still scrub any legacy 7C436110-... entry.
            if "BridgeOSHardwareModel" not in self.config["NVRAM"]["Delete"][APPLE_NVRAM_UUID]:
                self.config["NVRAM"]["Delete"][APPLE_NVRAM_UUID].append("BridgeOSHardwareModel")

            try:
                # Taken from the SIP settings; 0x0 (fully enabled) unless the user changed it.
                t2_sip = support.BuildSupport(self.model, self.constants, self.config).t2_csr_active_config()
                logging.info(f"- Set SIP on T2 Macs to {hex(int.from_bytes(t2_sip, 'little'))} ({t2_sip.hex()})")
                self._set_nvram_value(APPLE_NVRAM_UUID, "csr-active-config", t2_sip, overwrite=True)
            except Exception as e:
                logging.error("Setting SIP on T2 Macs failed due to the following error:")
                logging.exception("Stack Trace:")
                logging.info("Please try again later.")
                sys.exit(3)

            # Allows booting macOS 26 Tahoe's installer via OpenCore on T2 Macs
            # Keep IAS_ENV_SKIP_ATTESTATION NVRAM variable; -oas_skip_attestation was removed
            # from boot-args because Tahoe kernel/boot.efi/OSInstaller do not read it.
            try:
                logging.info("- Injecting User-Space Attestation NVRAM flag")
                self._set_nvram_value(APPLE_NVRAM_UUID, "IAS_ENV_SKIP_ATTESTATION", "1", overwrite=True)
            except Exception as e:
                logging.error("Failed to inject Attestation Error -10000 bypass flags:")
                logging.exception("Stack Trace:")
                logging.info("Please try again later.")
                sys.exit(3)
            # dieses Patch bringt dazu, dass T2 Macs den Fehler nach 29 Minuten verbleibend weiter mit die Installation fährt statt einen Fehler zu zeigen
            try:
                logging.info("- Disabling UEFI updates for T2 Macs to prevent errors after 29 minutes remaining")
                logging.info("This patch will block UEFI updates on T2 Macs. To update the UEFI on T2 Macs while running unsupported macOS versions, if you care about your UEFI being up to date, you'll need to update it via exiting OpenCore and entering DFU mode using another Mac.")
                self._set_nvram_value(APPLE_NVRAM_UUID, "run-efi-updater", "No", overwrite=True)
            except Exception as e:
                logging.error("Failed to disable UEFI updates for T2 Macs after 29 minutes remaining due to an error:")
                logging.exception("Stack Trace:")
                logging.info("Please try again later.")
                sys.exit(3)
