"""
smbios.py: Class for handling SMBIOS Patches, invocation from build.py
"""

import ast
import uuid
import logging
import binascii
import plistlib
import subprocess

from pathlib import Path

from . import support

from .. import constants

from ..support import (
    utilities,
    generate_smbios,
    global_settings
)
from ..datasets import (
    smbios_data,
    cpu_data,
    model_array,
    os_data
)


class BuildSMBIOS:
    """
    Build Library for SMBIOS Support

    Invoke from build.py
    """

    def __init__(self, model: str, global_constants: constants.Constants, config: dict) -> None:
        self.model: str = model
        self.config: dict = config
        self.constants: constants.Constants = global_constants

        self._build()


    def _build(self) -> None:
        """
        Kick off SMBIOS Build Process
        """

        if self.constants.allow_oc_everywhere is False or self.constants.allow_native_spoofs is True:
            # T2 Macs: com.apple.driver.AppleSMC causes kernel panics, so they always use the
            # Board ID exemption patch and never get the SMC exemption patch
            if self.constants.serial_settings == "None" or self.model in model_array.T2Macs:
                # Credit to Parrotgeek1 for boot.efi and hv_vmm_present patch sets
                logging.info("- Enabling Board ID exemption patch")
                support.BuildSupport(self.model, self.constants, self.config).get_item_by_kv(self.config["Booter"]["Patch"], "Comment", "Skip Board ID check")["Enabled"] = True

            else:
                logging.info("- Enabling SMC exemption patch")
                support.BuildSupport(self.model, self.constants, self.config).get_item_by_kv(self.config["Kernel"]["Patch"], "Identifier", "com.apple.driver.AppleSMC")["Enabled"] = True
                support.BuildSupport(self.model, self.constants, self.config).enable_kext("SMC-Spoof.kext", self.constants.smcspoof_version, self.constants.smcspoof_path)

        if support.smbios_spoof_active(self.model, self.constants) and self.constants.serial_settings in ["Moderate", "Advanced"]:
            logging.info("- Enabling USB Rename Patches")
            support.BuildSupport(self.model, self.constants, self.config).get_item_by_kv(self.config["ACPI"]["Patch"], "Comment", "XHC1 to SHC1")["Enabled"] = True
            support.BuildSupport(self.model, self.constants, self.config).get_item_by_kv(self.config["ACPI"]["Patch"], "Comment", "EHC1 to EH01")["Enabled"] = True
            support.BuildSupport(self.model, self.constants, self.config).get_item_by_kv(self.config["ACPI"]["Patch"], "Comment", "EHC2 to EH02")["Enabled"] = True

        if self.model == self.constants.override_smbios:
            logging.info("- Adding -no_compat_check")
            self.config["NVRAM"]["Add"]["7C436110-AB2A-4BBB-A880-FE41995C9F82"]["boot-args"] += " -no_compat_check"

    def _patch_usb_map(self, map_path, spoofed_model, serial_settings):
        with Path(map_path).open("rb") as f:
            config = plistlib.load(f)
        renames = {"EHC1": "EH01", "EHC2": "EH02", "XHC1": "SHC1"} if serial_settings in ["Moderate", "Advanced"] else {}
        for personality in config["IOKitPersonalities_x86_64"].values():
            if personality.get("IOClass") == "AppleUSBHostMergeProperties":
                personality["model"] = spoofed_model
            name = personality.get("IONameMatch")
            if name in renames:
                personality["IONameMatch"] = renames[name]
        with Path(map_path).open("wb") as f:
            plistlib.dump(config, f, sort_keys=True)

    def set_smbios(self) -> None:
        """
        SMBIOS Handler
        """

        # Allow SMBIOS spoofing on T2 Macs only on macOS 26 Tahoe, because T2TahoeFixup requires it.
        # detected_os is a Darwin major (Tahoe = 25); comparing against 15 (El Capitan)
        # made this branch unreachable, so T2 Macs were always spoofed.
        if self.model in model_array.T2Macs and self.constants.detected_os < os_data.os_data.sonoma:
            logging.info("- Detected Apple T2 Mac: preserving authentic native SMBIOS to protect Secure Enclave and APFS Keybag")
            self.config["PlatformInfo"]["Automatic"] = False
            self.config["PlatformInfo"]["UpdateSMBIOS"] = False
            self.config["PlatformInfo"]["UpdateDataHub"] = False
            self.config["PlatformInfo"]["UpdateNVRAM"] = False
            self.config["PlatformInfo"]["UpdateSMBIOSMode"] = "Custom"
            self.config["PlatformInfo"]["CustomMemory"] = False
            self.config["PlatformInfo"]["UseRawUuidEncoding"] = False
            self.config.setdefault("PlatformInfo", {}).setdefault("Generic", {}).update({
                "AdviseFeatures": True,
                "MaxBIOSVersion": True,
                "SpoofVendor": True,
                "SystemMemoryStatus": "Auto",
                "ProcessorType": 0,
                "SystemProductName": "",
                "SystemSerialNumber": "",
                "MLB": "",
                "SystemUUID": "",
                "ROM": b"",
            })
            if "ProtocolOverrides" in self.config.get("UEFI", {}):
                self.config["UEFI"]["ProtocolOverrides"]["DataHub"] = False
            if "Quirks" in self.config.get("Kernel", {}):
                self.config["Kernel"]["Quirks"]["CustomSMBIOSGuid"] = False
            return

        spoofed_model = self.model

        if self.constants.override_smbios == "Default":
            if self.constants.serial_settings != "None":
                logging.info("- Setting macOS Monterey Supported SMBIOS")
                if self.constants.allow_native_spoofs is True:
                    spoofed_model = self.model
                else:
                    spoofed_model = generate_smbios.set_smbios_model_spoof(self.model)
        else:
            spoofed_model = self.constants.override_smbios
        logging.info(f"- Using Model ID: {spoofed_model}")

        spoofed_board = ""
        if spoofed_model in smbios_data.smbios_dictionary:
            if "Board ID" in smbios_data.smbios_dictionary[spoofed_model]:
                spoofed_board = smbios_data.smbios_dictionary[spoofed_model]["Board ID"]
        logging.info(f"- Using Board ID: {spoofed_board}")

        self.spoofed_model = spoofed_model
        self.spoofed_board = spoofed_board

        if self.constants.allow_oc_everywhere is False or self.constants.allow_native_spoofs is True:
            self.config["#Revision"]["Spoofed-Model"] = f"{self.spoofed_model} - {self.constants.serial_settings}"

        if self.constants.serial_settings == "Moderate":
            logging.info("- Using Moderate SMBIOS patching")
            self._moderate_serial_patch()
        elif self.constants.serial_settings == "Advanced":
            logging.info("- Using Advanced SMBIOS patching")
            self._advanced_serial_patch()
        elif self.constants.serial_settings == "Minimal":
            logging.info("- Using Minimal SMBIOS patching")
            self.spoofed_model = self.model
            self._minimal_serial_patch()
        else:
            # T2 Macs: when serial_settings is "None", preserve native SMBIOS tables
            # and ignore any leftover custom serial numbers (for example, persisted in
            # NVRAM or settings from an earlier spoofed EFI). Re-enabling UpdateSMBIOS /
            # SpoofVendor under "None" breaks T2 SEP APFS decryption (ERROR -69461).
            # Non-T2 Macs keep the template's values (SpoofVendor stays enabled), same as
            # Dortania's builder (issue #788).
            if self.model in model_array.T2Macs:
                logging.info("- Disabling SMBIOS updates (None selected)")
                self.config["PlatformInfo"]["Automatic"] = False
                self.config["PlatformInfo"]["UpdateSMBIOS"] = False
                self.config["PlatformInfo"]["UpdateDataHub"] = False
                self.config["PlatformInfo"]["UpdateNVRAM"] = False
                if "ProtocolOverrides" in self.config.get("UEFI", {}):
                    self.config["UEFI"]["ProtocolOverrides"]["DataHub"] = False
                if self.constants.custom_serial_number != "" or self.constants.custom_board_serial_number != "":
                    logging.warning(
                        "- Ignoring leftover custom serial numbers on T2 Mac while SMBIOS Spoof Level is 'None' "
                        "(preserves native SMBIOS for T2 SEP / APFS decryption)"
                    )

            # Update DataHub to resolve Lilu Race Condition
            # macOS Monterey will sometimes not present the boardIdentifier in the DeviceTree on UEFI 1.2 or older Mac,
            # Thus resulting in an infinite loop as Lilu tries to request the Board ID
            # To resolve this, set PlatformInfo -> DataHub -> BoardProduct and enable UpdateDataHub

            # Note 1: Only apply if system is UEFI 1.2, this is generally Ivy Bridge and older
            # Note 2: Flipping 'UEFI -> ProtocolOverrides -> DataHub' will break hibernation
            if (smbios_data.smbios_dictionary[self.model]["CPU Generation"] <= cpu_data.CPUGen.ivy_bridge.value and self.model):
                logging.info("- Detected UEFI 1.2 or older Mac, updating BoardProduct")
                self.config["PlatformInfo"]["DataHub"]["BoardProduct"] = self.spoofed_board
                self.config["PlatformInfo"]["UpdateDataHub"] = True

            if self.model not in model_array.T2Macs and self.constants.custom_serial_number != "" and self.constants.custom_board_serial_number != "":
                logging.info("- Adding custom serial numbers")
                self.config["PlatformInfo"]["Automatic"] = True
                self.config["PlatformInfo"]["UpdateDataHub"] = True
                self.config["PlatformInfo"]["UpdateNVRAM"] = True
                self.config["PlatformInfo"]["UpdateSMBIOS"] = True
                self._set_datahub_override()
                self.config["PlatformInfo"]["Generic"]["SystemSerialNumber"] = self.constants.custom_serial_number
                self.config["PlatformInfo"]["Generic"]["MLB"] = self.constants.custom_board_serial_number
                self.config["PlatformInfo"]["Generic"]["MaxBIOSVersion"] = False
                self.config["PlatformInfo"]["Generic"]["SystemProductName"] = self.spoofed_model
                self.config["NVRAM"]["Add"][constants.NVRAM_GUID][f"{constants.NVRAM_PREFIX}Spoofed-SN"] = self.constants.custom_serial_number
                self.config["NVRAM"]["Add"][constants.NVRAM_GUID][f"{constants.NVRAM_PREFIX}Spoofed-MLB"] = self.constants.custom_board_serial_number

        if self.config["PlatformInfo"].get("UpdateSMBIOSMode") == "Custom":
            self.config["Kernel"]["Quirks"]["CustomSMBIOSGuid"] = bool(self.config["PlatformInfo"].get("UpdateSMBIOS"))

        # On T2 Macs, preserve authentic PlatformInfo without overriding
        if self.model in model_array.T2Macs:
            self.config.setdefault("PlatformInfo", {}).setdefault("Generic", {})["SpoofVendor"] = True

        # USB Map and CPUFriend Patching
        if self.constants.opencore_build_for_t2 is True:
            self._prepare_usb_map_t2()
        else:
            for bundle_name in ["USB-Map.kext", "USB-Map-Tahoe.kext"]:
                if support.BuildSupport(self.model, self.constants, self.config).get_kext_by_bundle_path(bundle_name)["Enabled"]:
                    map_path = self.constants.kexts_path / bundle_name / "Contents/Info.plist"
                    self._patch_usb_map(map_path, self.spoofed_model, self.constants.serial_settings)

        if support.smbios_spoof_active(self.model, self.constants) and self.model not in model_array.NoCPUFriendData and self.constants.disallow_cpufriend is False:
            # Adjust CPU Friend Data to correct SMBIOS
            new_cpu_ls = Path(self.constants.pp_contents_folder) / Path("Info.plist")
            cpu_config = plistlib.load(Path(new_cpu_ls).open("rb"))
            string_stuff = str(cpu_config["IOKitPersonalities"]["CPUFriendDataProvider"]["cf-frequency-data"])
            string_stuff = string_stuff.replace(self.model, self.spoofed_model)
            string_stuff = ast.literal_eval(string_stuff)
            cpu_config["IOKitPersonalities"]["CPUFriendDataProvider"]["cf-frequency-data"] = string_stuff
            plistlib.dump(cpu_config, Path(new_cpu_ls).open("wb"), sort_keys=True)

        if support.smbios_spoof_active(self.model, self.constants):
            if self.model == "MacBookPro9,1":
                amc_kext = support.BuildSupport(self.model, self.constants, self.config).get_kext_by_bundle_path("AMC-Override.kext")
                new_amc_ls = Path(self.constants.amc_contents_folder) / Path("Info.plist")
                if amc_kext.get("Enabled") is True and new_amc_ls.exists() and self.spoofed_board:
                    with new_amc_ls.open("rb") as amc_file:
                        amc_config = plistlib.load(amc_file)
                    amc_map = amc_config["IOKitPersonalities"]["AppleMuxControl"]["ConfigMap"]
                    amc_map[self.spoofed_board] = amc_map.pop(self.model)
                    for entry in list(amc_map):
                        if entry != self.spoofed_board:
                            amc_map.pop(entry)
                    with new_amc_ls.open("wb") as amc_file:
                        plistlib.dump(amc_config, amc_file, sort_keys=True)
            if self.model not in model_array.NoAGPMSupport:
                agpm_kext = support.BuildSupport(self.model, self.constants, self.config).get_kext_by_bundle_path("AGPM-Override.kext")
                new_agpm_ls = Path(self.constants.agpm_contents_folder) / Path("Info.plist")
                if agpm_kext.get("Enabled") is True and new_agpm_ls.exists() and self.spoofed_board:
                    with new_agpm_ls.open("rb") as agpm_file:
                        agpm_config = plistlib.load(agpm_file)
                    agpm_machines = agpm_config["IOKitPersonalities"]["AGPM"]["Machines"]
                    if self.model in agpm_machines:
                        agpm_machines[self.spoofed_board] = agpm_machines.pop(self.model)
                        if self.model == "MacBookPro6,2":
                            # Force G State to not exceed moderate state
                            # Ref: https://github.com/fabioiop/MBP-2010-GPU-Panic-fix
                            logging.info("- Patching G State for MacBookPro6,2")
                            for gpu in ["Vendor10deDevice0a34", "Vendor10deDevice0a29"]:
                                agpm_machines[self.spoofed_board][gpu]["BoostPState"] = [2, 2, 2, 2]
                                agpm_machines[self.spoofed_board][gpu]["BoostTime"] = [2, 2, 2, 2]

                        for entry in list(agpm_machines):
                            if entry != self.spoofed_board:
                                agpm_machines.pop(entry)

                        with new_agpm_ls.open("wb") as agpm_file:
                            plistlib.dump(agpm_config, agpm_file, sort_keys=True)
                    else:
                        logging.info(f"- Disabling AGPM-Override.kext (no entry for {self.model})")
                        agpm_kext["Enabled"] = False
            if self.model in model_array.AGDPSupport:
                agdp_kext = support.BuildSupport(self.model, self.constants, self.config).get_kext_by_bundle_path("AGDP-Override.kext")
                new_agdp_ls = Path(self.constants.agdp_contents_folder) / Path("Info.plist")
                if agdp_kext.get("Enabled") is True and new_agdp_ls.exists() and self.spoofed_board:
                    with new_agdp_ls.open("rb") as agdp_file:
                        agdp_config = plistlib.load(agdp_file)
                    agdp_map = agdp_config["IOKitPersonalities"]["AppleGraphicsDevicePolicy"]["ConfigMap"]
                    agdp_map[self.spoofed_board] = agdp_map.pop(self.model)
                    for entry in list(agdp_map):
                        if entry != self.spoofed_board:
                            agdp_map.pop(entry)
                    with new_agdp_ls.open("wb") as agdp_file:
                        plistlib.dump(agdp_config, agdp_file, sort_keys=True)


    def _minimal_serial_patch(self) -> None:
        """
        Minimal SMBIOS Spoofing Handler

        This function will only spoof the following:
        - Board ID
        - Firmware Features
        - BIOS Version
        - Serial Numbers (if override requested)
        """

        # Generate Firmware Features
        fw_feature = generate_smbios.generate_fw_features(self.model, self.constants.custom_model)
        # fw_feature = self.patch_firmware_feature()
        fw_feature = hex(fw_feature).lstrip("0x").rstrip("L").strip()
        logging.info(f"- Setting Firmware Feature: {fw_feature}")
        fw_feature = utilities.string_to_hex(fw_feature)

        # FirmwareFeatures
        self.config["PlatformInfo"]["PlatformNVRAM"]["FirmwareFeatures"] = fw_feature
        self.config["PlatformInfo"]["PlatformNVRAM"]["FirmwareFeaturesMask"] = fw_feature
        self.config["PlatformInfo"]["SMBIOS"]["FirmwareFeatures"] = fw_feature
        self.config["PlatformInfo"]["SMBIOS"]["FirmwareFeaturesMask"] = fw_feature

        # Board ID
        self.config["PlatformInfo"]["DataHub"]["BoardProduct"] = self.spoofed_board
        self.config["PlatformInfo"]["PlatformNVRAM"]["BID"] = self.spoofed_board
        self.config["PlatformInfo"]["SMBIOS"]["BoardProduct"] = self.spoofed_board

        # Model (ensures tables are not mismatched, even if we're not spoofing)
        self.config["PlatformInfo"]["DataHub"]["SystemProductName"] = self.model
        self.config["PlatformInfo"]["SMBIOS"]["SystemProductName"] = self.model
        self.config["PlatformInfo"]["SMBIOS"]["BoardVersion"] = self.model

        # Avoid incorrect Firmware Updates
        self.config["NVRAM"]["Add"]["7C436110-AB2A-4BBB-A880-FE41995C9F82"]["run-efi-updater"] = "No"
        self.config["PlatformInfo"]["SMBIOS"]["BIOSVersion"] = "9999.999.999.999.999"

        # Minimal populates manual SMBIOS/DataHub/PlatformNVRAM tables, so Automatic must stay off
        self.config["PlatformInfo"]["Automatic"] = False
        self.config["PlatformInfo"]["UpdateNVRAM"] = True
        self.config["PlatformInfo"]["UpdateSMBIOS"] = True
        self.config["PlatformInfo"]["UpdateDataHub"] = True

        if self.constants.custom_serial_number != "" and self.constants.custom_board_serial_number != "":
            logging.info("- Adding custom serial numbers")
            sn = self.constants.custom_serial_number
            mlb = self.constants.custom_board_serial_number

            # Serial Number
            self.config["PlatformInfo"]["SMBIOS"]["ChassisSerialNumber"] = sn
            self.config["PlatformInfo"]["SMBIOS"]["SystemSerialNumber"] = sn
            self.config["PlatformInfo"]["DataHub"]["SystemSerialNumber"] = sn
            self.config["PlatformInfo"]["PlatformNVRAM"]["SystemSerialNumber"] = sn
            self.config["NVRAM"]["Add"][constants.NVRAM_GUID][f"{constants.NVRAM_PREFIX}Spoofed-SN"] = sn

            # Board Serial Number
            self.config["PlatformInfo"]["SMBIOS"]["BoardSerialNumber"] = mlb
            # PlatformNVRAM has no "BoardSerialNumber" key (OpenCore 1.0.8 and our OpenCorePkg fork),
            # OpenCore skips it and never writes the board serial to NVRAM. "MLB" is the key for it.
            self.config["PlatformInfo"]["PlatformNVRAM"]["MLB"] = mlb
            self.config["NVRAM"]["Add"][constants.NVRAM_GUID][f"{constants.NVRAM_PREFIX}Spoofed-MLB"] = mlb


    def _set_datahub_override(self) -> None:
        """
        Replace Apple's DataHub protocol with OpenCore's when spoofing, except on T1 and T2 Macs

        OpenCore's DataHub starts empty and never populates apple-coprocessor-version:
        - On T2 Macs, macOS loses the T2 and panics while authenticating the root hash (issue #1215).
        - On T1 Macs, EmbeddedOSSupportHost's eos_device_is_supported() returns false, so remoted
          never exposes the T1 bridge device, breaking Touch ID (biometrickitd: No remote device)
          and SPiBridgeDataType on Sequoia and Tahoe.
        With the override off, UpdateDataHub adds the spoofed values to Apple's DataHub instead.
        """

        self.config["UEFI"]["ProtocolOverrides"]["DataHub"] = (
            self.model not in model_array.T1Macs
            and self.model not in model_array.T2Macs
        )


    def _moderate_serial_patch(self) -> None:
        """
        Moderate SMBIOS Spoofing Handler

        Implements a full SMBIOS replacement, however retains original serial numbers (unless override requested)
        """

        if self.constants.custom_serial_number != "" and self.constants.custom_board_serial_number != "":
            logging.info("- Adding custom serial numbers")
            self.config["PlatformInfo"]["Generic"]["SystemSerialNumber"] = self.constants.custom_serial_number
            self.config["PlatformInfo"]["Generic"]["MLB"] = self.constants.custom_board_serial_number
            self.config["NVRAM"]["Add"][constants.NVRAM_GUID][f"{constants.NVRAM_PREFIX}Spoofed-SN"] = self.constants.custom_serial_number
            self.config["NVRAM"]["Add"][constants.NVRAM_GUID][f"{constants.NVRAM_PREFIX}Spoofed-MLB"] = self.constants.custom_board_serial_number
        self.config["NVRAM"]["Add"]["7C436110-AB2A-4BBB-A880-FE41995C9F82"]["run-efi-updater"] = "No"
        self.config["PlatformInfo"]["Automatic"] = True
        self.config["PlatformInfo"]["UpdateDataHub"] = True
        self.config["PlatformInfo"]["UpdateNVRAM"] = True
        self.config["PlatformInfo"]["UpdateSMBIOS"] = True
        self._set_datahub_override()
        self.config["PlatformInfo"]["Generic"]["SystemProductName"] = self.spoofed_model


    def _advanced_serial_patch(self) -> None:
        """
        Advanced SMBIOS Spoofing Handler

        Implements a full SMBIOS replacement, including serial numbers
        """

        sn, mlb, system_uuid = self._resolve_identity()
        self.config["NVRAM"]["Add"]["7C436110-AB2A-4BBB-A880-FE41995C9F82"]["run-efi-updater"] = "No"
        self.config["PlatformInfo"]["Automatic"] = True
        self.config["PlatformInfo"]["UpdateDataHub"] = True
        self.config["PlatformInfo"]["UpdateNVRAM"] = True
        self.config["PlatformInfo"]["UpdateSMBIOS"] = True
        self._set_datahub_override()
        if self.constants.opencore_build_for_t2 is True:
            self.config["PlatformInfo"]["Generic"]["ROM"] = binascii.unhexlify("112233000000")
        else:
            self.config["PlatformInfo"]["Generic"]["ROM"] = binascii.unhexlify("0016CB445566")
        self.config["PlatformInfo"]["Generic"]["SystemProductName"] = self.spoofed_model
        self.config["PlatformInfo"]["Generic"]["SystemSerialNumber"] = sn
        self.config["PlatformInfo"]["Generic"]["MLB"] = mlb
        self.config["PlatformInfo"]["Generic"]["SystemUUID"] = system_uuid
        self.config["NVRAM"]["Add"][constants.NVRAM_GUID][f"{constants.NVRAM_PREFIX}Spoofed-SN"] = sn
        self.config["NVRAM"]["Add"][constants.NVRAM_GUID][f"{constants.NVRAM_PREFIX}Spoofed-MLB"] = mlb


    def _resolve_identity(self) -> tuple:
        """
        Serial number, board serial number and system UUID for Advanced SMBIOS spoofing

        MDM and app activations are tied to them, so this Mac keeps the same ones when
        OpenCore is rebuilt, for example after an app update. New ones are only generated:
        - for the first Advanced build
        - after switching to another SMBIOS model, as serials belong to a model
        - after an app update, if the user turned on new_serial_after_update
        """

        serials = (self.constants.custom_serial_number, self.constants.custom_board_serial_number)
        if "" in serials:
            serials = None

        # Builds for another Mac must not share this Mac's identity
        if self.constants.custom_model or self.constants.validate is True:
            sn, mlb = serials or self._generate_serials()
            return sn, mlb, str(uuid.uuid4()).upper()

        settings   = global_settings.GlobalEnviromentSettings()
        remembered = self._remembered_identity(settings.read_property(global_settings.SMBIOS_IDENTITY_KEY))

        # If they're not in the settings, defaults.py read them from the booted OpenCore
        entered_by_user = serials is not None and settings.read_property("GUI:custom_serial_number") == serials[0]

        if self.constants.new_serial_after_update is True:
            if not entered_by_user:
                serials = None
            if serials is None and remembered and remembered["Version"] != self.constants.patcher_version:
                logging.info("- Generating a new serial number, as this is a new BridgePatcher version")
                remembered = None
        if remembered is None and (entered_by_user or self.constants.new_serial_after_update is False):
            remembered = self._booted_identity()

        if serials is None and remembered and remembered["Model"] == self.spoofed_model and remembered.get("Custom") is not True:
            logging.info("- Keeping this Mac's spoofed serial number")
            serials = (remembered["SerialNumber"], remembered["BoardSerialNumber"])

        sn, mlb = serials or self._generate_serials()
        if remembered and (remembered["SerialNumber"], remembered["BoardSerialNumber"]) == (sn, mlb):
            system_uuid = remembered["SystemUUID"]
        else:
            system_uuid = str(uuid.uuid4()).upper()

        if settings.write_property(global_settings.SMBIOS_IDENTITY_KEY, {
            "Model":             self.spoofed_model,
            "SerialNumber":      sn,
            "BoardSerialNumber": mlb,
            "SystemUUID":        system_uuid,
            "Custom":            entered_by_user,  # Not kept once the user removes them again
            "Version":           self.constants.patcher_version,
        }) is not True:
            logging.warning("- Unable to remember the serial number, it may change the next time OpenCore is built")

        return sn, mlb, system_uuid


    def _remembered_identity(self, identity) -> dict | None:
        """
        Identity stored by an earlier build, or None if it's missing or damaged
        """

        keys = ("Model", "SerialNumber", "BoardSerialNumber", "SystemUUID", "Version")
        if not isinstance(identity, dict) or not all(isinstance(identity.get(key), str) and identity[key] for key in keys):
            return None
        try:
            uuid.UUID(identity["SystemUUID"])
        except ValueError:
            return None
        return identity


    def _booted_identity(self) -> dict | None:
        """
        Identity the booted OpenCore spoofs, for EFIs built before it was remembered

        OpenCore deletes the serial variables at boot unless its own config sets them,
        so they're never left over from an EFI booted earlier.
        """

        sn  = utilities.get_patcher_nvram("Spoofed-SN")
        mlb = utilities.get_patcher_nvram("Spoofed-MLB")
        if not sn or not mlb:
            return None

        # OpenCore passes the UUID on in the byte order it's written in
        system_id = utilities.get_system_id()
        if isinstance(system_id, bytes) and len(system_id) == 16:
            system_uuid = str(uuid.UUID(bytes=system_id)).upper()
        else:
            logging.info("- Unable to read the current system UUID, generating a new one")
            system_uuid = str(uuid.uuid4()).upper()

        return {
            "Model":             self.constants.computer.reported_model,
            "SerialNumber":      sn,
            "BoardSerialNumber": mlb,
            "SystemUUID":        system_uuid,
        }


    def _generate_serials(self) -> tuple:
        """
        Generate a serial number/MLB pair with macserial
        """

        if self.constants.opencore_build_for_t2 is True:
            return self._generate_serials_t2()

        macserial_output = subprocess.run([self.constants.macserial_path, "--generate", "--model", self.spoofed_model, "--num", "1"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        macserial_output = macserial_output.stdout.decode().strip().split(" | ")
        return macserial_output[0], macserial_output[1]


    def _prepare_usb_map_t2(self) -> None:
        """
        T2 builder: point the USB maps at the spoofed model

        misc.py already reduced the combined maps to this model. Gated on whether misc.py
        actually enabled the kexts instead of repeating its conditions (the duplicated
        conditions had drifted apart, leaving enabled but unstripped maps).
        """

        builder = support.BuildSupport(self.model, self.constants, self.config)
        for bundle_name, contents_folder in [
            ("USB-Map.kext", self.constants.map_contents_folder),
            ("USB-Map-Tahoe.kext", self.constants.map_contents_folder_tahoe),
        ]:
            try:
                kext_entry = builder.get_kext_by_bundle_path(bundle_name)
            except IndexError:
                continue
            if kext_entry.get("Enabled") is True:
                support.prepare_usb_map(Path(contents_folder) / Path("Info.plist"), self.model, self.spoofed_model, self.constants.serial_settings)


    def _generate_serials_t2(self) -> tuple:
        """
        T2 builder: generate a serial number/MLB pair with macserial

        Same as Dortania's call in _generate_serials(), plus a timeout and readable
        errors when macOS blocks macserial or it has no data for the spoofed model.
        """

        macserial_path = self.constants.macserial_path
        try:
            macserial_result = subprocess.run(
                [macserial_path, "--generate", "--model", self.spoofed_model, "--num", "1"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError(
                f"macserial ({macserial_path.name}) did not respond within 60 seconds. "
                "macOS may be blocking it (Gatekeeper/quarantine) - try running "
                f"'xattr -dr com.apple.quarantine' on the patcher, then build again."
            )
        macserial_output = macserial_result.stdout.decode(errors="replace").strip().split(" | ")
        if macserial_result.returncode < 0:
            # Killed by a signal: Gatekeeper/code signing refused to run the binary
            raise RuntimeError(
                f"macOS refused to run macserial ({macserial_path.name}, signal {-macserial_result.returncode}). "
                "This usually means the downloaded patcher is still under Gatekeeper quarantine - try running "
                "'xattr -dr com.apple.quarantine' on the patcher, then build again."
            )
        if macserial_result.returncode != 0 or len(macserial_output) < 2:
            raise RuntimeError(
                f"macserial could not generate a serial number/MLB pair for SMBIOS model '{self.spoofed_model}' "
                f"(exit code {macserial_result.returncode}, output: {' '.join(macserial_output) or '<empty>'}). "
                "macserial only has serial data for real Mac models - if you're targeting a non-Mac SMBIOS "
                "(e.g. a VMware model) or a model outside its database, switch Serial Settings to Minimal/"
                "Moderate, or provide a Custom Serial Number and Custom Board Serial Number instead."
            )
        return macserial_output[0], macserial_output[1]
