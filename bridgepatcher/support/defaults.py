"""
defaults.py: Generate default data for host/target
"""

import logging
import os
import plistlib

from pathlib import Path

from .. import constants

from ..detections import device_probe

from . import (
    utilities,
    generate_smbios,
    global_settings,
    commit_info,
    setting_availability,
)
from ..datasets import (
    smbios_data,
    cpu_data,
    os_data,
    model_array,
    patcher_support_pkg_data,
)


class GenerateDefaults:

    def __init__(self, model: str, host_is_target: bool, global_constants: constants.Constants, ignore_settings_file: bool = False) -> None:
        self.constants: constants.Constants = global_constants

        self.model: str = model

        self.host_is_target: bool = host_is_target
        self.ignore_settings_file: bool = ignore_settings_file

        # Reset Variables
        self.constants.sip_status = True
        self.constants.secure_status = False
        self.constants.disable_cs_lv = False
        self.constants.disable_amfi = False
        self.constants.fu_status = False

        # Reset Variables - GUI override
        # Match constants.py for model specific settings
        # TODO: Write a sane system for this...
        self.constants.firewire_boot = False
        self.constants.xhci_boot = False
        self.constants.nvme_boot = False
        self.constants.enable_wake_on_wlan = False
        self.constants.disable_tb = False
        self.constants.dGPU_switch = False
        self.constants.disallow_cpufriend = False
        self.constants.disable_mediaanalysisd = False
        self.constants.set_alc_usage = True
        self.constants.simplehda_audio = True
        self.constants.nvram_write = True
        self.constants.allow_nvme_fixing = True
        self.constants.allow_3rd_party_drives = True
        self.constants.disable_fw_throttle = False
        self.constants.software_demux = False
        self.constants.disable_connectdrivers = False
        self.constants.amd_gop_injection = False
        self.constants.nvidia_kepler_gop_injection = False
        self.constants.disable_cs_lv = False
        self.constants.disable_amfi = False
        self.constants.secure_status = False
        self.constants.serial_settings = "None"
        self.constants.override_smbios = "Default"
        self.constants.allow_native_spoofs = False
        self.constants.allow_oc_everywhere = False
        self.constants.sip_status = True
        self.constants.custom_sip_value = None


        self.constants.fu_arguments = None

        self.constants.custom_serial_number = ""
        self.constants.custom_board_serial_number = ""

        if self.host_is_target is True:
            for gpu in self.constants.computer.gpus:
                if gpu.device_id_unspoofed == -1:
                    gpu.device_id_unspoofed = gpu.device_id
                if gpu.vendor_id_unspoofed == -1:
                    gpu.vendor_id_unspoofed = gpu.vendor_id

        self._general_probe()
        self._nvram_probe()
        self._gpu_probe()
        self._networking_probe()
        self._misc_hardwares_probe()
        self._modern_audio_probe()
        self._t2_sip_probe()
        self._smbios_probe()
        self._check_amfipass_supported()
        self._load_gui_defaults()
        self._enforce_secure_boot_consistency()
        self._enforce_t2_smbios_consistency()


    def _general_probe(self) -> None:
        """
        General probe for data
        """

        if self.model in ["MacBookPro8,2", "MacBookPro8,3"]:
            # Users disabling TS2 most likely have a faulty dGPU
            # users can override this in settings
            ts2_status = global_settings.GlobalEnviromentSettings().read_property("MacBookPro_TeraScale_2_Accel")
            if ts2_status is True:
                self.constants.allow_ts2_accel = True
            else:
                global_settings.GlobalEnviromentSettings().write_property("MacBookPro_TeraScale_2_Accel", False)
                self.constants.allow_ts2_accel = False

        if self.model in smbios_data.smbios_dictionary:
            if smbios_data.smbios_dictionary[self.model]["CPU Generation"] >= cpu_data.CPUGen.skylake.value:
                # On 2016-2017 MacBook Pros, 15" devices used a stock Samsung SSD with IONVMeController
                # Technically this should be patched based on NVMeFix.kext logic,
                # however Apple deemed the SSD unsupported for enhanced performance
                # In addition, some upgraded NVMe drives still have issues with enhanced power management
                # Safest to disable by default, allow user to configure afterwards
                self.constants.allow_nvme_fixing = False
            else:
                self.constants.allow_nvme_fixing = True

        if not self.host_is_target:
            # Drives can't be detected when building for another model, allow user to configure afterwards
            self.constants.allow_nvme_fixing = False

        # Check if running in RecoveryOS
        self.constants.recovery_status = utilities.check_recovery()

        if global_settings.GlobalEnviromentSettings().read_property("Force_Web_Drivers") is True:
            self.constants.force_nv_web = True

        result = global_settings.GlobalEnviromentSettings().read_property("ShouldNukeKDKs")
        if result is False:
            self.constants.should_nuke_kdks = False

        # Analytics/crash reporting inherited from Dortania has been removed. Drop the
        # leftover settings from older builds so nothing stale stays behind.
        for _legacy_property in ("EnableCrashAndAnalyticsReporting", "DisableCrashAndAnalyticsReporting"):
            if global_settings.GlobalEnviromentSettings().read_property(_legacy_property) is not None:
                global_settings.GlobalEnviromentSettings().delete_property(_legacy_property)
        global_settings.migrate_legacy_developer_marker()
        # OCLP_DEV_MODE is the variable's name from before the rename, still honoured
        if global_settings.developer_marker().exists() or "1" in (os.environ.get("BRIDGEPATCHER_DEV_MODE"), os.environ.get("OCLP_DEV_MODE")):  # branding: legacy variable name
            self.constants.Experimental_Features = True
        else:
            self.constants.Experimental_Features = False

        # Developer Mode's only source of truth is the marker file above.
        # _load_gui_defaults() (called later in __init__) blindly restores
        # every persisted "GUI:*" key back onto self.constants on EVERY
        # launch - if a "GUI:Experimental_Features" entry ever ends up in the
        # settings plist (e.g. from an earlier build of the Settings
        # checkbox), it would silently overwrite the correct value
        # determined above right after this runs, making the toggle look
        # like it never took effect no matter how many times it's flipped.
        # Purge it unconditionally so that can never happen.
        global_settings.GlobalEnviromentSettings().delete_property("GUI:Experimental_Features")

        # The TEST-A to TEST-D build profiles are gone, every build uses the standard
        # configuration. Drop the stored profile choice from older versions.
        global_settings.GlobalEnviromentSettings().delete_property("GUI:oc_build")

        # "Turn Off Auto Updates" is visible to every user (Settings > Advanced),
        # so its stored value must be restored independently of Developer Mode.
        # Previously this was only read inside the Experimental_Features branch
        # above, so the checkbox silently reset to "on" for everyone else.
        stored_auto_update = global_settings.GlobalEnviromentSettings().read_property("AllowAutoUpdates")
        self.constants.auto_update = bool(stored_auto_update) if stored_auto_update is not None else True

        # "Turn Off Auto Root Patch Updates" and "Turn Off Auto Patching After macOS Updates"
        # are greyed out on T2 Macs that get no root patches, so nobody could undo an earlier
        # opt-out there. Drop it, missing means "on" (AUTO_ROOT_PATCH_UPDATES_KEY and AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_KEY
        # in sys_patch/auto_patcher/auto_update.py, which can't be imported from here).
        if utilities.host_blocks_root_patching(self.constants.computer, self.constants):
            for key in ("AutoRootPatchUpdates", "AutoRootPatchAfterMacOSUpdate"):
                if global_settings.GlobalEnviromentSettings().read_property(key) is not False:
                    continue
                logging.info(f"Turning {key} back on, it can't be turned off on this T2 Mac")
                if global_settings.GlobalEnviromentSettings().delete_property(key) is not True:
                    # Retried next launch
                    logging.error(f"Failed to turn {key} back on")

        # Root patching uses the bundled PatcherSupportPkg source, the source choice
        # in Settings > App is gone. Drop the stored choice from older versions.
        global_settings.GlobalEnviromentSettings().delete_property("PatcherSupportPkgSource")

        # Update channel - only known keys are accepted (see constants.update_channels)
        # The build default comes from "Build-Project.command --update-channel=<key>",
        # which embeds it as "UpdateChannel" in the app's Info.plist.
        #
        # Selected channel:
        #   - a build whose default differs from the last default this machine saw
        #     -> the build default wins (once), and replaces the stored choice
        #   - otherwise -> user's choice in Settings > build default > "official"
        # Installed channel: build default > stored value > "official"
        #
        # Previously the stored "UpdateChannel" always beat the build default. Any
        # earlier pick in Settings (even just "official") therefore stayed in the
        # settings plist forever and silently overrode every later
        # --update-channel build, so the GUI kept showing the old channel.
        bundled_channel = self._bundled_update_channel()
        bundled_takes_over = False
        if bundled_channel is not None:
            self.constants.update_channel = bundled_channel
            self.constants.installed_update_channel = bundled_channel
            last_bundled = global_settings.GlobalEnviromentSettings().read_property("UpdateChannelBundled")
            if last_bundled != bundled_channel:
                bundled_takes_over = True
                logging.info(f"New build default update channel ({last_bundled!r} -> {bundled_channel!r}), replacing stored choice")
                for key in ["UpdateChannel", "UpdateChannelBundled"]:
                    if global_settings.GlobalEnviromentSettings().write_property(key, bundled_channel) is not True:
                        # Still use the build default for this session; it is retried next launch
                        logging.error(f"Failed to store {key}={bundled_channel!r}")
        elif global_settings.GlobalEnviromentSettings().read_property("UpdateChannelBundled") is not None:
            # A build without --update-channel: forget the last build default, so the
            # next --update-channel build applies its default again
            global_settings.GlobalEnviromentSettings().delete_property("UpdateChannelBundled")

        for key, attribute in [("UpdateChannel", "update_channel"), ("UpdateChannelInstalled", "installed_update_channel")]:
            if key == "UpdateChannelInstalled" and bundled_channel is not None:
                # This binary was built for bundled_channel - a value stored by an
                # older build must not claim otherwise (it would fake a pending switch).
                continue
            if key == "UpdateChannel" and bundled_takes_over:
                # Already set to the new build default above, even if storing it failed
                continue
            stored_channel = global_settings.GlobalEnviromentSettings().read_property(key)
            if stored_channel in [None, "", "None"]:
                continue
            if isinstance(stored_channel, str) and stored_channel in self.constants.update_channels:
                setattr(self.constants, attribute, stored_channel)
            else:
                logging.error(f"Ignoring invalid {key} value in settings: {stored_channel!r}")
        logging.info(f"Update channel: {self.constants.update_channel} (installed build from: {self.constants.installed_update_channel})")

        stored_snooze_updates = global_settings.GlobalEnviromentSettings().read_property("SnoozeUpdates")
        self.constants.snooze_updates = int(stored_snooze_updates) if stored_snooze_updates not in [None, "", "None"] else 0

        stored_next_update_check = global_settings.GlobalEnviromentSettings().read_property("NextUpdateCheck")
        self.constants.next_update_check = str(stored_next_update_check) if stored_next_update_check not in [None, "", "None"] else ""



    def _bundled_update_channel(self) -> "str | None":
        """
        Default update channel embedded into Info.plist at build time
        (Build-Project.command --update-channel). None when running from
        source, when the build had no --update-channel, or on an unknown key.
        """
        if not self.constants.launcher_binary:
            return None
        plist_path = commit_info.ParseCommitInfo(self.constants.launcher_binary).plist_path
        if plist_path is None:
            return None
        try:
            with plist_path.open("rb") as f:
                channel = plistlib.load(f).get("UpdateChannel")
        except (plistlib.InvalidFileException, OSError, ValueError) as e:
            logging.error(f"Could not read bundled update channel from {plist_path}: {e}")
            return None
        if channel in [None, ""]:
            return None
        if not isinstance(channel, str) or channel not in self.constants.update_channels:
            logging.error(f"Ignoring invalid bundled UpdateChannel value: {channel!r}")
            return None
        logging.info(f"Bundled default update channel: {channel}")
        return channel


    def _smbios_probe(self) -> None:
        """
        SMBIOS specific probe
        """

        if not self.host_is_target:
            if self.model in ["MacPro4,1", "MacPro5,1"]:
                # Allow H.265 on AMD
                # Assume 2009+ machines have Polaris on pre-builts (internal testing)
                # Hardware Detection will never hit this
                self.constants.serial_settings = "Minimal"

        # Check if model uses T2 SMBIOS, if so see if it needs root patching (determined earlier on via SIP variable)
        # If not, allow SecureBootModel usage, otherwise force VMM patching
        # Needed for macOS Monterey to allow OTA updates
        try:
            spoof_model = generate_smbios.set_smbios_model_spoof(self.model)
        except:
            # Native Macs (mainly M1s) will error out as they don't know what SMBIOS to spoof to
            # As we don't spoof on native models, we can safely ignore this
            spoof_model = self.model

        if spoof_model in smbios_data.smbios_dictionary:
            if smbios_data.smbios_dictionary[spoof_model]["SecureBootModel"] is not None:
                if self.constants.sip_status is False:
                    # Force VMM as root patching breaks .im4m signature
                    self.constants.secure_status = False
                    self.constants.force_vmm = True
                else:
                    # Allow SecureBootModel
                    self.constants.secure_status = True
                    self.constants.force_vmm = False


    def _nvram_probe(self) -> None:
        """
        NVRAM specific probe
        """

        if not self.host_is_target:
            return

        if "-v" in (utilities.get_nvram("boot-args", decode=True) or "").split():
            self.constants.verbose_debug = True

        if utilities.is_t2_mac(self.model):
            # Do not carry leftover Spoofed-SN/MLB from NVRAM into T2 builds:
            # T2 Macs default to native SMBIOS ("None"), and stale spoofed serials
            # break SEP APFS decryption (ERROR -69461).
            return

        self.constants.custom_serial_number = utilities.get_patcher_nvram("Spoofed-SN")
        self.constants.custom_board_serial_number = utilities.get_patcher_nvram("Spoofed-MLB")
        if self.constants.custom_serial_number is None or self.constants.custom_board_serial_number is None:
            # If either variables are missing, we assume something is wrong with the spoofed variables and reset
            self.constants.custom_serial_number = ""
            self.constants.custom_board_serial_number = ""


    def _networking_probe(self) -> None:
        """
        Networking specific probe
        """

        is_legacy_wifi = False
        is_modern_wifi = False

        if self.host_is_target:
            if (
                (
                    isinstance(self.constants.computer.wifi, device_probe.Broadcom) and
                    self.constants.computer.wifi.chipset in [
                        device_probe.Broadcom.Chipsets.AirPortBrcm4331,
                        device_probe.Broadcom.Chipsets.AirPortBrcm43224,
                    ]
                ) or (
                    isinstance(self.constants.computer.wifi, device_probe.Atheros) and
                    self.constants.computer.wifi.chipset == device_probe.Atheros.Chipsets.AirPortAtheros40
                )
            ):
                is_legacy_wifi = True
            elif (
                (
                    isinstance(self.constants.computer.wifi, device_probe.Broadcom) and
                    self.constants.computer.wifi.chipset in [
                        device_probe.Broadcom.Chipsets.AirPortBrcm4360,
                        device_probe.Broadcom.Chipsets.AirportBrcmNIC,
                    ]
                )
            ):
                is_modern_wifi = True

        else:
            if self.model not in smbios_data.smbios_dictionary:
                return
            if (
                smbios_data.smbios_dictionary[self.model]["Wireless Model"] in [
                    device_probe.Broadcom.Chipsets.AirPortBrcm4331,
                    device_probe.Broadcom.Chipsets.AirPortBrcm43224,
                    device_probe.Atheros.Chipsets.AirPortAtheros40,
                ]
            ):
                is_legacy_wifi = True
            elif (
                    smbios_data.smbios_dictionary[self.model]["Wireless Model"] in [
                    device_probe.Broadcom.Chipsets.AirPortBrcm4360,
                    device_probe.Broadcom.Chipsets.AirportBrcmNIC,
                ]
            ):
                is_modern_wifi = True

        if is_legacy_wifi is False and is_modern_wifi is False:
            return

        # 12.0: Legacy Wireless chipsets require root patching
        if self.model in smbios_data.smbios_dictionary:
            if smbios_data.smbios_dictionary[self.model]["Max OS Supported"] < os_data.os_data.sonoma:
                # Behebt einen Fehler, indem SIP-Status auf True setzt und dann wieder auf False; es sollte nicht so sein. Normalerweise das sogennante Root Patching, die sorgt dafür, alten Treibern zu installieren, benötigt SIP-Status aufs False zu setzen.
                self.constants.sip_status = False
                self.constants.secure_status = False
                self.constants.disable_cs_lv = True
                self.constants.disable_amfi = True

        # if is_legacy_wifi is True:
        #     # 13.0: Enabling AirPlay to Mac patches breaks Control Center on legacy chipsets
        #     # AirPlay to Mac was unsupported regardless, so we can safely disable it
        #     self.constants.fu_arguments = " -disable_sidecar_mac"


    def _misc_hardwares_probe(self) -> None:
        """
        Misc probe
        """
        if self.host_is_target:
            if self.constants.computer.usb_controllers:
                if self.model in smbios_data.smbios_dictionary:
                    if smbios_data.smbios_dictionary[self.model]["CPU Generation"] < cpu_data.CPUGen.ivy_bridge.value:
                        # Pre-Ivy do not natively support XHCI boot support
                        # If we detect XHCI on older model, enable
                        for controller in self.constants.computer.usb_controllers:
                            if isinstance(controller, device_probe.XHCIController):
                                self.constants.xhci_boot = True
                                break


    def _setting_enabled(self, variable: str) -> bool:
        """
        Current value of a boolean setting, including the user's stored GUI choice.

        Probes run before _load_gui_defaults(), so self.constants still holds the
        default at this point.
        """
        value = getattr(self.constants, variable)
        if self.host_is_target and self.ignore_settings_file is False:
            stored = global_settings.GlobalEnviromentSettings().read_property(f"GUI:{variable}")
            if isinstance(stored, bool):
                value = stored
        return value is True


    def _modern_audio_probe(self) -> None:
        """
        Modern Audio probe

        AppleHDA was removed outright in macOS Tahoe, so ModernAudio.present() returns
        True for every non-T2 Mac running it - including Macs that Tahoe still supports
        natively and that therefore never pass through any of the GPU/wireless branches
        above. Those machines were left at sip_status True, so BuildSecurity._build()
        never wrote csr-active-config and root patching stayed blocked on
        "Booted SIP: 0x0 vs expected: 0x803" / "AMFI is enabled" with no way to clear it
        short of flipping the SIP bits by hand.

        Mirrors sys_patch/patchsets/hardware/misc/modern_audio.py - keep both in sync.
        """
        if self.constants.detected_os < os_data.os_data.tahoe:
            return
        if self.constants.allow_modern_audio is False:
            return
        # Tahoe Beta 1 still shipped AppleHDA
        if self.constants.detected_os_build == "25A5279m":
            return
        if not self.host_is_target:
            return

        # T2 Macs keep native (digital) audio routing under Tahoe; Apple only dropped
        # AppleHDA-based analog routing for non-T2 Macs. T1 Macs are not T2 Macs here.
        if self.constants.computer.t2_chip is True and self.constants.computer.real_model not in [
            "MacBookPro14,3", "MacBookPro14,2", "MacBookPro14,1",
            "MacBookPro13,3", "MacBookPro13,2", "MacBookPro13,1",
        ]:
            return

        # Audio comes from SimpleHDA in the EFI instead (BuildGraphicsAudio._simplehda_handling()):
        # no root patch, so SIP stays as it is. Unless the root patch is already installed,
        # which is kept and needs SIP lowered to be reverted or updated.
        if (
            self.model in model_array.SimpleHDAAudio
            and self._setting_enabled("simplehda_audio")
            and self._setting_enabled("set_alc_usage")
            and not utilities.modern_audio_root_patch_installed()
        ):
            return

        self.constants.sip_status    = False
        self.constants.secure_status = False
        self.constants.disable_cs_lv = True
        self.constants.disable_amfi  = True


    def _t2_sip_probe(self) -> None:
        """
        T2 SIP probe

        Installing or updating macOS Tahoe on T2 Macs needs CSR_ALLOW_UNAUTHENTICATED_ROOT
        (0x800); with SIP fully enabled (0x0) Software Update fails at "MSU: Starting prepare"
        with Error -81 (#639). So T2 Macs default to 0x803 (see BuildSupport.t2_csr_active_config()),
        which only lowers what that needs. Users can still raise SIP in Settings > Security.
        """
        if not utilities.is_t2_mac(self.model):
            return

        self.constants.sip_status = False


    def _gpu_probe(self) -> None:
        """
        Graphics specific probe
        """

        gpu_archs = []
        if self.host_is_target:
            gpu_archs = [gpu.arch for gpu in self.constants.computer.gpus if gpu.class_code != 0xFFFFFFFF]
        else:
            if self.model in smbios_data.smbios_dictionary:
                gpu_archs = smbios_data.smbios_dictionary[self.model]["Stock GPUs"]

        for arch in gpu_archs:
            # Legacy Metal Logic
            if arch in [
                device_probe.Intel.Archs.Ivy_Bridge,
                device_probe.Intel.Archs.Haswell,
                device_probe.Intel.Archs.Broadwell,
                device_probe.Intel.Archs.Skylake,
                device_probe.NVIDIA.Archs.Kepler,
                device_probe.AMD.Archs.Legacy_GCN_7000,
                device_probe.AMD.Archs.Legacy_GCN_8000,
                device_probe.AMD.Archs.Legacy_GCN_9000,
                device_probe.AMD.Archs.Polaris,
                device_probe.AMD.Archs.Polaris_Spoof,
                device_probe.AMD.Archs.Vega,
                device_probe.AMD.Archs.Navi,
            ]:
                if arch in [
                    device_probe.Intel.Archs.Ivy_Bridge,
                    device_probe.Intel.Archs.Haswell,
                    device_probe.NVIDIA.Archs.Kepler,
                ]:
                    self.constants.disable_amfi = True
                    self.constants.disable_mediaanalysisd = True

                if arch in [
                        device_probe.AMD.Archs.Legacy_GCN_7000,
                        device_probe.AMD.Archs.Legacy_GCN_8000,
                        device_probe.AMD.Archs.Legacy_GCN_9000,
                        device_probe.AMD.Archs.Polaris,
                        device_probe.AMD.Archs.Polaris_Spoof,
                        device_probe.AMD.Archs.Vega,
                        device_probe.AMD.Archs.Navi,
                ]:
                    if arch == device_probe.AMD.Archs.Legacy_GCN_7000:
                        # Check if we're running in Rosetta
                        if self.host_is_target:
                            if self.constants.computer.rosetta_active is True:
                                continue

                    # Allow H.265 on AMD
                    if self.model in smbios_data.smbios_dictionary:
                        if "Socketed GPUs" in smbios_data.smbios_dictionary[self.model]:
                            self.constants.serial_settings = "Minimal"

                # See if system can use the native AMD stack in Ventura+
                #
                # This AVX2 skip is the counterpart to the '"AVX2" not in cpu.leafs'
                # condition that amd_polaris.py / amd_navi.py / amd_vega.py carry in
                # their present(): if the patchset never reports itself as present,
                # there is nothing to root patch and SIP can stay enabled.
                if arch in [
                    device_probe.AMD.Archs.Polaris,
                    device_probe.AMD.Archs.Polaris_Spoof,
                    device_probe.AMD.Archs.Vega,
                    device_probe.AMD.Archs.Navi,
                ]:
                    if self.host_is_target:
                        if "AVX2" in self.constants.computer.cpu.leafs:
                            continue
                    else:
                        if self.model in smbios_data.smbios_dictionary:
                            if smbios_data.smbios_dictionary[self.model]["CPU Generation"] >= cpu_data.CPUGen.haswell.value:
                                continue

                self.constants.sip_status = False
                self.constants.secure_status = False
                self.constants.disable_cs_lv = True

            # Non-Metal Logic
            elif arch in [
                device_probe.Intel.Archs.GMA_X3100,
                device_probe.Intel.Archs.Iron_Lake,
                device_probe.Intel.Archs.Sandy_Bridge,
                device_probe.NVIDIA.Archs.Tesla,
                device_probe.NVIDIA.Archs.Fermi,
                device_probe.NVIDIA.Archs.Maxwell,
                device_probe.NVIDIA.Archs.Pascal,
                device_probe.AMD.Archs.TeraScale_1,
                device_probe.AMD.Archs.TeraScale_2,
            ]:
                self.constants.sip_status = False
                self.constants.secure_status = False
                self.constants.disable_cs_lv = True
                if os_data.os_data.ventura in self.constants.legacy_accel_support:
                    # Only disable AMFI if we officially support Ventura
                    self.constants.disable_amfi = True

    def _check_amfipass_supported(self) -> None:
        """
        Check if the host root volume supports CoreTrustAnchor / AMFIPass in place of amfi=0x80.

        Dropping amfi=0x80 avoids AMFI stamping third-party binaries (such as
        VMware Fusion's vmware-vmx or OrbStack Helper) as platform binaries
        (codeSigningValidationCategory = 1), which triggers fatal EXC_GUARD
        DEALLOC_GAP kills in Hypervisor.framework on macOS 26.7.3+ (#1154).

        Requirements before clearing disable_amfi / disable_cs_lv:
        - Target is a non-T2 model that actually injects the trust kexts
        - Building on the target Mac itself (host_is_target is True)
        - BridgePatcher installs either:
          * PatchCraft's PatcherSupportPkg (EFI injects CoreTrustAnchor +
            PatchCraftAnchor for PatchCraft Root CA alongside AMFIPass for
            dual-CA migration from Dortania-signed root patches), or
          * Dortania's PatcherSupportPkg (EFI injects AMFIPass for Dortania's CA)
        - The booted root volume does not contain ad-hoc binaries
          (sys_patch_signed is True) or legacy BridgePatcher-signed
          PatcherSupportPkg 2.5/2.6/2.11 binaries (#788)
        """
        if utilities.is_t2_mac(self.model):
            return

        if not self.host_is_target:
            # Unknown whether the target Mac still carries ad-hoc or legacy
            # BridgePatcher-signed root patches; rebuild on the target host.
            return

        uses_patchcraft = patcher_support_pkg_data.is_patchcraft_patcher_support_pkg(self.constants.url_patcher_support_pkg)
        uses_dortania = patcher_support_pkg_data.is_dortania_patcher_support_pkg(self.constants.url_patcher_support_pkg)
        if not (uses_patchcraft or uses_dortania):
            return

        if not utilities.model_uses_amfipass(self.model, self.constants):
            return

        if self.constants.computer.sys_patch_signed is not True:
            # Root volume has ad-hoc signed binaries; keep amfi=0x80 until repatched.
            return

        # If a root patch manifest is already present on disk, verify its signing CA
        # is trusted by the kexts this EFI actually injects:
        # - PatchCraft EFI injects CoreTrustAnchor + PatchCraftAnchor AND AMFIPass,
        #   so both PatchCraft-signed and Dortania-signed root volumes boot cleanly.
        # - Dortania-only EFI injects only AMFIPass, so only Dortania-signed volumes
        #   are trusted.
        # Legacy BridgePatcher-signed volumes (v2.5/v2.6/v2.11, #788) keep amfi=0x80.
        psp_version = getattr(self.constants.computer, "sys_patch_psp_version", None)
        psp_source = getattr(self.constants.computer, "sys_patch_psp_source", None)
        if self.constants.computer.sys_patch_version is not None or psp_version is not None:
            is_dortania_vol = patcher_support_pkg_data.is_dortania_psp_version(psp_version, psp_source)
            is_patchcraft_vol = patcher_support_pkg_data.is_patchcraft_psp_manifest(psp_version, psp_source)
            if uses_patchcraft:
                if not (is_patchcraft_vol or is_dortania_vol):
                    return
            elif not is_dortania_vol:
                return

        self.constants.disable_amfi = False
        self.constants.disable_cs_lv = False


    def _enforce_secure_boot_consistency(self) -> None:
        """
        Keep secure_status consistent with sip_status after GUI settings are loaded.

        _load_gui_defaults() runs last and copies every "GUI:*" key over the probed
        values, so a stored "GUI:secure_status" = True could re-enable SecureBootModel
        on a machine whose probes had just lowered SIP for root patching. Root patching
        breaks the .im4m signature of the Kernel Collections, so that combination can
        never boot (Apple's boot.efi resets into Recovery, Issue #465). T2 Macs are
        handled separately by BuildSecurity and always run with SecureBootModel disabled.
        """
        if self.constants.secure_status is False:
            return
        if self.constants.sip_status is False or self.constants.custom_sip_value:
            logging.info("- SIP is lowered for root patching, disabling SecureBootModel (overrides stored GUI setting)")
            self.constants.secure_status = False


    def _enforce_t2_smbios_consistency(self) -> None:
        """
        Ignore stale persisted custom serials on T2 Macs when SMBIOS spoofing is disabled ("None").

        Older builds populated GUI:custom_serial_number / GUI:custom_board_serial_number from
        NVRAM Spoofed-SN/MLB when Settings was opened; leaving them active after switching back
        to "None" caused T2 EFI builds to re-enable UpdateSMBIOS and fail APFS decryption.
        """
        if not utilities.is_t2_mac(self.model):
            return
        if self.constants.serial_settings != "None":
            return
        if self.constants.custom_serial_number or self.constants.custom_board_serial_number:
            logging.info("- T2 Mac with SMBIOS Spoof Level 'None': clearing leftover custom serial settings")
            self.constants.custom_serial_number = ""
            self.constants.custom_board_serial_number = ""

    # Persisted GUI:* attributes whose default on Constants is None.
    # getattr() returns None before _load_gui_defaults() runs, so type(default)
    # is NoneType and would otherwise reject every stored non-None value.
    _NULLABLE_GUI_TYPES = {
        "custom_sip_value": str,
        "fu_arguments": str,
    }

    def _load_gui_defaults(self) -> None:
        """
        Load GUI defaults from global settings
        """
        if not self.host_is_target:
            return
        if self.ignore_settings_file is True:
            return

        settings_plist = global_settings.GlobalEnviromentSettings().global_settings_plist
        if not Path(settings_plist).exists():
            return

        try:
            plist = plistlib.load(Path(settings_plist).open("rb"))
        except Exception as e:
            logging.error("Error: Unable to read global settings file")
            logging.error(e)
            return

        # Unknown models (ex. virtual machines) have no hardware data to decide with
        available = {}
        if self.model in smbios_data.smbios_dictionary:
            available = setting_availability.available_oc_settings(self.constants)

        for key in plist:
            if not key.startswith("GUI:"):
                continue

            constants_key = key.removeprefix("GUI:")

            if available.get(constants_key, True) is False:
                # Greyed out on this Mac: stored for another target model, or before it
                # was greyed out. Stays stored, in case it's available again (ex. after
                # adding a drive), but doesn't end up in this Mac's build.
                logging.info(f"Ignoring stored {constants_key}, it can't be changed on this Mac")
                continue

            if plist[key] == "PYTHON_NONE_VALUE":
                plist[key] = None

            if hasattr(self.constants, constants_key):
                current_value = getattr(self.constants, constants_key)
                expected_type = self._NULLABLE_GUI_TYPES.get(constants_key, type(current_value))
                new_value = plist[key]
                new_type = type(new_value)

                if new_value is None:
                    if constants_key not in self._NULLABLE_GUI_TYPES and current_value is not None:
                        logging.error(f"Global settings type mismatch for {constants_key}: {expected_type} vs {new_type}")
                        logging.error(f"Removing {key} from global settings")
                        global_settings.GlobalEnviromentSettings().delete_property(key)
                        continue
                elif new_type is not expected_type:
                    logging.error(f"Global settings type mismatch for {constants_key}: {expected_type} vs {new_type}")
                    logging.error(f"Removing {key} from global settings")
                    global_settings.GlobalEnviromentSettings().delete_property(key)
                    continue

                if constants_key == "custom_sip_value" and new_value is not None:
                    stripped = new_value.strip()
                    hex_digits = stripped[2:] if stripped.startswith(("0x", "0X")) else stripped
                    parsed_sip = (
                        int(hex_digits, 16)
                        if hex_digits and all(c in "0123456789abcdefABCDEF" for c in hex_digits)
                        else -1
                    )
                    if not 0 < parsed_sip <= 0xFFFFFFFF:
                        logging.error(f"Invalid global settings value for {constants_key}: {new_value!r}")
                        logging.error(f"Removing {key} from global settings")
                        global_settings.GlobalEnviromentSettings().delete_property(key)
                        continue
                    new_value = hex(parsed_sip)

                logging.info(f"Setting {constants_key} to {new_value}")
                setattr(self.constants, constants_key, new_value)
