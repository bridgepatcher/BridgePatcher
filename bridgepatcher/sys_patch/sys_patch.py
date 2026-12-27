"""
sys_patch.py: Framework for mounting and patching macOS root volume
"""

"""
System based off of Apple's Kernel Debug Kit (KDK)
- https://developer.apple.com/download/all/

The system relies on mounting the APFS volume as a live read/write volume
We perform our required edits, then create a new snapshot for the system boot

The manual process is as follows:
 1. Find the Root Volume
    'diskutil info / | grep "Device Node:"'
 2. Convert Snapshot Device Node to Root Volume Device Node
    /dev/disk3s1s1 -> /dev/disk3s1 (strip last 's1')
 3. Mount the APFS volume as a read/write volume
    'sudo mount -o nobrowse -t apfs  /dev/disk5s5 /System/Volumes/Update/mnt1'
 4. Perform edits to the system (ie. create new KernelCollection)
    'sudo kmutil install --volume-root /System/Volumes/Update/mnt1/ --update-all'
 5. Create a new snapshot for the system boot
    'sudo bless --folder /System/Volumes/Update/mnt1/System/Library/CoreServices --bootefi --create-snapshot'

Additionally Apple's APFS snapshot system supports system rollbacks:
  'sudo bless --mount /System/Volumes/Update/mnt1 --bootefi --last-sealed-snapshot'
Note: root volume rollbacks are unstable in Big Sur due to quickly discarding the original snapshot
- Generally within 2~ boots, the original snapshot is discarded
- Monterey always preserves the original snapshot allowing for reliable rollbacks

Alternative to mounting via 'mount', Apple's update system uses 'mount_apfs' directly
  '/sbin/mount_apfs -R /dev/disk5s5 /System/Volumes/Update/mnt1'

With macOS Ventura, you will also need to install the KDK onto root if you plan to use kmutil
This is because Apple removed on-disk binaries (ref: https://github.com/dortania/OpenCore-Legacy-Patcher/issues/998)
  'sudo ditto /Library/Developer/KDKs/<KDK Version>/System /System/Volumes/Update/mnt1/System'
"""

import os
import pwd
import logging
import plistlib
import subprocess
import threading

from pathlib   import Path
from functools import cache

from .mount import (
    RootVolumeMount,
    APFSSnapshot
)
from .utilities import (
    install_new_file,
    remove_file,
    PatcherSupportPkgMount,
    KernelDebugKitMerge
)

from .. import constants

from ..volume   import generate_copy_arguments

from ..datasets import (
    os_data
)
from ..support import (
    utilities,
    subprocess_wrapper,
    metallib_handler,
    reroute_payloads,
    system_lock,
    t2_wifi_firmware,
)
from .patchsets import (
    HardwarePatchsetDetection,
    HardwarePatchsetSettings,
    HardwarePatchsetValidation,
    PatchType,
    DynamicPatchset
)
from . import (
    sys_patch_helpers,
    kernelcache
)
from .auto_patcher import InstallAutomaticPatchingServices


# ============================
# Module Constants
# ============================

# APFS mount locations
MOUNT_LOCATION_BASE = "/System/Volumes/Update/mnt1"

# System paths
SYSTEM_EXTENSIONS_PATH = "/System/Library/Extensions"
CORE_SERVICES_PATH = "/System/Library/CoreServices"
APP_SUPPORT_PATH = "/Library/Application Support"
SKYLIGHT_PLUGINS_PATH = f"{APP_SUPPORT_PATH}/SkyLightPlugins"

# Wi-Fi/Bluetooth coexistence daemon, see patchsets/hardware/networking/modern_wireless.py
COEXISTENCE_DAEMON_LABEL = "org.oclp.legacycoexd"
COEXISTENCE_DAEMON_PATHS = [
    f"/Library/LaunchDaemons/{COEXISTENCE_DAEMON_LABEL}.plist",
    "/Library/PrivilegedHelperTools/legacycoexd",
]

# Preference paths
CORE_DISPLAY_PREF_PATH = "/Library/Preferences/com.apple.CoreDisplay"

# File names
PATCHSET_FILENAME = constants.ROOT_PATCH_MANIFEST_NAME
# Manifest name of installs from before the rename to BridgePatcher, only removed
LEGACY_PATCHSET_FILENAME = constants.LEGACY_ROOT_PATCH_MANIFEST_NAME
SYSTEM_VERSION_FILENAME = "SystemVersion.plist"

# Preference keys
METAL_ENFORCEMENT_KEYS = ["useMetal", "useIOP"]


class PatchSysVolume:
    """
    Main patching orchestrator for macOS root volume.

    Handles mounting, patching, and snapshotting of the root APFS volume.
    Coordinates between multiple subsystems (kernel cache, KDK, metallib).
    """

    def __init__(self, model: str, global_constants: constants.Constants, hardware_details: list = None) -> None:
        self.model = model
        self.constants: constants.Constants = global_constants
        self.computer = self.constants.computer
        self.root_supports_snapshot = utilities.check_if_root_is_apfs_snapshot()
        self.constants.root_patcher_succeeded = False  # Reset Variable each time we start
        self.constants.needs_to_open_preferences = False
        self.patch_set_dictionary = {}
        self.needs_kmutil_exemptions = False  # For '/Library/Extensions' rebuilds
        self.kdk_path = None
        self.metallib_path = None
        self._metallib_preflight_refresh_attempted = False
        self._installed_auxkc_kexts: list[str] = []
        self._auxkc_rebuilt: bool = False
        self._installed_coexistence_daemon: bool = False
        self.failure_reason: str = ""
        self.restart_unsafe: bool = False
        self.rollback_performed: bool = False
        self.user_already_prompted: bool = False
        self.relocated_kexts: list[str] = []

        # GUI will detect hardware patches before starting PatchSysVolume()
        # However the TUI will not, so allow for data to be passed in manually avoiding multiple calls
        if hardware_details is None:
            hardware_details = HardwarePatchsetDetection(self.constants).device_properties
        self._init_pathing()
        self._sync_hardware_details(hardware_details)

        self.mount_obj = RootVolumeMount(self.constants.detected_os)


    def _sync_hardware_details(self, hardware_details: dict) -> None:
        """Keep KDK/metallib/kmutil mode flags in sync with current patchset detection."""
        self.hardware_details = hardware_details or {}
        kdk_required = bool(self.hardware_details.get(HardwarePatchsetSettings.KERNEL_DEBUG_KIT_REQUIRED, False))
        metallib_required = bool(self.hardware_details.get(HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_REQUIRED, False))
        self.skip_root_kmutil_requirement = (
            not kdk_required
            if self.constants.detected_os >= os_data.os_data.ventura
            else False
        )
        self.requires_kdk_caching = (
            kdk_required
            and self.constants.detected_os >= os_data.os_data.ventura
        )
        self.requires_metallib_caching = (
            metallib_required
            and self.constants.detected_os >= os_data.os_data.sequoia
        )


    def _init_pathing(self) -> None:
        """Initialize mount locations for root volume patching."""
        self.mount_location_data = ""
        if self.root_supports_snapshot:
            self.mount_location = MOUNT_LOCATION_BASE
        else:
            self.mount_location = ""

        self.mount_extensions = f"{self.mount_location}{SYSTEM_EXTENSIONS_PATH}"
        self.mount_application_support = f"{self.mount_location_data}{APP_SUPPORT_PATH}"
        logging.debug(f"Initialized pathing - mount_location: {self.mount_location}, "
                     f"extensions: {self.mount_extensions}")


    def _mount_root_vol(self) -> bool:
        """
        Mount root volume.

        Returns:
            bool: True if mount successful, False otherwise
        """
        logging.debug("Attempting to mount root volume")
        if self.mount_obj.mount() == None:
            return False
        else:
            return True


    def _unmount_root_vol(self) -> None:
        """Unmount root volume gracefully."""
        logging.info("- Unmounting root volume")
        self.mount_obj.unmount(ignore_errors=True)


    def _run_sanity_checks(self) -> bool:
        """
        Run sanity checks before continuing patching.

        Verifies:
        - SystemVersion.plist exists on mounted volume
        - Build version matches expected version
        - No system update is in progress

        Returns:
            bool: True if all checks pass, False otherwise
        """
        logging.info("- Running sanity checks before patching")

        mounted_system_version = Path(f"{self.mount_location}{CORE_SERVICES_PATH}/{SYSTEM_VERSION_FILENAME}")

        if not mounted_system_version.exists():
            logging.error("- Failed to find SystemVersion.plist on mounted root volume")
            return False

        try:
            with open(mounted_system_version, "rb") as plist_file:
                mounted_data = plistlib.load(plist_file)

            if mounted_data.get("ProductBuildVersion") != self.constants.detected_os_build:
                product_version = mounted_data.get("ProductVersion", "unknown")
                product_build = mounted_data.get("ProductBuildVersion", "unknown")
                logging.error(
                    f"- SystemVersion.plist build version mismatch: "
                    f"found {product_version} ({product_build}), "
                    f"expected {self.constants.detected_os_version} ({self.constants.detected_os_build})"
                )
                logging.error("An update is in progress on your machine and patching cannot continue until it is cancelled or finished")
                return False
        except FileNotFoundError:
            logging.error("- SystemVersion.plist file not found")
            logging.exception("Stack Trace:")
            return False
        except plistlib.InvalidFileException as e:
            logging.error(f"- Failed to parse SystemVersion.plist: {e}")
            logging.exception("Stack Trace:")
            return False
        except Exception as e:
            logging.error(f"- Unexpected error reading SystemVersion.plist: {e}")
            logging.exception("Stack Trace:")
            return False

        logging.debug("Sanity checks passed")
        return True


    def _prompt_open_software_update(self) -> bool:
        """
        Ask the user whether Software Update should be opened after failed sanity checks.

        input() cannot be used here: the patcher normally runs from the app bundle,
        where no stdin is attached, so the prompt would raise instead of asking.
        start_patch() additionally runs on a worker thread (see wx_gui/gui_sys_patch_start.py),
        so the dialog has to be marshalled onto the main thread and waited on.

        Returns:
            bool: True if the user asked for Software Update to be opened.
                  False if declined, or when running without a GUI (ex. '--patch' from the CLI).
        """
        try:
            import wx
        except ImportError:
            logging.info("- No GUI available, skipping Software Update prompt")
            return False

        if wx.GetApp() is None:
            logging.info("- No GUI available, skipping Software Update prompt")
            return False

        result   = {}
        finished = threading.Event()

        def _show_dialog() -> None:
            try:
                dialog = wx.MessageDialog(
                    parent=wx.GetApp().GetTopWindow(),
                    message=(
                        "Pending macOS updates or upgrades were detected on this system.\n\n"
                        "It is recommended to install that update/upgrade first, and only then "
                        "run the patcher once again.\n\n"
                        "Would you like to open Software Update now?"
                    ),
                    caption="Cannot Patch: Pending Updates",
                    style=wx.YES_NO | wx.NO_DEFAULT | wx.ICON_WARNING
                )
                result["open_software_update"] = dialog.ShowModal() == wx.ID_YES
                dialog.Destroy()
            except Exception as e:
                logging.error(f"Failed to display pending update dialog: {e}")
                logging.exception("Stack Trace:")
            finally:
                finished.set()

        if wx.IsMainThread():
            _show_dialog()
        else:
            wx.CallAfter(_show_dialog)
            finished.wait()

        return result.get("open_software_update", False)


    def _open_software_update(self) -> None:
        """
        Open the Software Update pane in System Settings/System Preferences.

        The pane identifier changed with Ventura's System Settings rewrite.
        """
        pane = "x-apple.systempreferences:com.apple.preferences.softwareupdate"
        if self.constants.detected_os >= os_data.os_data.ventura:
            pane = "x-apple.systempreferences:com.apple.Software-Update-Settings.extension"

        logging.info("- Launching Software Update...")
        subprocess.run(["/usr/bin/open", pane])


    def _merge_kdk_with_root(self, save_hid_cs: bool = False) -> None:
        """
        Merge Kernel Debug Kit (KDK) with the root volume.

        If no KDK is present, will call kdk_handler to download and install it.

        Parameters:
            save_hid_cs (bool): If True, will save the HID CS file before merging KDK.
                                Required for USB 1.1 downgrades on Ventura and newer.
        """
        try:
            logging.debug(f"Merging KDK with root volume (save_hid_cs={save_hid_cs})")
            self.kdk_path = KernelDebugKitMerge(
                self.constants,
                self.mount_location,
                self.skip_root_kmutil_requirement
            ).merge(save_hid_cs)
        except Exception as e:
            self.failure_reason = f"Failed to merge the Kernel Debug Kit (KDK) with the root volume: {e}"
            logging.error("Merging KDK with root volume failed")
            logging.exception("Stack Trace:")
            # Fatal: merge() only raises when a KDK is actually required (Ventura+
            # with kext patches) and couldn't be merged. Without it the system
            # volume has no kext binaries, so the rebuilt Kernel Collections would
            # miss kexts the Mac needs to boot. Stop before kmutil and the snapshot.
            raise


    def _unpatch_root_vol(self):
        """
        Revert APFS snapshot and clean up any changes made to the root and data volume.
        """
        logging.info("- Starting APFS snapshot revert")
        self.failure_reason = ""
        self.restart_unsafe = False
        self.rollback_performed = False
        self.user_already_prompted = False
        self.relocated_kexts = []

        try:
            if not APFSSnapshot(self.constants.detected_os, self.mount_location).revert_snapshot():
                self.failure_reason = "Failed to revert to the last sealed APFS snapshot (bless failed)."
                logging.error("- Failed to revert APFS snapshot")
                return

            self._clean_skylight_plugins()
            self._clean_coexistence_daemon()
            self._delete_nonmetal_enforcement()
            self._delete_nonmetal_defaults()

            # Determine whether the installed patches were KDK-less before deleting
            # manifests. If a KDK was used, self.mount_location holds the patched
            # BootKC/SysKC rather than the reverted snapshot's stock collections.
            rebuild_auxkc = self.skip_root_kmutil_requirement
            installed_manifest_path = utilities.root_patch_manifest_path()
            if installed_manifest_path is not None:
                try:
                    with installed_manifest_path.open("rb") as f:
                        installed_manifest = plistlib.load(f)
                    if isinstance(installed_manifest, dict) and "Kernel Debug Kit Used" in installed_manifest:
                        kdk_used = installed_manifest.get("Kernel Debug Kit Used")
                        rebuild_auxkc = kdk_used in (None, "", "Not applicable")
                except Exception:
                    pass

            # Clean /Library/Extensions before removing root-patch manifests so
            # clean_auxiliary_kc() can still read the manifest on disk.
            try:
                kc_support = kernelcache.KernelCacheSupport(
                    mount_location_data=self.mount_location_data,
                    detected_os=self.constants.detected_os,
                    skip_root_kmutil_requirement=self.skip_root_kmutil_requirement
                )
                kc_support.clean_auxiliary_kc()
                self._record_relocated_kexts(getattr(kc_support, "relocated_kexts", []))
            except Exception as e:
                self.failure_reason = f"The APFS snapshot was reverted, but cleaning /Library/Extensions failed: {e}"
                self.restart_unsafe = True
                logging.error(f"- Failed to clean auxiliary kernel cache: {e}")
                logging.error("- Do NOT restart your Mac yet: the snapshot was reverted without cleaning /Library/Extensions.")
                logging.exception("Stack Trace:")
                return

            # On KDK-less Ventura+ Macs, BootKC and SysKC were never modified, so the
            # reverted sealed snapshot shares the exact same KC UUIDs. Rebuild AuxKC
            # against the mounted root's untouched BootKC/SysKC so removed patch kexts
            # are not still loaded from AuxiliaryKernelExtensions.kc on the next boot.
            if (
                self.constants.detected_os >= os_data.os_data.ventura
                and rebuild_auxkc
            ):
                logging.info("- Rebuilding Auxiliary Kernel Collection without reverted patch kexts")
                try:
                    rebuilt = kernelcache.RebuildKernelCache(
                        os_version=self.constants.detected_os,
                        mount_location=self.mount_location,
                        auxiliary_cache=False,
                        auxiliary_cache_only=True,
                    ).rebuild()
                except Exception as e:
                    rebuilt = False
                    logging.error(f"- Exception while rebuilding Auxiliary Kernel Collection after revert: {e}")
                    logging.exception("Stack Trace:")
                if not rebuilt:
                    self.failure_reason = "The APFS snapshot was reverted, but rebuilding the Auxiliary Kernel Collection failed."
                    self.restart_unsafe = True
                    logging.error("- Failed to rebuild Auxiliary Kernel Collection after revert. Do NOT restart your Mac yet.")
                    return

            # Clean up any lingering root patch manifests across the mounted root
            # volume (which is '/' on Catalina and older) and Data volume.
            for manifest_path in [
                Path("/Library/Application Support/Dortania/OpenCore-Legacy-Patcher.plist"),
                Path("/Library/Application Support/Dortania/OpenCore-Legacy-Patcher-Lifecycle.plist"),
                Path(f"{self.mount_location}{CORE_SERVICES_PATH}/{PATCHSET_FILENAME}"),
                Path(f"{self.mount_location}{CORE_SERVICES_PATH}/{LEGACY_PATCHSET_FILENAME}"),
            ]:
                if manifest_path.exists():
                    logging.info(f"- Removing manifest: {manifest_path}")
                    try:
                        subprocess_wrapper.run_as_root(["/bin/rm", "-f", str(manifest_path)])
                    except Exception as e:
                        logging.warning(f"- Failed to remove {manifest_path}: {e}")

            self.constants.root_patcher_succeeded = True
            logging.info("- Unpatching complete")
            logging.info("\nPlease reboot the machine for patches to take effect")
        finally:
            self._unmount_root_vol()


    def _rebuild_root_volume(self) -> bool:
        """
        Rebuild the root volume.

        Steps:
        - Rebuilds the Kernel Collection (if kext patches are present)
        - Creates a new APFS Snapshot
        - Unmounts the root volume

        Returns:
            bool: True if successful, False if not
        """

        # Rebuild the kernel cache. This MUST happen before the APFS snapshot so
        # the new .kc files are included in the sealed snapshot that boots.
        # Always run it: without a KDK (skip_root_kmutil_requirement) Ventura+
        # still needs the Auxiliary KC rebuilt for kexts in /Library/Extensions -
        # _rebuild_kernel_cache() switches to an AuxKC-only rebuild in that case.
        # Skipping it sealed a snapshot whose KCs didn't match the patched kexts.
        if not self._rebuild_kernel_cache():
            self.failure_reason = self.failure_reason or "Failed to rebuild the Kernel Cache (kmutil failed)."
            logging.error("- Kernel cache rebuild failed, aborting snapshot")
            return False

        if not self._create_new_apfs_snapshot():
            self.failure_reason = self.failure_reason or "Failed to create the new APFS boot snapshot (bless failed)."
            return False
        try:
            logging.info("Unmounting the root volume")
            self._unmount_root_vol()
        except Exception as e:
            logging.error("Failed to unmount the root volume")
            logging.exception("Stack Trace:")

        logging.info("- Patching complete")
        logging.info("\nPlease reboot the machine for patches to take effect")

        if self.needs_kmutil_exemptions:
            if self.constants.detected_os <= os_data.os_data.monterey:
                logging.info("Note: Apple will require you to open System Preferences -> Security to allow the new kernel extensions to be loaded")
            else:
                logging.info("Note: Apple will require you to open System Settings -> Privacy & Security to allow the new kernel extensions to be loaded")

        self.constants.root_patcher_succeeded = True
        return True


    def _rebuild_kernel_cache(self) -> bool:
        """
        Rebuild the kernel cache.

        Returns:
            bool: True if successful, False otherwise
        """
        logging.debug("Rebuilding kernel cache")

        if self.constants.detected_os >= os_data.os_data.ventura and self.skip_root_kmutil_requirement:
            self._auxkc_rebuilt = True

        try:
            result = kernelcache.RebuildKernelCache(
                os_version=self.constants.detected_os,
                mount_location=self.mount_location,
                auxiliary_cache=self.needs_kmutil_exemptions,
                auxiliary_cache_only=self.skip_root_kmutil_requirement
            ).rebuild()
        except Exception:
            logging.exception("- Exception during kernel cache rebuild")
            return False

        if not result:
            # No active exception here, so log a plain error instead of
            # logging.exception() (which would print a bogus "NoneType: None" trace)
            logging.error("- Kernel cache rebuild failed")
            return False

        if not self.skip_root_kmutil_requirement:
            # Handled separately so a failure here is not misreported as a
            # kernel cache rebuild failure
            try:
                sys_patch_helpers.SysPatchHelpers(self.constants).install_rsr_repair_binary()
            except Exception:
                logging.exception("- Failed to install RSR repair binary")
                return False

        return True


    def _create_new_apfs_snapshot(self) -> bool:
        """
        Create a new APFS snapshot of the root volume.

        Returns:
            bool: True if snapshot was created, False if not
        """
        logging.debug("Creating new APFS snapshot")
        try:
            logging.info("Creating APFS snapshot")
            return APFSSnapshot(self.constants.detected_os, self.mount_location).create_snapshot()
        except Exception as e:
            logging.error(f"- Failed to create APFS snapshot: {e}")
            logging.exception("Stack Trace:")
            return False


    def _clean_skylight_plugins(self) -> None:
        """
        Clean non-Metal's SkylightPlugins folder.

        Ensures old plugins aren't lingering from previous installs.
        """
        try:
            skylight_path = Path(self.mount_application_support) / SKYLIGHT_PLUGINS_PATH.split("/")[-1]

            if skylight_path.exists():
                logging.info("- Found SkylightPlugins folder, removing old plugins")
                subprocess_wrapper.run_as_root_and_verify(
                    ["/bin/rm", "-Rf", str(skylight_path)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT
                )
            # The current non-Metal stack has no SkyLight plugin loader, so the folder is no
            # longer recreated (port of dortania/OpenCore-Legacy-Patcher@bfe8f7c)
        except Exception as e:
            logging.error(f"- Failed to manage SkylightPlugins folder: {e}")
            logging.exception("Stack Trace:")


    def _clean_coexistence_daemon(self) -> bool:
        """
        Unload and remove Modern Wireless' coexistence daemon.

        It's on the Data volume, so reverting the snapshot leaves it running as root.
        """
        if not any(Path(path).exists() or Path(path).is_symlink() for path in COEXISTENCE_DAEMON_PATHS):
            return True

        logging.info("- Found Wi-Fi/Bluetooth coexistence daemon, removing")
        cleaned = True
        try:
            services = InstallAutomaticPatchingServices(self.constants)
            services.unload_launch_daemon(COEXISTENCE_DAEMON_LABEL)
            for path in COEXISTENCE_DAEMON_PATHS:
                if services.remove_root_owned_file(path) is False:
                    logging.error(f"- Failed to remove {path}")
                    cleaned = False
        except Exception as e:
            logging.error(f"- Failed to remove the coexistence daemon: {e}")
            logging.exception("Stack Trace:")
            cleaned = False
        return cleaned


    def _delete_nonmetal_enforcement(self) -> None:
        """
        Remove defaults related to forced OpenGL rendering.

        Primarily for development purposes and cleanup.
        """
        for arg in METAL_ENFORCEMENT_KEYS:
            try:
                result = subprocess.run(
                    ["/usr/bin/defaults", "read", CORE_DISPLAY_PREF_PATH, arg],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=10
                ).stdout.decode("utf-8").strip()

                if result in ["0", "false", "1", "true"]:
                    logging.info(f"- Removing non-Metal Enforcement Preference: {arg}")
                    subprocess_wrapper.run_as_root(["/usr/bin/defaults", "delete", CORE_DISPLAY_PREF_PATH, arg])
            except subprocess.TimeoutExpired:
                logging.warning(f"- Timeout reading preference {arg}")
            except Exception as e:
                logging.debug(f"- Could not read preference {arg}: {e}")


    def _delete_nonmetal_defaults(self) -> None:
        """
        Remove preferences of the old Moraea non-Metal stack (SkyLight plugins, beta menu bar,
        blur, keyboard backlight hack, etc.). The current non-Metal stack doesn't use them, and
        leftovers from earlier patches shouldn't influence it.

        Port of dortania/OpenCore-Legacy-Patcher@a898811 (_delete_nonmetal_defaults).
        """
        skylight_defaults = [
            "Moraea_DarkMenuBar",
            "Moraea_BlurBeta",
            "Moraea.EnableSpinHack",
            "Amy.MenuBar2Beta",
            "Moraea_RimBetaDisabled",
            "Moraea_ColorWidgetDisabled",
            "Moraea_BacklightHack",
        ]
        system_domain = "/Library/Preferences/.GlobalPreferences.plist"
        domains = {
            system_domain: skylight_defaults + [
                "ShowDate",
                "InternalDebugUseGPUProcessForCanvasRenderingEnabled",
                "WebKitExperimentalUseGPUProcessForCanvasRenderingEnabled",
                "WebKitPreferences.acceleratedDrawingEnabled",
                "NSEnableAppKitMenus",
                "NSZoomButtonShowMenu",
            ],
            "-globalDomain": skylight_defaults,
        }
        # '-globalDomain' resolves to the user running this process. When the patcher
        # runs elevated (ie. 'sudo ... --patch_sys_vol'), that is root, and the logged-in
        # user's Moraea preferences survive (#539). So run those commands as the console
        # user whenever that user differs from the current one.
        user_prefix = self._console_user_command_prefix()

        for domain, keys in domains.items():
            prefix = user_prefix if domain == "-globalDomain" else []
            for key in keys:
                try:
                    result = subprocess.run(prefix + ["/usr/bin/defaults", "read", domain, key], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
                    if result.returncode != 0:
                        continue
                    logging.info(f"- Removing non-Metal Preference: {key}")
                    command = ["/usr/bin/defaults", "delete", domain, key]
                    if domain == system_domain:
                        subprocess_wrapper.run_as_root(command)
                    else:
                        subprocess.run(prefix + command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
                except subprocess.TimeoutExpired:
                    logging.warning(f"- Timeout handling preference {key}")
                except Exception as e:
                    logging.debug(f"- Could not remove preference {key}: {e}")


    def _console_user_command_prefix(self) -> list:
        """
        Command prefix running a command as the logged-in (console) user

        Returns an empty list when the current process already is that user, or when
        it cannot switch to them (not root, nobody logged in).
        """
        try:
            console_uid = os.stat("/dev/console").st_uid
        except OSError:
            return []

        if console_uid == 0 or console_uid == os.geteuid():
            return []

        if os.geteuid() != 0:
            logging.debug("- Not running as root, cannot clean the console user's preferences")
            return []

        try:
            console_user = pwd.getpwuid(console_uid).pw_name
        except KeyError:
            return []

        return ["/bin/launchctl", "asuser", str(console_uid), "/usr/bin/sudo", "-u", console_user]


    def _write_patchset(self, patchset: dict) -> None:
        """
        Write patchset information to root volume.

        Stores metadata about applied patches for system recovery.

        Parameters:
            patchset (dict): Patchset information (generated by HardwarePatchsetDetection)
        """
        destination_path = f"{self.mount_location}{CORE_SERVICES_PATH}"
        destination_path_file = f"{destination_path}/{PATCHSET_FILENAME}"

        try:
            if sys_patch_helpers.SysPatchHelpers(self.constants).generate_patchset_plist(
                patchset, PATCHSET_FILENAME, self.kdk_path, self.metallib_path
            ):
                logging.info("- Writing patchset information to Root Volume")
                # A manifest under the legacy name would otherwise be left next to
                # the new one, describing patches that are no longer what is installed
                for existing in (destination_path_file, f"{destination_path}/{LEGACY_PATCHSET_FILENAME}"):
                    if Path(existing).exists() or Path(existing).is_symlink():
                        subprocess_wrapper.run_as_root_and_verify(
                            ["/bin/rm", existing],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT
                        )
                subprocess_wrapper.run_as_root_and_verify(
                    generate_copy_arguments(f"{self.constants.payload_path}/{PATCHSET_FILENAME}", destination_path),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT
                )
        except Exception as e:
            self.failure_reason = f"Failed to write the root patch manifest to the system volume: {e}"
            logging.error(f"- Failed to write patchset: {e}")
            logging.exception("Stack Trace:")
            raise


    def _rollback_data_volume_changes(self) -> bool:
        """
        Undo live Data-volume changes written during a failed root patch run.

        On KDK-less Ventura+ Macs, root-patch kexts are copied to /Library/Extensions
        and compiled into AuxiliaryKernelExtensions.kc before the APFS root snapshot
        is sealed. If kernel-cache finalization or snapshot creation fails, leaving
        those kexts in /Library/Extensions or AuxKC causes the next boot to load them
        against the unchanged (unpatched) root snapshot.

        Returns:
            bool: True if all needed rollback steps succeeded (or none were needed),
                  False if any cleanup or AuxKC restoration step failed.
        """
        rollback_ok = True
        performed = False

        if self._installed_auxkc_kexts:
            logging.info("- Rolling back Data-volume kext changes after failed root patch")
            for kext_name in self._installed_auxkc_kexts:
                kext_path = Path(f"{self.mount_location_data}/Library/Extensions/{kext_name}")
                if kext_path.exists() or kext_path.is_symlink():
                    performed = True
                    logging.info(f"  - Removing {kext_name} from {kext_path.parent}")
                    try:
                        result = subprocess_wrapper.run_as_root(
                            ["/bin/rm", "-Rf", str(kext_path)],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT,
                        )
                        if result.returncode != 0:
                            logging.error(f"  - Failed to remove {kext_path} (exit {result.returncode})")
                            subprocess_wrapper.log(result)
                            rollback_ok = False
                    except Exception as e:
                        logging.error(f"  - Failed to remove {kext_path}: {e}")
                        rollback_ok = False

        if (
            self._auxkc_rebuilt
            and self.constants.detected_os >= os_data.os_data.ventura
            and self.skip_root_kmutil_requirement
        ):
            performed = True
            logging.info("- Rebuilding Auxiliary Kernel Collection against the unchanged system volume")
            try:
                if not kernelcache.RebuildKernelCache(
                    os_version=self.constants.detected_os,
                    mount_location=self.mount_location,
                    auxiliary_cache=False,
                    auxiliary_cache_only=True,
                ).rebuild():
                    logging.error("- Failed to restore Auxiliary Kernel Collection during rollback")
                    rollback_ok = False
            except Exception as e:
                logging.error(f"- Exception while restoring Auxiliary Kernel Collection: {e}")
                logging.exception("Stack Trace:")
                rollback_ok = False

        if self._installed_coexistence_daemon:
            performed = True
            if self._clean_coexistence_daemon() is False:
                rollback_ok = False

        self.rollback_performed = performed
        return rollback_ok


    def _patch_root_vol(self):
        """
        Main patching orchestrator.

        Executes patches and triggers kernel cache rebuild.
        """
        logging.info(f"- Running patches for {self.model}")
        self._installed_auxkc_kexts = []
        self._auxkc_rebuilt = False
        self._installed_coexistence_daemon = False
        self.failure_reason = ""
        self.restart_unsafe = False
        self.rollback_performed = False
        self.user_already_prompted = False
        try:
            patches = self.patch_set_dictionary if self.patch_set_dictionary else HardwarePatchsetDetection(self.constants).patches
            self._execute_patchset(patches)

            if self.constants.wxpython_variant and self.constants.detected_os >= os_data.os_data.big_sur:
                needs_daemon = self.requires_kdk_caching or self.requires_metallib_caching
                InstallAutomaticPatchingServices(self.constants).install_auto_patcher_launch_agent(
                    kdk_caching_needed=needs_daemon
                )

            if not self._rebuild_root_volume():
                # Kernel cache rebuild or snapshot creation failed: nothing new was sealed,
                # so roll back any live Data-volume changes before unmounting.
                logging.error("- Root patching aborted, no new snapshot was created. Your current system snapshot is unchanged.")
                if not self._rollback_data_volume_changes():
                    self.restart_unsafe = True
                    logging.error("- Rollback of live Data-volume changes did not finish cleanly. Do NOT restart your Mac yet.")
                self._unmount_root_vol()
                return
        except Exception as e:
            if not self.failure_reason:
                detail = str(e).strip()
                self.failure_reason = detail if detail else f"Unexpected error during patching ({type(e).__name__})."
            logging.error("We have a problem to execute patches and rebuild the Kernel Cache.")
            logging.exception("Stack Trace:")
            # Stop here: no kernel collection rebuild and no new APFS snapshot, so the
            # currently booted snapshot stays the boot target and root_patcher_succeeded
            # stays False (no "finished successfully" prompt). Roll back any live
            # Data-volume kext/AuxKC changes written before the failure.
            logging.error("- Root patching aborted, no new snapshot was created. Your current system snapshot is unchanged.")
            if not self._rollback_data_volume_changes():
                self.restart_unsafe = True
                logging.error("- Rollback of live Data-volume changes did not finish cleanly. Do NOT restart your Mac yet.")
            try:
                self._unmount_root_vol()
            except Exception:
                logging.error("- Failed to unmount the root volume")
                logging.exception("Stack Trace:")
            return


    def _get_destination_path(self, method_type: PatchType, patch_directory: str) -> str:
        """
        Resolve destination path based on patch method type.

        Parameters:
            method_type: Type of patch installation method
            patch_directory: Target directory within the volume

        Returns:
            str: Full destination path
        """
        if method_type in [PatchType.OVERWRITE_SYSTEM_VOLUME, PatchType.MERGE_SYSTEM_VOLUME, PatchType.REMOVE_SYSTEM_VOLUME]:
            return str(self.mount_location) + patch_directory
        return str(self.mount_location_data) + patch_directory


    def _handle_patch_removal(self, required_patches: dict, patch: str, kc_support_obj) -> None:
        """
        Handle removal of files as specified in the patchset.

        Parameters:
            required_patches: Full patchset dictionary
            patch: Current patch name being processed
            kc_support_obj: Kernel cache support object
        """
        for method_remove in [PatchType.REMOVE_SYSTEM_VOLUME, PatchType.REMOVE_DATA_VOLUME]:
            try:
                if method_remove not in required_patches[patch]:
                    continue
            except Exception as e:
                 logging.error("We have issues to handle patch removal, so we couldn't remove the patch.")
                 logging.exception("Stack Trace:")
                 return

            for remove_patch_directory in required_patches[patch][method_remove]:
                logging.info("- Remove Files at: " + remove_patch_directory)
                destination_folder_path = self._get_destination_path(method_remove, remove_patch_directory)

                for remove_patch_file in required_patches[patch][method_remove][remove_patch_directory]:
                    logging.debug(f"Removing file: {remove_patch_file} from {destination_folder_path}")
                    remove_file(destination_folder_path, remove_patch_file)


    def _handle_patch_installation(self, required_patches: dict, patch: str, source_files_path: str, kc_support_obj) -> None:
        """
        Handle installation of files as specified in the patchset.

        Parameters:
            required_patches: Full patchset dictionary
            patch: Current patch name being processed
            source_files_path: Path to source binary files
            kc_support_obj: Kernel cache support object
        """
        for method_install in [
            PatchType.OVERWRITE_SYSTEM_VOLUME,
            PatchType.OVERWRITE_DATA_VOLUME,
            PatchType.MERGE_SYSTEM_VOLUME,
            PatchType.MERGE_DATA_VOLUME
        ]:
            if method_install not in required_patches[patch]:
                continue

            for install_patch_directory in list(required_patches[patch][method_install]):
                logging.info(f"- Handling Installs in: {install_patch_directory}")

                for install_file in list(required_patches[patch][method_install][install_patch_directory]):
                    source_folder_path = required_patches[patch][method_install][install_patch_directory][install_file] + install_patch_directory

                    # Check whether to source from root
                    if not required_patches[patch][method_install][install_patch_directory][install_file].startswith("/"):
                        source_folder_path = source_files_path + "/" + source_folder_path

                    destination_folder_path = self._get_destination_path(method_install, install_patch_directory)

                    # Handle special cases for data volume extensions
                    if method_install in [PatchType.OVERWRITE_DATA_VOLUME, PatchType.MERGE_DATA_VOLUME]:
                        if install_patch_directory == "/Library/Extensions":
                            self.needs_kmutil_exemptions = True
                            if kc_support_obj.check_kexts_needs_authentication(install_file):
                                self.constants.needs_to_open_preferences = True

                    # Add auxiliary kernel cache support if needed
                    updated_destination_folder_path = kc_support_obj.add_auxkc_support(
                        install_file,
                        source_folder_path,
                        install_patch_directory,
                        destination_folder_path
                    )

                    if updated_destination_folder_path != destination_folder_path:
                        if kc_support_obj.check_kexts_needs_authentication(install_file):
                            self.constants.needs_to_open_preferences = True

                        # Update required_patches to reflect the new destination folder path
                        if updated_destination_folder_path not in required_patches[patch][method_install]:
                            required_patches[patch][method_install].update({updated_destination_folder_path: {}})
                        required_patches[patch][method_install][updated_destination_folder_path].update({
                            install_file: required_patches[patch][method_install][install_patch_directory][install_file]
                        })
                        required_patches[patch][method_install][install_patch_directory].pop(install_file)

                        destination_folder_path = updated_destination_folder_path

                    if (
                        install_file.endswith(".kext")
                        and destination_folder_path == f"{self.mount_location_data}/Library/Extensions"
                        and install_file not in self._installed_auxkc_kexts
                    ):
                        self._installed_auxkc_kexts.append(install_file)

                    if (
                        method_install in [PatchType.OVERWRITE_DATA_VOLUME, PatchType.MERGE_DATA_VOLUME]
                        and f"{install_patch_directory}/{install_file}" in COEXISTENCE_DAEMON_PATHS
                        and not Path(destination_folder_path, install_file).exists()
                    ):
                        self._installed_coexistence_daemon = True

                    logging.debug(f"Installing file: {install_file} to {destination_folder_path}")
                    install_new_file(source_folder_path, destination_folder_path, install_file, method_install)


    def _execute_patchset(self, required_patches: dict):
        """
        Execute provided patchset.
        Orchestrates file removal, installation, and post-install scripts.
        Parameters:
            required_patches (dict): Patchset to execute (generated by HardwarePatchsetDetection)
        """
        kc_support_obj = kernelcache.KernelCacheSupport(
            mount_location_data=self.mount_location_data,
            detected_os=self.constants.detected_os,
            skip_root_kmutil_requirement=self.skip_root_kmutil_requirement
        )

        source_files_path = str(self.constants.payload_local_binaries_root_path)
        required_patches = self._preflight_checks(required_patches, source_files_path)

        for patch in required_patches:
            logging.info("- Installing Patchset: " + patch)

            # Handle file removals
            self._handle_patch_removal(required_patches, patch, kc_support_obj)

            # Handle file installations
            self._handle_patch_installation(required_patches, patch, source_files_path, kc_support_obj)

            # Handle post-install scripts
            if PatchType.EXECUTE in required_patches[patch]:
                for process in required_patches[patch][PatchType.EXECUTE]:
                    # Some processes need sudo, however we cannot directly call sudo in some scenarios
                    # Instead, call elevated function if string's boolean is True
                    if required_patches[patch][PatchType.EXECUTE][process]:
                        logging.info(f"- Running Process as Root:\n{process}")
                        try:
                            subprocess_wrapper.run_as_root_and_verify(
                                process.split(" "),
                                stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT
                            )
                        except Exception as e:
                            logging.error(f"- Failed to execute root process: {e}")
                            logging.exception("Stack Trace:")
                    else:
                        logging.info(f"- Running Process:\n{process}")
                        try:
                            subprocess_wrapper.run_and_verify(
                                process.split(" "),
                                stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT
                            )
                        except Exception as e:
                            logging.error(f"- Failed to execute process: {e}")
                            logging.exception("Stack Trace:")

        # Handle GPU-specific patches
        if "AVX2" not in self.constants.computer.cpu.leafs:
            drivers = {
                name
                for patch in required_patches.values()
                for name in patch.get(PatchType.OVERWRITE_SYSTEM_VOLUME, {}).get("/System/Library/Extensions", {})
            }
            try:
                sys_patch_helpers.SysPatchHelpers(self.constants).clear_amd_shader_caches(drivers)
            except Exception as e:
                logging.error(f"- Failed to clear AMD shader caches: {e}")
                logging.exception("Stack Trace:")

        # AppleHDA Tahoe: patch binary on system volume and re-sign after installation.
        # Fatal: AppleHDA.kext is already installed at this point, so continuing would
        # rebuild the kernel collections and seal a snapshot with a kext that cannot
        # link (or has an invalid signature), and report success with no audio.
        # Applies to Legacy Realtek / Legacy Non-GOP on Tahoe as well: 10.11.6 and
        # 10.13.6 AppleHDAController.kext also reference _ml_cpu_int_event_time.
        if self.constants.detected_os >= os_data.os_data.tahoe and any(
            x in required_patches for x in ["Modern Audio", "Legacy Realtek", "Legacy Non-GOP"]
        ):
            try:
                sys_patch_helpers.SysPatchHelpers(self.constants).tahoe_applehda_patch(self.mount_location)
            except Exception as e:
                logging.error(f"- Failed to apply AppleHDA Tahoe patch: {e}")
                logging.exception("Stack Trace:")
                raise

        self._write_patchset(required_patches)


    def _resolve_metallib_support_pkg(self, _post_install_retry: bool = False, force_refresh: bool = False) -> str:
        """
        Resolve MetalLibSupportPkg.

        Downloads and installs if necessary.

        Returns:
            str: Path to resolved metallib support package

        Raises:
            Exception: If resolution fails
        """
        metallib_obj = metallib_handler.MetalLibraryObject(
            self.constants,
            self.constants.detected_os_build,
            self.constants.detected_os_version,
            ignore_installed=force_refresh
        )

        if not metallib_obj.success:
            logging.error(f"Failed to find MetalLibSupportPkg: {metallib_obj.error_msg}")
            raise Exception(f"Failed to find MetalLibSupportPkg: {metallib_obj.error_msg}")

        metallib_download_obj = metallib_obj.retrieve_download()
        if not metallib_download_obj:
            # Already downloaded, return path
            logging.info(f"Using MetalLibSupportPkg: {metallib_obj.metallib_installed_path}")
            self.metallib_path = metallib_obj.metallib_installed_path
            return str(metallib_obj.metallib_installed_path)

        if _post_install_retry:
            # We already downloaded and installed MetalLibSupportPkg once during this
            # resolution attempt, but it's still not detected on disk afterwards.
            # Recursing again here would silently re-download and re-install the
            # ~100MB package forever (this is what caused the "metallib download
            # gets stuck in an endless loop" reports), so bail out with a clear
            # error instead of looping.
            logging.error("MetalLibSupportPkg was installed but could not be verified on disk afterwards")
            raise Exception(
                "MetalLibSupportPkg installer reported success, but the package still isn't "
                "detected on disk afterwards. This points to a permissions or installer issue "
                "rather than a network problem - please check Console.app for installer errors "
                "and file a bug report."
            )

        metallib_download_obj.download(spawn_thread=False)
        if not metallib_download_obj.download_complete:
            logging.error(f"Could not download MetalLibSupportPkg: {metallib_download_obj.error_msg}")
            raise Exception(f"Could not download MetalLibSupportPkg: {metallib_download_obj.error_msg}")

        if not metallib_obj.install_metallib():
            logging.error("Failed to install MetalLibSupportPkg")
            raise Exception("Failed to install MetalLibSupportPkg")

        # After install, verify it's now present - but only retry once, otherwise a
        # persistent detection mismatch turns into an infinite re-download loop.
        return self._resolve_metallib_support_pkg(_post_install_retry=True)


    @cache
    def _resolve_dynamic_patchset(self, variant: DynamicPatchset) -> str:
        """
        Resolve dynamic patchset to a path.

        Caches results to avoid repeated downloads/installations.

        Parameters:
            variant: Dynamic patchset variant to resolve

        Returns:
            str: Path to resolved patchset

        Raises:
            Exception: If variant is unknown
        """
        logging.debug(f"Resolving dynamic patchset: {variant}")
        # behebt eine Sicherheitslücke, die erlaubt Angreifern, das App zum Absturz bringen beim unerwartetes Fehler oder davon auszunutzen, belibiges Code auszuführen
        # Errors are raised (not sys.exit()) so they reach _patch_root_vol(), which unmounts the
        # root volume and reports the failure to the GUI. sys.exit() on the patcher's worker thread
        # only killed that thread silently and left the root volume mounted.
        try:
            logging.info("Resolving dynamic patchset")
            if variant == DynamicPatchset.MetallibSupportPkg:
                return self._resolve_metallib_support_pkg()
            raise Exception(f"Unknown Dynamic Patchset: {variant}")
        except Exception:
            logging.error("Couldn't resolve patchset due to unexpected error:")
            logging.exception("Stack Trace:")
            logging.info("Please try again later.")
            raise


    def _preflight_checks(self, required_patches: dict, source_files_path: Path) -> dict:
        """
        Run preflight checks before patching.

        Validates:
        - All required files exist
        - Dynamic patchsets are resolved
        - Legacy plugin cleanup
        - Kernel cache cleanup
        - Hardware-specific setup (SNB, KDK)

        Parameters:
            required_patches (dict): Patchset dictionary (from HardwarePatchsetDetection)
            source_files_path (Path): Path to the source files (PatcherSupportPkg)

        Returns:
            dict: Updated patchset dictionary

        Raises:
            Exception: If critical preflight check fails
        """
        logging.info("- Running Preflight Checks before patching")

        # Validate all required files exist
        for patch in required_patches:
            for method_type in [
                PatchType.OVERWRITE_SYSTEM_VOLUME,
                PatchType.OVERWRITE_DATA_VOLUME,
                PatchType.MERGE_SYSTEM_VOLUME,
                PatchType.MERGE_DATA_VOLUME
            ]:
                if method_type not in required_patches[patch]:
                    continue

                for install_patch_directory in list(required_patches[patch][method_type]):
                    for install_file in list(required_patches[patch][method_type][install_patch_directory]):
                        is_dynamic_patchset = False
                        try:
                            # Resolve dynamic patchsets
                            if required_patches[patch][method_type][install_patch_directory][install_file] in DynamicPatchset:
                                is_dynamic_patchset = True
                                required_patches[patch][method_type][install_patch_directory][install_file] = self._resolve_dynamic_patchset(
                                    required_patches[patch][method_type][install_patch_directory][install_file]
                                )
                        except TypeError:
                            pass
                        # behebt auch eine Sicherheitslücke, die erlaubt Angreifern, falls dies nicht ein erwartetes Fehler ist, beliebiges Code auszuführen
                        except Exception as e:
                            logging.error("We couldn't resolve the dynamic patchset and install Metallibs due to the following error:")
                            logging.exception("Stack Trace:")
                            logging.info("Please try again later.")
                            logging.info("Try reporting this issue to the BridgePatcher repository and check for updates.")
                            raise

                        source_file = (
                            required_patches[patch][method_type][install_patch_directory][install_file]
                            + install_patch_directory
                            + "/"
                            + install_file
                        )

                        # Check whether to source from root
                        if not required_patches[patch][method_type][install_patch_directory][install_file].startswith("/"):
                            source_file = source_files_path + "/" + source_file

                        if not Path(source_file).exists():
                            # _local_metallib_installed() only matches an already-installed
                            # MetallibSupportPkg folder by macOS build name, never by verifying
                            # every file inside it is actually present. If an earlier run left
                            # behind a package that's missing files this patchset needs (e.g.
                            # upstream shipped an incomplete release for this build and later
                            # fixed it), every future preflight attempt would keep failing on the
                            # same stale "already installed" cache forever. Force one fresh
                            # re-download/install before giving up.
                            if (
                                self.metallib_path
                                and source_file.startswith(str(self.metallib_path))
                                and not self._metallib_preflight_refresh_attempted
                            ):
                                self._metallib_preflight_refresh_attempted = True
                                logging.warning(f"- {source_file} missing from cached MetallibSupportPkg, forcing a fresh download")
                                try:
                                    refreshed_path = self._resolve_metallib_support_pkg(force_refresh=True)
                                    self._resolve_dynamic_patchset.cache_clear()
                                    required_patches[patch][method_type][install_patch_directory][install_file] = refreshed_path
                                    source_file = refreshed_path + install_patch_directory + "/" + install_file
                                # behebt eine Sicherheitslücke, indem das Fehler ausgedrückt wurde, aber das Prozess nicht richtig beendete und dass das Fehler nicht besonders verständlich war. Angreifern können davon ausnutzen ohne der Ahnung des Nutzers auszuführen, ohne überhaupt das zu loggen, um schädliches Code ungemerkt zu ausführen. Und auch, Angreifern können davon ausnutzen, um ClickFix-Angriffe zu starten.
                                except Exception as e:
                                    logging.error(f"- Failed to force-refresh MetallibSupportPkg: {e}")
                                    logging.exception("Stack Trace:")
                                    logging.info("Try reporting this issue to the BridgePatcher repository and check for updates.")
                                    raise

                            if not Path(source_file).exists():
                                if is_dynamic_patchset:
                                    # Even after a fresh MetallibSupportPkg pull, this specific file is
                                    # still missing. MetallibSupportPkg packages are generated per exact
                                    # macOS build by a third-party service and aren't guaranteed to
                                    # contain every single metallib for every build/Mac combination (see
                                    # reports of e.g. missing VisionKitInternal.framework/.../default.metallib
                                    # on multiple different builds, even after updating macOS). Treat a
                                    # missing file sourced from it as non-fatal: skip installing just this
                                    # one file instead of aborting root patching entirely, since these are
                                    # supplemental shader libraries, not files every patch set depends on
                                    # to function.
                                    logging.warning(f"- MetallibSupportPkg is missing {install_patch_directory}/{install_file} for this build, skipping")
                                    del required_patches[patch][method_type][install_patch_directory][install_file]
                                    continue
                                else:
                                    logging.error(f"Failed to find {source_file}")
                                    raise Exception(f"Failed to find {source_file}")

                        logging.debug(f"Verified file exists: {source_file}")

        # Make sure old SkyLight plugins aren't being used
        self._clean_skylight_plugins()

        # Make sure non-Metal Enforcement preferences are not present
        self._delete_nonmetal_enforcement()
        self._delete_nonmetal_defaults()

        # Make sure we clean old kexts in /L*/E* that are not in the patchset
        try:
            kc_support = kernelcache.KernelCacheSupport(
                mount_location_data=self.mount_location_data,
                detected_os=self.constants.detected_os,
                skip_root_kmutil_requirement=self.skip_root_kmutil_requirement
            )
            kc_support.clean_auxiliary_kc()
            self._record_relocated_kexts(getattr(kc_support, "relocated_kexts", []))
        except Exception as e:
            logging.error(f"- Failed to clean auxiliary kernel cache during preflight: {e}")
            logging.exception("Stack Trace:")
            raise

        # Make sure SNB kexts are compatible with the host
        if "Intel Sandy Bridge" in required_patches:
            try:
                sys_patch_helpers.SysPatchHelpers(self.constants).snb_board_id_patch(source_files_path)
            except Exception as e:
                logging.error(f"- Failed to patch Sandy Bridge board ID: {e}")
                logging.exception("Stack Trace:")
                raise


        # Ensure KDK is properly installed
        try:
            self._merge_kdk_with_root(
                save_hid_cs="Legacy USB 1.1" in required_patches
            )
        except Exception as e:
            logging.error(f"- Failed to merge KDK with root: {e}")
            logging.exception("Stack Trace:")
            raise

        logging.info("- Finished Preflight, starting patching")

        return required_patches


    def _record_relocated_kexts(self, relocated: object) -> None:
        """Record any kexts relocated out of /Library/Extensions and emit a clear summary warning."""
        if not isinstance(relocated, (list, tuple)):
            return
        if not hasattr(self, "relocated_kexts") or not isinstance(self.relocated_kexts, list):
            self.relocated_kexts = []
        added: list[str] = []
        for kext in relocated:
            if isinstance(kext, str) and kext not in self.relocated_kexts:
                self.relocated_kexts.append(kext)
                added.append(kext)
        if added:
            relocation_dir = f"{self.mount_location_data}/Library/Relocated Extensions"
            logging.warning(
                f"- Moved {len(added)} incompatible kext(s) from /Library/Extensions "
                f"to {relocation_dir}: {', '.join(added)}"
            )
            logging.warning(
                "- If an app depends on any of these kexts, move it back to /Library/Extensions and restart."
            )


    def start_patch(self):
        """
        Entry point for the patching process, see '_start_patch()'

        Only one process changes the system at a time (support/system_lock.py): the
        GUI, the command line, the automatic root patch update and its boot daemon
        all come through here.
        """
        self.failure_reason = ""
        self.restart_unsafe = False
        self.rollback_performed = False
        self.user_already_prompted = False
        self.relocated_kexts = []
        with system_lock.hold("Root patching") as locked:
            if not locked:
                self.failure_reason = "Another BridgePatcher operation is already modifying the system. Wait for it to finish and try again."
                return
            self._start_patch()


    def _start_patch(self):
        """
        Entry point for the patching process.

        Main orchestrator that:
        1. Determines required patches
        2. Validates patch feasibility
        3. Mounts root volume
        4. Runs sanity checks
        5. Executes patching
        """
        logging.info("- Starting Patch Process")
        logging.info(f"- Determining Required Patch set for Darwin {self.constants.detected_os}")
        self.failure_reason = ""
        self.restart_unsafe = False
        self.rollback_performed = False
        self.user_already_prompted = False
        self.relocated_kexts = []

        patchset_obj = HardwarePatchsetDetection(self.constants)
        self._sync_hardware_details(patchset_obj.device_properties)
        if patchset_obj.device_properties.get(HardwarePatchsetValidation.T2_SSV_PROTECTED) is True:
            self.failure_reason = "Root patching is disabled on Apple T2 Macs to keep the Signed System Volume sealed."
            logging.error("- Root patching is disabled on Apple T2 Macs to keep the Signed System Volume sealed.")
            if t2_wifi_firmware.get_verified_host_wifi_spec(self.constants.computer) is not None:
                logging.info("- Use Stage T2 Wi-Fi Firmware (--stage_t2_wifi_firmware) for SSV-safe Wi-Fi on this Mac.")
            return
        self.patch_set_dictionary = patchset_obj.patches
        if not self.patch_set_dictionary:
            self.failure_reason = "No root patches are required for this Mac."
            logging.info("- No Root Patches required for your machine!")
            return

        logging.info("- Verifying whether Root Patching possible")
        if not patchset_obj.can_patch:
            reasons = [
                key.replace("Validation: ", "")
                for key, value in patchset_obj.device_properties.items()
                if key.startswith("Validation:")
                and value is True
                and key not in (
                    HardwarePatchsetValidation.PATCHING_NOT_POSSIBLE,
                    HardwarePatchsetValidation.UNPATCHING_NOT_POSSIBLE,
                )
            ]
            self.failure_reason = "; ".join(reasons) if reasons else "Root patching validation failed."
            logging.error("- Cannot continue with patching!!!")
            patchset_obj.detailed_errors()
            return

        logging.info("- Patcher is capable of patching")
        if not reroute_payloads.payloads_ready(self.constants):
            self.failure_reason = "Failed to mount BridgePatcher's internal payloads."
            logging.error("- Internal payloads failed to mount, cannot continue with patching!!!")
            return
        if not PatcherSupportPkgMount(self.constants).mount():
            self.failure_reason = "Failed to mount PatcherSupportPkg (Universal-Binaries.dmg)."
            logging.error("- Critical resources missing, cannot continue with patching!!!")
            return

        if not self._mount_root_vol():
            self.failure_reason = "Failed to mount the macOS root volume. Check SIP and AMFI settings."
            logging.error("- Failed to mount root volume, cannot continue with patching!!!")
            return

        if not self._run_sanity_checks():
            self._unmount_root_vol()
            self.failure_reason = "A pending macOS update or upgrade was detected on the root volume. Finish or cancel that update before patching."
            logging.error("- Failed sanity checks: Pending updates/upgrades detected.")
            logging.info("It is recommended to install that update/upgrade and only then run the patcher once again.")

            # Offer the user a choice. Never sys.exit() here: start_patch() runs on a worker
            # thread, so exiting would surface as an unrelated "internal error" in the GUI
            # instead of returning control to the menu.
            if self.constants.gui_mode:
                self.user_already_prompted = True
            if self._prompt_open_software_update():
                self._open_software_update()
            else:
                logging.info("- User declined to open Software Update.")

            logging.info("- Exiting the Install drivers and patches menu.")
            return
        try:
            logging.info("Patching the root volume")
            self._patch_root_vol()
        except Exception as e:
            # No automatic start_unpatch() here: a failed patch run never creates a new
            # snapshot, so there is nothing to undo. Unpatching would revert to Apple's
            # last sealed snapshot and also discard earlier, working root patches.
            if not self.failure_reason:
                detail = str(e).strip()
                self.failure_reason = detail if detail else f"Unexpected error during patching ({type(e).__name__})."
            logging.error("Failed to root patch the volume")
            logging.exception("Stack Trace:")
            logging.error("- No new snapshot was created. Your current system snapshot is unchanged.")
            try:
                self._unmount_root_vol()
            except Exception:
                logging.exception("- Failed to unmount the root volume")


    def start_unpatch(self) -> None:
        """
        Entry point for unpatching the root volume, see '_start_unpatch()'

        Takes the same lock as 'start_patch()'
        """
        self.failure_reason = ""
        self.restart_unsafe = False
        self.rollback_performed = False
        self.user_already_prompted = False
        self.relocated_kexts = []
        with system_lock.hold("Reverting root patches") as locked:
            if not locked:
                self.failure_reason = "Another BridgePatcher operation is already modifying the system. Wait for it to finish and try again."
                return
            self._start_unpatch()


    def _start_unpatch(self) -> None:
        """
        Entry point for unpatching the root volume.

        Reverts APFS snapshot to undo patches.
        """
        logging.info("- Starting Unpatch Process")
        self.failure_reason = ""
        self.restart_unsafe = False
        self.rollback_performed = False
        self.user_already_prompted = False
        self.relocated_kexts = []
        patchset_obj = HardwarePatchsetDetection(self.constants)
        self._sync_hardware_details(patchset_obj.device_properties)

        if not patchset_obj.can_unpatch:
            self.failure_reason = "Cannot revert root patches while System Integrity Protection (SIP) is enabled."
            logging.error("- Cannot continue with unpatching!!!")
            logging.error("If you continue to encounter this error, consider to start an upgrade in place to fix this error, no data will be lost.")
            patchset_obj.detailed_errors()
            return

        if not self._mount_root_vol():
            self.failure_reason = "Failed to mount the macOS root volume. Check SIP and AMFI settings."
            logging.error("- Failed to mount root volume, cannot continue with unpatching!!!")
            logging.info("This error may appear due to misconfiguration of Apple Mobile File Integrity (AMFI) or/and System Integrity Protection (SIP).")
            logging.info("To check whether that's the issue or not, do the following:")
            logging.info("1. Open Terminal")
            logging.info("2. Type sudo diskutil mount /dev/disk0s1 - this will mount the EFI partition")
            logging.info("3. Go to EFI > OC and find the config.plist")
            logging.info("4. If you know how to work with OCAT, proceed, else, submit the plist in a GitHub Discussion or issue")
            logging.info("5. Open the plist in OCAT")
            logging.info("6. Go to the NVRAM tab")
            logging.info("7. Find csr-active-config and change it to the proper value")
            logging.info("8. Do something similar with the AMFI")
            logging.info("9. Save the config.plist and restart your Mac")
            return

        self._unpatch_root_vol()
