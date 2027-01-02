"""
auto_update.py: Automatic root patch and OpenCore updates

After BridgePatcher itself was updated, the root patches on the system volume and
the OpenCore build on the EFI partition are still the ones of the previous build.
This module brings both up to date on its own, unless the user turned it off in
Settings > App ("Turn Off Auto Root Patch Updates" / "Turn Off Auto OpenCore
Updates"). Neither setting needs Experimental Features.

Flow (bridgepatcher/BridgePatcher#570, with the review's points addressed):

  Logged in, online (auto-patch LaunchAgent, or right after an in-app update):
    1. Root patches: if the installed root patches are from another build, run every
       check root patching itself would run (SIP, AMFI, SecureBootModel, FileVault,
       free space, a staged macOS update, ...) *before* touching anything. Then
       download and install everything patching needs (Kernel Debug Kit,
       MetallibSupportPkg). The PatcherSupportPkg must be the one bundled with the
       app. Nothing is left that needs the internet: the boot daemon below runs
       before login, without Wi-Fi. Offline, nothing is done until the next login.
    2. Without asking: write the state file, install a one-shot LaunchDaemon and
       revert the root patches (in this session, takes effect at the next restart).
    3. OpenCore: if the booted OpenCore is older than the installed app, build it
       and install it to the EFI partition OpenCore booted from. Takes effect at the
       next restart, so it costs no restart of its own. Only once the next boot can't
       meet the previous build's root patches: none installed (OpenCore-only setups),
       already this build's, or reverted in step 2. A new OpenCore booting the old
       root patches (ex. after AMFIPass, AMFI or SIP settings changed) can keep the
       Mac from booting, so then the user is asked instead (start.py).
    4. Ask for a restart: "Restart Now" restarts through loginwindow, "Later" leaves
       the update prepared. It then finishes at whatever restart comes next, and
       every login until then asks again. "Later" lasts at most 14 days: then a
       second one-shot LaunchDaemon (the restart deadline) warns for 10 minutes and
       restarts the Mac on its own.

  Boot daemon (root, before login, offline):
    5. Remove its own LaunchDaemon plist *first*, so it never runs a second time,
       whatever happens next. The attempt counter in the state file is a second
       guard against loops.
    6. Re-check everything (same app build, same macOS build, system volume really
       reverted, nothing missing offline, every patchset detected when it was staged
       still detected), patch, and only restart if patching succeeded. Success is
       only reported at the login after the Mac booted the new root patches.
       On any failure it does NOT restart: the Mac stays on Apple's sealed snapshot,
       which always boots (only without the root patches). The next login tells the
       user what went wrong and offers the root patcher.

  That is two restarts in total (revert -> patch), down from three, and the
  OpenCore update rides along with the first one.

  If this build has no root patches for the Mac anymore (ex. Modern Wireless on Sonoma,
  which only needs OpenCore kexts now), step 2 only reverts: no state file, no boot
  daemon and no restart deadline, since nothing is left to do after the restart.

  Old root patches with Modern Wireless need the new OpenCore once they're reverted:
  without its kexts, Wi-Fi stops working. They're only reverted if OpenCore can be
  updated too. If installing it fails afterwards, no restart is offered and the restart
  deadline is removed until OpenCore is installed (tried again at every login).

After a macOS update (which replaces the system volume, without root patches), at login:
    - The Mac already runs on Apple's sealed snapshot, so there is nothing to revert and
      no boot daemon is needed: repatch_after_macos_update() runs the same checks and
      downloads as step 1, and installs the root patches in this session. One restart.
    - Only if root patches were installed on the previous macOS build. Without them (new
      install, reverted by the user), start.py asks like before. Same if it's turned off in
      Settings > Software updates, if it can't run (ex. offline), or if it failed.
    - The restart is asked for like in step 4, with the same deadline.

Separate from both: dropped-Wi-Fi T2 Macs get no root patches, but need Apple's older
Wi-Fi firmware in /usr/local (support/t2_wifi_firmware.py). If it's missing, damaged or
older than the newest verified revision, update_t2_wifi_firmware() stages it at login,
unless turned off in Settings > Software updates ("Turn Off Auto Wi-Fi Firmware Updates").

The state file lives in a root-only directory, never in the user-writable settings
file, because it steers what a root process does at boot.

Steps 1-2 and 6 hold the system change lock (support/system_lock.py), like all root
patching and OpenCore installs: nothing else patches the system volume meanwhile.
"""

import os
import re
import sys
import time
import logging
import threading
import plistlib
import tempfile
import subprocess

from pathlib  import Path
from datetime import datetime, timedelta
from typing   import Callable, Optional

from packaging import version

from ... import constants

from ...datasets import os_data, patcher_support_pkg_data
from ...detections import amfi_detect
from ...support  import (
    utilities,
    global_settings,
    reroute_payloads,
    subprocess_wrapper,
    network_handler,
    notifications,
    system_lock,
    t2_wifi_firmware,
    mdm,
)
from ..patchsets import (
    HardwarePatchsetDetection,
    HardwarePatchsetSettings,
    HardwarePatchsetValidation,
    detect,
)
from .install import InstallAutomaticPatchingServices


# Global settings keys (Settings > App). Missing means "on": both are opt-out.
AUTO_ROOT_PATCH_UPDATES_KEY: str = "AutoRootPatchUpdates"
AUTO_OPENCORE_UPDATES_KEY:   str = "AutoOpenCoreUpdates"

# Same for installing the root patches again after a macOS update (Settings > Software updates)
AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_KEY: str = "AutoRootPatchAfterMacOSUpdate"

# Remembers the macOS build that last ran with root patches. If the Mac runs another one
# without any, a macOS update removed them. Dropped when the user reverts them.
ROOT_PATCHED_OS_BUILD_KEY: str = "RootPatchedOSBuild"

# Remembers when the user reverted the root patches. Until the Mac restarts, the booted
# system volume still looks patched, and a login would remember its build again
ROOT_PATCHES_REVERTED_BY_USER_KEY: str = "RootPatchesRevertedByUser"

# Remembers which build already tried to patch which macOS build again, so a failure
# (or a crash while patching) isn't repeated at every login
AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_TRIED_KEY: str = "AutoRootPatchAfterMacOSUpdateTried"

# Remembers for which build, macOS build and reasons the user was already told why the root
# patches can't be installed again
AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_NOTICE_KEY: str = "AutoRootPatchAfterMacOSUpdateNotice"

# Same for the Wi-Fi firmware of dropped-Wi-Fi T2 Macs (Settings > Software updates)
AUTO_T2_WIFI_FIRMWARE_UPDATES_KEY: str = "AutoT2WiFiFirmwareUpdates"

# Remembers for which build the user was already told why the Wi-Fi firmware could
# not be staged automatically
AUTO_T2_WIFI_FIRMWARE_SKIP_NOTICE_KEY: str = "AutoT2WiFiFirmwareUpdateSkipNotice"

# Remembers which build already tried to update working Wi-Fi firmware, so a failed
# update doesn't download it again at every login
AUTO_T2_WIFI_FIRMWARE_UPDATE_TRIED_KEY: str = "AutoT2WiFiFirmwareUpdateTried"

# Checks the staged Wi-Fi firmware's SHA-256 before the driver loads it
T2WLAN_HASHSTORE_BUNDLE_ID: str = "org.t2tahoefixup.T2WLANHashstore"

# Remembers which build last installed OpenCore automatically, so a login before
# the restart that boots it does not build and install the same OpenCore again
AUTO_OPENCORE_INSTALLED_KEY: str = "AutoOpenCoreUpdateInstalled"

# Remembers for which build the user was already told why the automatic root patch
# update could not run, so the same notice does not come up at every login
AUTO_ROOT_PATCH_SKIP_NOTICE_KEY: str = "AutoRootPatchUpdateSkipNotice"

# Remembers which build only reverted the old root patches, and when. Until the Mac
# restarts, the booted system volume still looks patched, and every login would revert again
AUTO_ROOT_PATCH_REVERTED_KEY: str = "AutoRootPatchReverted"

# Seconds to wait before each further try to unmount the EFI partition after an
# automatic OpenCore update (about 5 minutes in total), see _unmount_when_idle()
UNMOUNT_RETRY_DELAYS: tuple = (10, 20, 30, 60, 60, 120)

# Seconds to wait before each further check for an internet connection after a macOS
# update: at login, Wi-Fi often isn't connected yet
NETWORK_RETRY_DELAYS: tuple = (5, 10, 15, 30)

# Root-only state (see module docstring)
STATE_DIRECTORY: str = system_lock.STATE_DIRECTORY
STATE_FILE:      str = f"{STATE_DIRECTORY}/auto-root-patch-update.plist"

DAEMON_LABEL: str = "com.bridgepatcher.bridgepatcher.auto-root-patch-update"
DAEMON_PATH:  str = f"/Library/LaunchDaemons/{DAEMON_LABEL}.plist"
DAEMON_LOG:   str = "/var/log/bridgepatcher-auto-root-patch-update.log"
DAEMON_ARGUMENT: str = "--auto_root_patch_update"

# Restarts the Mac once "Later" ran out (STATE_MAX_AGE), see run_deadline_restart().
# Its argument must not contain DAEMON_ARGUMENT, see _boot_daemon_running().
DEADLINE_LABEL:    str = "com.bridgepatcher.bridgepatcher.auto-root-patch-restart"
DEADLINE_PATH:     str = f"/Library/LaunchDaemons/{DEADLINE_LABEL}.plist"
DEADLINE_ARGUMENT: str = "--auto_root_patch_restart"

# Warning shown before the deadline restart, and how long a restart through
# loginwindow may take (apps saving and quitting) before it's forced
DEADLINE_WARNING_SECONDS:  int = 10 * 60
DEADLINE_GRACEFUL_SECONDS: int = 5 * 60

STATE_FORMAT: int = 1

class Stage:
    REVERTED  = "reverted"   # Root patches reverted, waiting for the restart into Apple's snapshot
    PATCHING  = "patching"   # The boot daemon is patching (or died while doing so)
    COMPLETED = "completed"  # Patched, restarting into the new snapshot
    FAILED    = "failed"     # Gave up, Mac left on Apple's sealed snapshot
    CANCELLED = "cancelled"  # Turned off in Settings in between

class RootPatchUpdate:
    """
    Result of AutomaticUpdates.prepare_root_patch_update()
    """
    NOT_NEEDED = "not needed"  # Root patches are this build's, from a newer build, or none are installed
    TURNED_OFF = "turned off"  # From another build, but automatic root patch updates are off
    DEFERRED   = "deferred"    # From another build, offline: tried again at the next login
    STOPPED    = "stopped"     # From another build, couldn't be prepared (user was told), they stay active
    STAGED     = "staged"      # Reverted: the next boot is Apple's snapshot, the boot daemon patches
    REVERTED   = "reverted"    # Reverted: the next boot is Apple's snapshot, this build has nothing to patch

# The previous build's root patches stay active at the next boot: the new OpenCore
# must not be installed without asking (see the module docstring, step 3)
OLD_ROOT_PATCHES_ACTIVE: set = {RootPatchUpdate.TURNED_OFF, RootPatchUpdate.DEFERRED, RootPatchUpdate.STOPPED}

# The boot daemon patches once. A second start for the same state means the first
# one died (crash, power loss, kernel panic) - try again is exactly the loop to avoid.
MAX_ATTEMPTS: int = 1

# How long "Later" lasts: then the Mac restarts on its own to finish the update
# (run_deadline_restart()). Not a limit for the boot daemon: by then the old root
# patches are already reverted, and refusing to patch would leave the Mac without
# any (ex. after it was switched off through the deadline).
STATE_MAX_AGE: timedelta = timedelta(days=14)

# Free space on the Data volume needed before reverting. Merging a Kernel Debug Kit
# into the system volume and rebuilding the Kernel Collections need a few GB, and a
# full disk halfway through patching is the failure the review asked to rule out.
MIN_FREE_SPACE_WITH_KDK:    int = 15 * 1024 ** 3
MIN_FREE_SPACE_WITHOUT_KDK: int =  5 * 1024 ** 3

# Validation results that must not stop an automatic update:
# - "Revert first" is exactly what the automatic update does
# - the summaries are derived from the others
# - a missing network is only reported for resources the update downloads first
IGNORED_VALIDATIONS: set = {
    HardwarePatchsetValidation.PATCHING_NOT_POSSIBLE,
    HardwarePatchsetValidation.UNPATCHING_NOT_POSSIBLE,
    HardwarePatchsetValidation.REPATCHING_NOT_SUPPORTED,
    HardwarePatchsetValidation.MISSING_NETWORK_CONNECTION,
}


def auto_root_patch_updates_enabled(global_constants: constants.Constants = None) -> bool:
    """
    Whether root patches are updated automatically (Settings > App). The organization's decision
    comes first on a managed Mac. Without 'global_constants', only the user's own choice counts.
    """
    enabled = global_settings.GlobalEnviromentSettings().read_property(AUTO_ROOT_PATCH_UPDATES_KEY) is not False
    if global_constants is None:
        return enabled
    return mdm.update_setting(global_constants, mdm.AUTO_ROOT_PATCH_UPDATES_POLICY_KEY, enabled)


def auto_root_patch_after_macos_update_enabled(global_constants: constants.Constants) -> bool:
    """
    Whether root patches are installed again automatically after a macOS update
    (Settings > Software updates). The organization's decision comes first on a managed Mac.
    """
    return mdm.update_setting(
        global_constants, mdm.AUTO_REPATCH_POLICY_KEY,
        global_settings.GlobalEnviromentSettings().read_property(AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_KEY) is not False
    )


def auto_opencore_updates_enabled(global_constants: constants.Constants) -> bool:
    """
    Whether OpenCore is updated automatically (Settings > App). The organization's decision
    comes first on a managed Mac.
    """
    return mdm.update_setting(
        global_constants, mdm.AUTO_OPENCORE_UPDATES_POLICY_KEY,
        global_settings.GlobalEnviromentSettings().read_property(AUTO_OPENCORE_UPDATES_KEY) is not False
    )


def auto_t2_wifi_firmware_updates_enabled(global_constants: constants.Constants) -> bool:
    """
    Whether missing or outdated T2 Wi-Fi firmware is staged automatically (Settings > Software
    updates). The organization's decision comes first on a managed Mac.
    """
    return mdm.update_setting(
        global_constants, mdm.AUTO_WIFI_FIRMWARE_POLICY_KEY,
        global_settings.GlobalEnviromentSettings().read_property(AUTO_T2_WIFI_FIRMWARE_UPDATES_KEY) is not False
    )


def forget_root_patched_os_build() -> None:
    """
    The user reverted the root patches: don't install them again without asking after the
    next macOS update. Not for reverts of the automatic update, it installs new ones.
    """
    settings = global_settings.GlobalEnviromentSettings()
    settings.write_property(ROOT_PATCHES_REVERTED_BY_USER_KEY, datetime.now().isoformat(timespec="seconds"))
    settings.delete_property(ROOT_PATCHED_OS_BUILD_KEY)


def _strip_v(value) -> str:
    return str(value or "").strip().removeprefix("v")


def _parse_version(value) -> Optional[version.Version]:
    try:
        return version.parse(_strip_v(value))
    except (version.InvalidVersion, TypeError):
        return None


class AutomaticUpdates:
    """
    Automatic root patch and OpenCore updates, see module docstring
    """

    def __init__(self, global_constants: constants.Constants,
                 ask:    Callable[[str, str, str], bool] = None,
                 notify: Callable[[str, str], None] = None) -> None:
        """
        Parameters:
            ask:    (message, cancel label, confirm label) -> True if confirmed
            notify: (title, message) -> None
        Both default to AppleScript dialogs, which work from the LaunchAgent and
        from the GUI alike.
        """
        self.constants: constants.Constants = global_constants
        self._ask    = ask    or self._ask_applescript
        self._notify = notify or self._notify_applescript
        self._services = InstallAutomaticPatchingServices(self.constants)
        # Why update_opencore() didn't install OpenCore, for the prompt the auto
        # patcher falls back to (start.py). Empty when there was nothing to report.
        self.opencore_error: str = ""
        # Whether that was a failure the user is notified about right away, not a
        # setup where OpenCore isn't updated automatically anyway (custom model, ...)
        self.opencore_failed: bool = False
        # True when update_opencore() deferred OpenCore because old root patches
        # should be updated first (not when CoreTrustAnchor requires OpenCore first).
        self.opencore_wait_for_root_patches: bool = False
        # Why repatch_after_macos_update() didn't install the root patches again, for the
        # prompt start.py falls back to. Empty when there was nothing to report.
        self.repatch_error: str = ""
        # Whether it failed in a way that makes a restart unsafe (user was told)
        self.repatch_unsafe: bool = False
        # Whether it installed them. The state file says so too, but writing it can fail.
        self.repatched: bool = False
        # Set when update_opencore() finds this build's (or a newer) OpenCore already
        # written on the target EFI partition waiting for a reboot.
        self._opencore_already_on_disk: bool = False
        # Set by _installed_opencore_version() when reading EFI/OC/config.plist on disk.
        self._on_disk_has_coretrust_anchor: Optional[bool] = None
        # Set by preflight() when migrating onto PatchCraft PatcherSupportPkg on a host
        # whose currently booted OpenCore does not yet load CoreTrustAnchor + PatchCraftAnchor.
        self._pending_needs_coretrust_anchor: bool = False


    # ------------------------------------------------------------------
    # Dialogs
    # ------------------------------------------------------------------

    def _ask_applescript(self, message: str, cancel_label: str, confirm_label: str) -> bool:
        message = subprocess_wrapper.applescript_quote(message)
        cancel_label = subprocess_wrapper.applescript_quote(cancel_label)
        confirm_label = subprocess_wrapper.applescript_quote(confirm_label)
        icon_clause = subprocess_wrapper.applescript_icon_clause(self.constants.app_icon_path)
        args = [
            "/usr/bin/osascript",
            "-e",
            f'display dialog "{message}" buttons {{"{cancel_label}", "{confirm_label}"}} '
            f'default button "{confirm_label}" cancel button "{cancel_label}"{icon_clause}',
        ]
        try:
            result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        except Exception as e:
            logging.error(f"- Failed to show dialog: {e}")
            return False
        if result.returncode == 0:
            return True
        detail = (result.stdout or b"").decode("utf-8", errors="replace").strip()
        if "(-128)" not in detail:
            logging.error(f"- Dialog failed (exit {result.returncode}): {detail or 'no output'}")
        return False


    def _notify_applescript(self, title: str, message: str) -> None:
        title = subprocess_wrapper.applescript_quote(title)
        message = subprocess_wrapper.applescript_quote(message)
        icon_clause = subprocess_wrapper.applescript_icon_clause(self.constants.app_icon_path)
        args = [
            "/usr/bin/osascript",
            "-e",
            f'display dialog "{message}" with title "{title}" buttons {{"OK"}} default button "OK"{icon_clause}',
        ]
        try:
            result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if result.returncode != 0:
                detail = (result.stdout or b"").decode("utf-8", errors="replace").strip()
                logging.error(f"- Notice dialog failed (exit {result.returncode}): {detail or 'no output'}")
        except Exception as e:
            logging.error(f"- Failed to show dialog: {e}")


    def _progress(self, message: str) -> None:
        """
        Non-blocking notification for steps that take a while

        Posted through notifications.post() so it belongs to BridgePatcher.app and
        shows its icon: 'display notification' is attributed to Script Editor, which
        shows up without BridgePatcher's icon (an empty placeholder on Tahoe)
        """
        notifications.post(self.constants, self.constants.patcher_name, message)


    # ------------------------------------------------------------------
    # What is outdated
    # ------------------------------------------------------------------

    def root_patches_outdated(self) -> bool:
        """
        Whether the root patches on the booted system volume come from another build

        Same comparison root patching uses to demand a revert first
        ('_validation_check_repatching_not_possible()'), limited to the "other build"
        cases. Root patches from a *newer* build than the running app (ie. the app was
        downgraded) are left alone.
        """
        manifest = detect.read_root_volume_manifest()
        if not manifest:
            return False

        installed_version = utilities.manifest_patcher_version(manifest)
        installed_psp     = manifest.get("PatcherSupportPkg")
        running_version   = f"v{self.constants.patcher_version}"
        running_psp       = f"v{self.constants.patcher_support_pkg_version}"

        if installed_version and installed_version != running_version:
            installed_parsed = _parse_version(installed_version)
            running_parsed   = _parse_version(running_version)
            if installed_parsed and running_parsed and installed_parsed > running_parsed:
                logging.info(f"- Root patches are from a newer build ({installed_version} vs {running_version}), leaving them alone")
                return False
            logging.info(f"- Root patches are from another build ({installed_version} vs {running_version})")
            return True

        if installed_psp and installed_psp != running_psp:
            logging.info(f"- Root patches use another PatcherSupportPkg ({installed_psp} vs {running_psp})")
            return True

        installed_psp_source = manifest.get("PatcherSupportPkgSource")
        if isinstance(installed_psp_source, str) and installed_psp_source.strip():
            if installed_psp_source.strip().rstrip("/") != self.constants.url_patcher_support_pkg.strip().rstrip("/"):
                logging.info(f"- Root patches use another PatcherSupportPkg source ({installed_psp_source} vs {self.constants.url_patcher_support_pkg})")
                return True

        if manifest.get("Commit URL") != self.constants.commit_info[2]:
            logging.info("- Root patches are from another commit")
            return True

        return False


    def opencore_outdated(self) -> bool:
        """
        Whether the booted OpenCore is older than the installed app
        """
        booted = self.constants.computer.booted_patcher_version
        if not booted:
            return False
        if booted == self.constants.patcher_version:
            return False
        if self.constants.special_build is True:
            return True
        booted_parsed  = _parse_version(booted)
        running_parsed = _parse_version(self.constants.patcher_version)
        if booted_parsed is None or running_parsed is None:
            return False
        return running_parsed > booted_parsed


    # ------------------------------------------------------------------
    # OpenCore
    # ------------------------------------------------------------------

    def opencore_ready(self) -> bool:
        """
        Whether the next boot uses an OpenCore of this build (or a newer one)
        """
        if not self.opencore_outdated() or getattr(self, "_opencore_already_on_disk", False):
            return True
        return global_settings.GlobalEnviromentSettings().read_property(AUTO_OPENCORE_INSTALLED_KEY) == self.constants.patcher_version


    def _coretrust_opencore_installed(self) -> bool:
        """
        Whether an updated OpenCore carrying CoreTrustAnchor + PatchCraftAnchor
        was installed for the next boot. Unlike opencore_ready(), does not treat
        a same-version booted OpenCore without CoreTrustAnchor as ready.
        """
        if getattr(self, "_opencore_already_on_disk", False):
            return True
        return global_settings.GlobalEnviromentSettings().read_property(AUTO_OPENCORE_INSTALLED_KEY) == self.constants.patcher_version


    def _booted_coretrust_anchor_ready(self) -> bool:
        """
        Whether CoreTrustAnchor.kext with the active PatchCraft anchor is loaded
        in the currently booted kernel.
        """
        ct_version = utilities.check_kext_loaded("org.legacymackexts.CoreTrustAnchor")
        if not ct_version:
            return False
        parsed = _parse_version(ct_version)
        min_ver = _parse_version(self.constants.coretrust_anchor_compatibility_version)
        if parsed is None or min_ver is None or parsed < min_ver:
            return False
        return utilities.check_coretrust_anchor_loaded(self.constants.patchcraft_anchor_id)


    def _needs_coretrust_anchor_opencore(self, detection: Optional[HardwarePatchsetDetection] = None) -> bool:
        """
        Whether the boot daemon needs the new OpenCore (with CoreTrustAnchor +
        PatchCraftAnchor) before restarting to apply PatchCraft root patches.
        """
        if not patcher_support_pkg_data.is_patchcraft_patcher_support_pkg(getattr(self.constants, "url_patcher_support_pkg", "")):
            return False
        model = getattr(self.constants.computer, "real_model", None)
        if not model or not utilities.model_uses_amfipass(model, self.constants):
            return False
        if self._booted_coretrust_anchor_ready():
            return False
        if detection is not None:
            return detection.device_properties.get(HardwarePatchsetValidation.AMFI_ENABLED) is True
        if getattr(self, "_pending_needs_coretrust_anchor", False):
            return True
        state = self.load_state()
        return bool(state and state.get("Needs CoreTrustAnchor") is True)


    def _needs_coretrust_before_root_patching(self) -> bool:
        """
        Whether OpenCore with CoreTrustAnchor.kext must be installed and booted
        before updating root patches, including when automatic root patch updates
        are turned off and preflight() did not run.
        """
        if self._needs_coretrust_anchor_opencore():
            return True
        if not patcher_support_pkg_data.is_patchcraft_patcher_support_pkg(getattr(self.constants, "url_patcher_support_pkg", "")):
            return False
        model = getattr(self.constants.computer, "real_model", None)
        if not model or not utilities.model_uses_amfipass(model, self.constants):
            return False
        if self._booted_coretrust_anchor_ready():
            return False
        return not amfi_detect.AmfiConfigurationDetection().check_config(
            amfi_detect.AmfiConfigDetectLevel.ALLOW_ALL
        )


    def restart_needs_new_opencore(self) -> bool:
        """
        Whether the restart after a revert needs the OpenCore of this build before
        restarting: either Wi-Fi moved to OpenCore kexts (LegacyWiFiCompat) or the
        boot daemon needs CoreTrustAnchor + PatchCraftAnchor to authorize PatchCraft
        root patches without amfi=0x80.
        """
        needs_wifi = bool(detect.ROOT_MODERN_WIRELESS_KEYS & set(detect.read_root_volume_manifest())) and not self.opencore_ready()
        needs_coretrust = self._needs_coretrust_anchor_opencore() and not self._coretrust_opencore_installed()
        return needs_wifi or needs_coretrust


    def _wait_for_payloads(self) -> bool:
        thread = reroute_payloads.ensure_payloads_mounted(self.constants)
        if thread.is_alive():
            logging.info("- Waiting for payloads to be mounted")
            thread.join()
        if not reroute_payloads.payloads_ready(self.constants):
            logging.error("- Internal payloads failed to mount; aborting before touching payloads or app bundle")
            return False
        return True


    def _diskutil_info(self, identifier: str) -> dict:
        try:
            return plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", identifier], stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout)
        except Exception:
            return {}


    def _installed_opencore_version(self, partition: str) -> Optional[str]:
        """
        Read the BridgePatcher version recorded in EFI/OC/config.plist on 'partition',
        or None if no readable OpenCore config is present.
        """
        mount_point = self._diskutil_info(partition).get("MountPoint")
        mounted_here = False
        if not mount_point:
            result = subprocess_wrapper.run_as_root(["/usr/sbin/diskutil", "mount", partition], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if result.returncode != 0:
                logging.info(f"  - Could not mount {partition}")
                return None
            mounted_here = True
            mount_point = self._diskutil_info(partition).get("MountPoint")

        built_version = None
        self._on_disk_has_coretrust_anchor = None
        try:
            if mount_point:
                config = plistlib.loads((Path(mount_point) / "EFI" / "OC" / "config.plist").read_bytes())
                build_version = str(config.get("#Revision", {}).get("Build-Version", ""))
                built_version = build_version.split(" - ")[0].strip() or None
                enabled_kexts = {
                    k.get("BundlePath")
                    for k in config.get("Kernel", {}).get("Add", [])
                    if isinstance(k, dict) and k.get("Enabled")
                }
                self._on_disk_has_coretrust_anchor = (
                    "CoreTrustAnchor.kext" in enabled_kexts
                    and "PatchCraftAnchor.kext" in enabled_kexts
                )
                logging.info(f"  - {partition}: OpenCore built by {build_version or 'an unknown build'}")
            else:
                logging.info(f"  - {partition}: no mount point after mounting it")
        except FileNotFoundError:
            logging.info(f"  - {partition}: no OpenCore")
        except Exception as e:
            logging.info(f"  - {partition}: could not read its OpenCore config: {e}")
        finally:
            # install_opencore() mounts the partition it installs to on its own
            if mounted_here:
                subprocess_wrapper.run_as_root(["/usr/sbin/diskutil", "umount", partition], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return built_version


    @staticmethod
    def _version_at_least(installed: str, target: str) -> bool:
        if not installed or not target:
            return False
        if installed == target:
            return True
        installed_parsed = _parse_version(installed)
        target_parsed = _parse_version(target)
        return installed_parsed is not None and target_parsed is not None and installed_parsed >= target_parsed


    def _partition_has_booted_opencore(self, partition: str) -> bool:
        """
        Whether an EFI partition holds the OpenCore that is booted right now: its
        config.plist was built by the build the booted OpenCore reports in NVRAM
        (efi_builder/build.py _set_revision(): "Build-Version" = "<version> - <date>"),
        or by a newer one, when OpenCore was updated there since the last restart
        """
        booted_version = self.constants.computer.booted_patcher_version
        built_version = self._installed_opencore_version(partition)
        if not built_version:
            return False
        return self._version_at_least(built_version, booted_version)


    def _efi_partitions(self, whole_disk: str) -> list:
        try:
            disk_list = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "list", "-plist", whole_disk], stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout)
            partitions = disk_list["AllDisksAndPartitions"][0].get("Partitions", [])
        except Exception as e:
            logging.info(f"  - Could not list the partitions of {whole_disk}: {e}")
            return []
        return [entry["DeviceIdentifier"] for entry in partitions if entry.get("Content") == "EFI" and entry.get("DeviceIdentifier")]


    def _find_booted_opencore_partition(self) -> Optional[str]:
        """
        Find the EFI partition OpenCore booted from without OpenCore's boot-path

        OpenCore doesn't always expose boot-path to macOS (not on every T2 Mac), so
        constants.booted_oc_disk can be unknown even though our OpenCore is booted.
        Check the EFI partitions of every physical disk, the macOS disk first
        (OpenCore may as well sit on an external drive while macOS is on the
        internal one), and only accept an EFI partition whose OpenCore was built by
        the booted build or a newer one (updated since the last restart). Nothing is guessed: no match, or more than one, means no
        automatic update.
        """
        if not self.constants.computer.booted_patcher_version:
            logging.info("- The booted OpenCore reports no BridgePatcher version, not looking for its partition")
            return None

        whole_disks = []
        macos_disk = utilities.get_disk_path()
        for store in utilities.find_apfs_physical_volume(macos_disk):
            whole_disk = self._diskutil_info(store).get("ParentWholeDisk")
            if whole_disk and whole_disk not in whole_disks:
                whole_disks.append(whole_disk)
        try:
            all_disks = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "list", "-plist"], stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout).get("WholeDisks", [])
        except Exception as e:
            logging.info(f"  - Could not list the disks: {e}")
            all_disks = []
        for whole_disk in all_disks:
            # Disk images and APFS containers are "Virtual" and have no EFI partition of ours
            if whole_disk not in whole_disks and self._diskutil_info(whole_disk).get("VirtualOrPhysical") != "Virtual":
                whole_disks.append(whole_disk)

        logging.info(f"- OpenCore didn't expose its boot path, looking for it (macOS on {macos_disk}, disks: {whole_disks or 'none found'})")
        found = []
        for whole_disk in whole_disks:
            efi_partitions = self._efi_partitions(whole_disk)
            logging.info(f"  - EFI partitions on {whole_disk}: {efi_partitions or 'none'}")
            found += [partition for partition in efi_partitions if self._partition_has_booted_opencore(partition)]

        if len(found) == 1:
            logging.info(f"- Found the booted OpenCore on {found[0]}")
            return found[0]
        if found:
            logging.info(f"- Several EFI partitions hold an OpenCore of the booted build or newer ({', '.join(found)}), can't tell which one booted")
        else:
            logging.info(f"- No EFI partition holds the booted OpenCore ({self.constants.computer.booted_patcher_version}) or a newer one")
        return None


    def _opencore_not_updated(self, reason: str, error: bool = False, failed: bool = True) -> bool:
        """
        Log and remember why OpenCore was not updated automatically

        Parameters:
            error:  Log as an error
            failed: The update should have happened, notify the user (start.py)

        Returns:
            bool: always False, update_opencore()'s result
        """
        if error:
            logging.error(f"- {reason}")
        else:
            logging.info(f"- {reason}, not updating OpenCore automatically")
        self.opencore_error = reason
        self.opencore_failed = failed
        return False


    def _opencore_target(self) -> tuple:
        """
        Find the EFI partition an automatic OpenCore update installs to

        Returns:
            (partition, "", False), or (None, reason, failed) if OpenCore can't be updated
            automatically on this Mac. 'failed' as in _opencore_not_updated().
        """
        if self.constants.custom_model is not None:
            return None, "A custom model is set", False
        if self.constants.host_is_hackintosh is True:
            return None, "Hackintosh detected", False
        if self.constants.launcher_script is not None:
            return None, "Running from source", False

        # Lazy import, see update_opencore()
        from ...wx_gui import gui_support

        if not gui_support.CheckProperties(self.constants).host_can_build():
            return None, "This Mac can't build OpenCore", True

        # A partition found here is not stored in constants.booted_oc_disk: start.py's boot
        # drive check would then ask to move an OpenCore on an external drive to the
        # internal one, which it can't do without OpenCore's boot-path either
        partition = self.constants.booted_oc_disk or self._find_booted_opencore_partition()
        if not partition:
            return None, "Could not find the partition OpenCore booted from", True
        return partition, "", False


    def update_opencore(self, root_patch_update: str = RootPatchUpdate.NOT_NEEDED) -> bool:
        """
        Build OpenCore and install it to the EFI partition it booted from

        Parameters:
            root_patch_update: prepare_root_patch_update()'s result in this run. While
                               the previous build's root patches stay active at the next
                               boot, OpenCore is not installed (module docstring, step 3).

        Returns:
            bool: True if a new OpenCore was installed
        """
        self.opencore_wait_for_root_patches = False

        if not auto_opencore_updates_enabled(self.constants):
            logging.info("- Automatic OpenCore updates are turned off")
            return False

        if global_settings.GlobalEnviromentSettings().read_property(AUTO_OPENCORE_INSTALLED_KEY) == self.constants.patcher_version:
            logging.info("- OpenCore of this build is already installed, waiting for a restart")
            return False

        if root_patch_update in OLD_ROOT_PATCHES_ACTIVE:
            # Not a failure the user is notified about: the OpenCore prompt start.py
            # falls back to says why, and installing from there is the user's choice.
            # When migrating to PatchCraft PatcherSupportPkg without CoreTrustAnchor
            # loaded yet, OpenCore must be installed and booted first so root patching
            # passes AMFI validation after reverting.
            if self._needs_coretrust_before_root_patching():
                return self._opencore_not_updated(
                    "The root patches of the previous BridgePatcher build are still installed, and the new "
                    "root patches require OpenCore with CoreTrustAnchor.kext. Install OpenCore first, restart, "
                    "and then update the root patches from BridgePatcher's root patching menu",
                    failed=False,
                )
            self.opencore_wait_for_root_patches = True
            return self._opencore_not_updated(
                "The root patches of the previous BridgePatcher build are still installed, and the new OpenCore "
                "might not boot with them. Update the root patches first from BridgePatcher's root patching menu"
                + (", then install OpenCore before you restart, or Wi-Fi stops working" if self.restart_needs_new_opencore() else ""),
                failed=False,
            )

        partition, reason, failed = self._opencore_target()
        if not partition:
            return self._opencore_not_updated(reason, failed=failed)

        # Lazy imports: efi_builder and the installer pull in most of the app, and
        # sys_patch (which imports this package) must not depend on them
        from ...efi_builder import build
        from ...support     import install

        if not self._wait_for_payloads():
            return self._opencore_not_updated("Failed to mount BridgePatcher's internal payloads", error=True)

        # Do not overwrite an EFI partition that already holds this build's (or a
        # newer) OpenCore on disk (e.g. a manually installed PR/custom build waiting
        # for a reboot, while NVRAM still reports the previously booted version),
        # unless this build needs CoreTrustAnchor and the on-disk config lacks it.
        on_disk_version = self._installed_opencore_version(partition)
        on_disk_missing_coretrust = (
            self._needs_coretrust_anchor_opencore()
            and getattr(self, "_on_disk_has_coretrust_anchor", None) is False
        )
        if on_disk_version and self._version_at_least(on_disk_version, self.constants.patcher_version) and not on_disk_missing_coretrust:
            logging.info(
                f"- {partition} already has OpenCore {on_disk_version} on disk "
                f"(running {self.constants.patcher_version}), skipping automatic OpenCore update"
            )
            self._opencore_already_on_disk = True
            return False

        logging.info(f"- Updating OpenCore automatically ({self.constants.computer.booted_patcher_version} -> {self.constants.patcher_version}) on {partition}")
        serial_reset = mdm.enforce_serial_policy(self.constants)
        mdm.log_build_warning(self.constants)
        try:
            build.BuildOpenCore(self.constants.computer.real_model, self.constants)
        except (Exception, SystemExit):
            self._opencore_not_updated("Building OpenCore failed", error=True)
            logging.exception("Stack Trace:")
            return False

        if not (Path(self.constants.opencore_release_folder) / "EFI" / "OC").exists():
            return self._opencore_not_updated("Building OpenCore produced no EFI/OC folder", error=True)

        try:
            installed = install.tui_disk_installation(self.constants).install_opencore(partition)
        except (Exception, SystemExit):
            # install_opencore() calls sys.exit(3) on some failures; the auto patcher
            # has more to do after this, so it must not take the process down
            self._opencore_not_updated(f"Installing OpenCore to {partition} failed", error=True)
            logging.exception("Stack Trace:")
            return False

        if installed is not True:
            return self._opencore_not_updated(f"Installing OpenCore to {partition} failed", error=True)

        global_settings.GlobalEnviromentSettings().write_property(AUTO_OPENCORE_INSTALLED_KEY, self.constants.patcher_version)
        logging.info("- OpenCore updated, takes effect at the next restart")
        if serial_reset:
            self._progress(f"{mdm.RESET_TITLE}, because your organization doesn't allow changing the serial number. The original one is used again after a restart.")
        # Not a daemon thread: the auto patcher process stays alive until it's done
        threading.Thread(target=self._unmount_when_idle, args=(partition,)).start()
        return True


    def _unmount_when_idle(self, partition: str) -> None:
        """
        Unmount the EFI partition OpenCore was installed to, once nothing uses it anymore

        install_opencore() gives up after a few seconds, since the GUI waits for it. Right
        after the copy, an external drive's EFI partition often stays busy for longer
        (ex. Spotlight indexing the new files), and nothing tried again, so it stayed
        mounted until ejected by hand. In the background there's time to wait. Never
        forced: a forced unmount of a FAT volume that is still written to can corrupt it.
        """
        result = None
        for delay in UNMOUNT_RETRY_DELAYS:
            if not self._diskutil_info(partition).get("MountPoint"):
                if result is not None:
                    logging.info(f"- Unmounted {partition}")
                return
            logging.info(f"- {partition} is still mounted, trying to unmount it again in {delay} seconds")
            time.sleep(delay)
            result = subprocess_wrapper.run_as_root(["/usr/sbin/diskutil", "umount", partition], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if self._diskutil_info(partition).get("MountPoint"):
            logging.warning(f"- Could not unmount {partition}, it stays mounted until it's ejected or the Mac restarts")
            if result is not None:
                subprocess_wrapper.log(result)
        else:
            logging.info(f"- Unmounted {partition}")


    # ------------------------------------------------------------------
    # T2 Wi-Fi firmware
    # ------------------------------------------------------------------

    def update_t2_wifi_firmware(self) -> bool:
        """
        Stage Apple's older Wi-Fi firmware on dropped-Wi-Fi T2 Macs if it's missing or damaged,
        or update it if a newer verified revision is known

        Prefers a local copy, and only downloads it from Apple (~60 MB) if there is none.
        stage_firmware() checks every file's SHA-256 before anything is installed.

        Returns:
            bool: True if the firmware was staged, and is used from the next restart
        """
        spec = t2_wifi_firmware.get_verified_host_wifi_spec(self.constants.computer)
        if spec is None or self.constants.detected_os < os_data.os_data.tahoe:
            return False
        if not auto_t2_wifi_firmware_updates_enabled(self.constants):
            logging.info("- Automatic Wi-Fi firmware updates are turned off")
            return False

        model = spec[0]
        # Only set for updates: the firmware in place works, so nothing but the newest
        # revision may replace it
        revision = None
        if t2_wifi_firmware.is_firmware_staged(model):
            if not t2_wifi_firmware.is_firmware_outdated(model):
                return False
            if not self._t2_wifi_hashstore_ready():
                logging.info("- Newer Wi-Fi firmware is available, waiting until this build's OpenCore is booted")
                return False
            settings = global_settings.GlobalEnviromentSettings()
            if settings.read_property(AUTO_T2_WIFI_FIRMWARE_UPDATE_TRIED_KEY) == self.constants.patcher_version:
                return False
            revision = t2_wifi_firmware.newest_firmware_revision(model)

        if not self._helper_available():
            if revision:
                logging.info("- Wi-Fi firmware was not updated, the privileged helper is not available")
                return False
            self._wifi_firmware_notice("BridgePatcher's privileged helper is not available.")
            return False

        online = network_handler.NetworkUtilities().verify_network_connection()
        with system_lock.hold("Automatic Wi-Fi firmware update") as locked:
            if not locked:
                return False
            if revision:
                logging.info(f"- Updating Wi-Fi firmware to {revision}")
            else:
                logging.info("- Wi-Fi firmware is missing or damaged, staging it automatically")
            try:
                staged, message = t2_wifi_firmware.stage_firmware(model, self.constants.computer, allow_apple_download=online, revision=revision)
            except Exception as e:
                # The auto patcher has more to do after this
                logging.exception("Stack Trace:")
                staged, message = False, str(e)

        if staged:
            logging.info(f"- {message}")
            return True
        logging.error(f"- Wi-Fi firmware was not staged: {message}")
        if online and revision and t2_wifi_firmware.is_firmware_staged(model):
            # The old firmware still works, so no notice either
            settings.write_property(AUTO_T2_WIFI_FIRMWARE_UPDATE_TRIED_KEY, self.constants.patcher_version)
        elif online:
            self._wifi_firmware_notice(message)
        # Offline: tried again at the next login, so no notice for this
        return False


    @staticmethod
    def _helper_available() -> bool:
        """
        Whether commands can run as root without asking for the password, which must not
        come up out of nowhere at login. Only checks that the privileged helper works,
        with a harmless command from its allowlist.
        """
        helper = subprocess_wrapper.run_as_root_without_prompt(["/bin/ls", "/"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return helper is not None and helper.returncode == 0


    def _t2_wifi_hashstore_ready(self) -> bool:
        """
        Whether the booted OpenCore loaded this build's T2WLANHashstore.kext (or a newer one)

        An older one may not know the newest firmware and would refuse it, which would
        break Wi-Fi that works.
        """
        loaded = _parse_version(utilities.check_kext_loaded(T2WLAN_HASHSTORE_BUNDLE_ID))
        wanted = _parse_version(self.constants.t2wlanhashstore_version)
        return loaded is not None and wanted is not None and loaded >= wanted


    def _wifi_firmware_notice(self, reason: str) -> None:
        self._notice_once(
            AUTO_T2_WIFI_FIRMWARE_SKIP_NOTICE_KEY,
            "Wi-Fi Firmware Not Updated",
            f"BridgePatcher could not install the Wi-Fi firmware for your Mac automatically:\n\n{reason}\n\n"
            "You can install it with \"Stage T2 Wi-Fi Firmware\" in BridgePatcher.",
        )


    # ------------------------------------------------------------------
    # Root patches: before the first restart
    # ------------------------------------------------------------------

    def _installed_binary_is_running(self) -> bool:
        """
        The boot daemon runs the installed copy of the app. Only stage an update if
        that copy is what is running now, so the checks below were made by the same
        build that will patch.
        """
        binary = Path(self._services._resolve_patcher_binary())
        if not binary.exists():
            logging.info(f"- Installed patcher not found: {binary}")
            return False
        try:
            if binary.resolve() == Path(sys.executable).resolve():
                return True
        except OSError:
            pass
        try:
            info = plistlib.load((binary.parent.parent / "Info.plist").open("rb"))
        except Exception:
            return False
        return info.get("CFBundleShortVersionString") == self.constants.patcher_version or info.get("CFBundleVersion") == self.constants.patcher_version


    @staticmethod
    def _blocking_validations(device_properties: dict) -> list:
        return [
            key.replace("Validation: ", "") for key, value in device_properties.items()
            if key.startswith("Validation:") and value is True and key not in IGNORED_VALIDATIONS
        ]


    def _host_blocker(self) -> str:
        """
        Why nothing may be patched automatically in this setup, "" if it may
        """
        if self.constants.launcher_script is not None:
            return "Automatic root patch updates are not available when running from source."
        if self.constants.detected_os < os_data.os_data.big_sur:
            return "Automatic root patch updates need macOS Big Sur or newer."
        if self.constants.computer.real_model and self.constants.computer.real_model.startswith("VMware"):
            return "Automatic root patch updates are not available in virtual machines."
        # No PatcherSupportPkg check: Universal-Binaries.dmg always comes from the app's
        # own payloads (sys_patch/utilities/dmg_mount.py), so the boot daemon never
        # needs the internet for it
        if not self._installed_binary_is_running():
            return "The installed copy of BridgePatcher is not the one running."
        staged_build = utilities.fetch_staged_update(variant="Update")[1]
        # The build that is already running isn't waiting to be installed
        if staged_build is not None and staged_build != self.constants.detected_os_build:
            return "A macOS update is waiting to be installed. Install it first."
        if Path(DAEMON_PATH).exists() or Path(DEADLINE_PATH).exists() or Path(STATE_FILE).exists():
            return "An automatic root patch update is already in progress."
        return ""


    @staticmethod
    def _free_space_blocker(detection: HardwarePatchsetDetection) -> str:
        """
        Why there isn't enough free space for root patching, "" if there is
        """
        needs_kdk = detection.device_properties.get(HardwarePatchsetSettings.KERNEL_DEBUG_KIT_REQUIRED, False) is True
        required  = MIN_FREE_SPACE_WITH_KDK if needs_kdk else MIN_FREE_SPACE_WITHOUT_KDK
        data_volume = "/System/Volumes/Data" if Path("/System/Volumes/Data").exists() else "/"
        try:
            free = utilities.get_free_space(data_volume)
        except Exception as e:
            return f"Could not determine the free disk space: {e}"
        if free < required:
            return f"Not enough free disk space: {free / 1024 ** 3:.1f} GB free, {required / 1024 ** 3:.0f} GB needed."
        return ""


    def preflight(self) -> tuple:
        """
        Everything that would make the boot daemon fail, checked before anything changes

        Returns:
            (detection, "") if the update can run, (None, reason) otherwise.
            Without 'detection.patches', the old root patches only have to be reverted.
        """
        self._pending_needs_coretrust_anchor = False
        if not auto_root_patch_updates_enabled(self.constants):
            return None, "Automatic root patch updates are turned off in Settings."
        reason = self._host_blocker()
        if reason:
            return None, reason

        detection = HardwarePatchsetDetection(self.constants)
        if not detection.patches and detection.available_patchsets:
            return None, "All root patches for this Mac are turned off in 'Configure Patches'."
        if not detection.can_unpatch:
            return None, "The root patches can't be reverted on this Mac right now."
        if self.restart_needs_new_opencore():
            if auto_opencore_updates_enabled(self.constants):
                reason = self._opencore_target()[1]
            else:
                reason = "Automatic OpenCore updates are turned off in Settings"
            if reason:
                return None, (
                    "Wi-Fi now needs the new OpenCore instead of the old root patches, and OpenCore can't be updated "
                    f"automatically: {reason}. Update OpenCore and the root patches together."
                )

        if not detection.patches:
            # Only reverted, like _start_unpatch(): what blocks patching (FileVault, a T2
            # chip, ...) doesn't matter, and nothing is merged into the system volume, so
            # no space is needed
            return detection, ""

        needs_coretrust_oc = self._needs_coretrust_anchor_opencore(detection)
        if needs_coretrust_oc and not self._coretrust_opencore_installed():
            if not self.opencore_outdated():
                return None, (
                    "Root patching now requires OpenCore with CoreTrustAnchor.kext. "
                    "Build and install OpenCore from BridgePatcher, restart, then update the root patches."
                )
            if auto_opencore_updates_enabled(self.constants):
                reason = self._opencore_target()[1]
            else:
                reason = "Automatic OpenCore updates are turned off in Settings"
            if reason:
                return None, (
                    "Root patching now needs the new OpenCore (with CoreTrustAnchor) before updating the root patches, "
                    f"and OpenCore can't be updated automatically: {reason}. Update OpenCore first, restart, then update the root patches."
                )

        blockers = self._blocking_validations(detection.device_properties)
        if needs_coretrust_oc:
            amfi_blocker = HardwarePatchsetValidation.AMFI_ENABLED.replace("Validation: ", "")
            blockers = [b for b in blockers if b != amfi_blocker]
        if blockers:
            return None, "Root patching is not possible right now: " + "; ".join(blockers)
        self._pending_needs_coretrust_anchor = needs_coretrust_oc

        reason = self._free_space_blocker(detection)
        if reason:
            return None, reason

        return detection, ""


    def _install_kdk(self) -> str:
        from ...support import kdk_handler

        logging.info("- Downloading Kernel Debug Kit")
        kdk = kdk_handler.KernelDebugKitObject(self.constants, self.constants.detected_os_build, self.constants.detected_os_version)
        if kdk.success is False:
            return f"Kernel Debug Kit: {kdk.error_msg or 'not available'}"
        download = kdk.retrieve_download()
        if download is None:
            return "" if kdk.success else f"Kernel Debug Kit: {kdk.error_msg or 'not available'}"
        download.download(spawn_thread=False)
        if not download.download_complete:
            return "Kernel Debug Kit: the download did not finish."
        if kdk.validate_kdk_checksum() is False:
            return f"Kernel Debug Kit: {kdk.error_msg or 'checksum validation failed'}"
        # Installed to /Library/Developer/KDKs: the download itself sits in the
        # payloads overlay, which is gone after the restart
        if not kdk_handler.KernelDebugKitUtilities().install_kdk_dmg(Path(self.constants.kdk_download_path)):
            return "Kernel Debug Kit: installing it failed."
        # Root patching installs a KDK it finds there (kdk_merge.py merge()), and after a
        # macOS update it runs in this session: it would install the same one twice
        try:
            Path(self.constants.kdk_download_path).unlink(missing_ok=True)
        except OSError as e:
            logging.info(f"- Failed to remove the downloaded Kernel Debug Kit: {e}")
        return ""


    def _install_metallib(self) -> str:
        from ...support import metallib_handler

        logging.info("- Downloading MetallibSupportPkg")
        metallib = metallib_handler.MetalLibraryObject(self.constants, self.constants.detected_os_build, self.constants.detected_os_version)
        if metallib.success is False:
            return f"MetallibSupportPkg: {metallib.error_msg or 'not available'}"
        download = metallib.retrieve_download()
        if download is None:
            return "" if metallib.success else f"MetallibSupportPkg: {metallib.error_msg or 'not available'}"
        download.download(spawn_thread=False)
        if not download.download_complete:
            return "MetallibSupportPkg: the download did not finish."
        if not metallib.install_metallib():
            return f"MetallibSupportPkg: {metallib.error_msg or 'installing it failed'}"
        return ""


    def prepare_offline_resources(self, detection: HardwarePatchsetDetection) -> str:
        """
        Download and install everything root patching needs from the internet

        Returns:
            str: "" on success, otherwise why not
        """
        properties = detection.device_properties
        missing = [
            name for key, name in (
                (HardwarePatchsetSettings.KERNEL_DEBUG_KIT_MISSING,     "Kernel Debug Kit"),
                (HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_MISSING, "MetallibSupportPkg"),
            ) if properties.get(key) is True
        ]
        if missing:
            # Downloads land in the payloads overlay (constants.kdk_download_path, ...)
            if not self._wait_for_payloads():
                return "Failed to mount BridgePatcher's internal payloads."
            self._progress(f"Downloading {' and '.join(missing)} for the root patch update. This can take a while.")

        if properties.get(HardwarePatchsetSettings.KERNEL_DEBUG_KIT_MISSING) is True:
            error = self._install_kdk()
            if error:
                return error
        if properties.get(HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_MISSING) is True:
            error = self._install_metallib()
            if error:
                return error

        # Ask detection itself, the boot daemon will
        recheck = HardwarePatchsetDetection(self.constants).device_properties
        for missing in (HardwarePatchsetSettings.KERNEL_DEBUG_KIT_MISSING, HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_MISSING):
            if recheck.get(missing) is True:
                return f"{missing.replace('Settings: ', '')} after downloading it."
        return ""


    def _settings_owner_uid(self) -> int:
        try:
            return os.stat(global_settings.SETTINGS_PLIST_PATH).st_uid
        except OSError:
            return os.getuid()


    def _new_state(self, detection: HardwarePatchsetDetection) -> dict:
        manifest = detect.read_root_volume_manifest()
        state = {
            "Format":              STATE_FORMAT,
            "Stage":               Stage.REVERTED,
            "Target Version":      self.constants.patcher_version,
            "PatcherSupportPkg":   self.constants.patcher_support_pkg_version,
            "Previous Version":    _strip_v(utilities.manifest_patcher_version(manifest)) if manifest else "",
            "OS Build":            self.constants.detected_os_build,
            "Created":             datetime.now().isoformat(timespec="seconds"),
            "Attempts":            0,
            # Detected online, with everything: the boot daemon refuses to patch less
            # (offline, detection may keep only the networking patches)
            "Patchsets":           sorted(detection.patches),
            "Settings Owner UID":  self._settings_owner_uid(),
            "Reason":              "",
        }
        if self._pending_needs_coretrust_anchor:
            state["Needs CoreTrustAnchor"] = True
        if mdm.managed_update_setting(self.constants, mdm.AUTO_ROOT_PATCH_UPDATES_POLICY_KEY) is True:
            state["Required By Organization"] = True
        return state


    def _schedule_restart_deadline(self, state: dict) -> None:
        """
        Install and load the restart deadline's LaunchDaemon, raises on failure
        """
        deadline = self._deadline(state)
        # Local time, like datetime.now() everywhere in the state
        self._services.install_auto_root_patch_update_daemon(
            DEADLINE_PATH, DEADLINE_LABEL, DAEMON_LOG,
            argument=DEADLINE_ARGUMENT,
            start_calendar_interval={"Month": deadline.month, "Day": deadline.day, "Hour": deadline.hour, "Minute": deadline.minute},
        )
        self._services.load_launch_daemon(DEADLINE_PATH)
        logging.info(f"- Restart deadline: {deadline:%Y-%m-%d %H:%M}")


    def remove_restart_deadline(self) -> None:
        """
        Never restart the Mac on its own, the prepared update stays staged

        Used while a restart would leave the Mac without Wi-Fi (restart_needs_new_opencore()).
        _offer_restart() schedules a new deadline once the restart can be offered again.
        """
        try:
            self._services.unload_launch_daemon(DEADLINE_LABEL)
        except Exception as e:
            logging.error(f"- Failed to unload {DEADLINE_LABEL}: {e}")
        try:
            self._services.remove_root_owned_file(DEADLINE_PATH)
        except Exception as e:
            logging.error(f"- Failed to remove {DEADLINE_PATH}: {e}")


    def _renew_restart_deadline(self, state: dict) -> dict:
        """
        Schedule the restart deadline again after remove_restart_deadline(), counted from now

        Returns:
            dict: the state with the new deadline
        """
        state = {**state, "Created": datetime.now().isoformat(timespec="seconds")}
        try:
            self._services.install_root_owned_file(STATE_FILE, plistlib.dumps(state))
            self._schedule_restart_deadline(state)
        except Exception as e:
            # The update still finishes at the next restart, only without a deadline
            logging.error(f"- Failed to schedule the restart deadline: {e}")
            logging.exception("Stack Trace:")
            self.remove_restart_deadline()
        return state


    def _stage(self, detection: HardwarePatchsetDetection) -> str:
        """
        Write the state file, install the boot daemon and schedule the restart deadline

        Returns:
            str: "" on success, otherwise why not (and nothing is left behind)
        """
        state = self._new_state(detection)
        try:
            self._services.install_root_owned_file(STATE_FILE, plistlib.dumps(state))
            self._services.install_auto_root_patch_update_daemon(DAEMON_PATH, DAEMON_LABEL, DAEMON_LOG)
            self._schedule_restart_deadline(state)
        except Exception as e:
            logging.error(f"- Failed to stage the automatic root patch update: {e}")
            logging.exception("Stack Trace:")
            self.clear()
            return f"Could not prepare the update: {e}"
        return ""


    def clear(self) -> None:
        """
        Remove the boot daemon, the restart deadline and the state file
        """
        self.remove_restart_deadline()
        for path in (DAEMON_PATH, STATE_FILE):
            try:
                self._services.remove_root_owned_file(path)
            except Exception as e:
                logging.error(f"- Failed to remove {path}: {e}")


    def _revert(self) -> bool:
        from ..sys_patch import PatchSysVolume

        self.constants.root_patcher_succeeded = False
        try:
            PatchSysVolume(self.constants.computer.real_model, self.constants, None).start_unpatch()
        except (Exception, SystemExit):
            # Mounting and blessing the system volume call sys.exit(3) on failure
            logging.error("- Reverting root patches failed")
            logging.exception("Stack Trace:")
            return False
        return self.constants.root_patcher_succeeded is True


    def _restart_with_prompt(self) -> None:
        """
        Restart through loginwindow, so open apps can still save their documents
        """
        try:
            subprocess.run(
                ["/usr/bin/osascript", "-e", 'tell application "loginwindow" to «event aevtrrst»'],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT
            )
        except Exception as e:
            logging.error(f"- Failed to restart: {e}")


    def _notice_once(self, key: str, title: str, message: str) -> None:
        """
        Show a notice once per build, 'key' remembers for which one
        """
        settings = global_settings.GlobalEnviromentSettings()
        if settings.read_property(key) == self.constants.patcher_version:
            return
        settings.write_property(key, self.constants.patcher_version)
        self._notify(title, message)


    def _skip_notice(self, reason: str) -> None:
        """
        Tell the user once per build why the root patches were not updated
        """
        self._notice_once(
            AUTO_ROOT_PATCH_SKIP_NOTICE_KEY,
            "Root Patches Not Updated",
            f"BridgePatcher could not update your root patches automatically:\n\n{reason}\n\n"
            "Your Mac keeps its current root patches. You can update them from BridgePatcher's root patching menu.",
        )


    def _revert_pending(self) -> bool:
        """
        Whether this build already reverted the old root patches, and only the restart is left
        """
        reverted = global_settings.GlobalEnviromentSettings().read_property(AUTO_ROOT_PATCH_REVERTED_KEY)
        if not isinstance(reverted, dict) or reverted.get("Version") != self.constants.patcher_version:
            return False
        return not self._restarted_since(reverted.get("Finished"))


    def update_staged(self) -> bool:
        """
        Whether a prepared root patch update waits for the restart that finishes it
        """
        state = self.load_state()
        return state is not None and state.get("Stage") == Stage.REVERTED and Path(DAEMON_PATH).exists()


    def prepare_root_patch_update(self) -> str:
        """
        Logged-in part of the automatic root patch update, up to the revert

        Doesn't ask for the restart: OpenCore is installed in between (start.py), and
        "Restart Now" would restart before it. Call offer_restart() afterwards.

        Returns:
            str: a RootPatchUpdate value
        """
        if utilities.check_seal() is True or not self.root_patches_outdated():
            return RootPatchUpdate.NOT_NEEDED

        # Already reverted since the last restart, the booted system volume just doesn't
        # show it yet. Holds offline and with the setting turned off meanwhile, too.
        if self.update_staged():
            logging.info("- Automatic root patch update is already prepared, waiting for a restart")
            return RootPatchUpdate.STAGED
        if self._revert_pending():
            logging.info("- Old root patches were already removed, waiting for a restart")
            return RootPatchUpdate.REVERTED

        if not auto_root_patch_updates_enabled(self.constants):
            logging.info("- Automatic root patch updates are turned off")
            return RootPatchUpdate.TURNED_OFF

        # Offline, root patch detection hides what's missing: it keeps only the
        # networking patches and clears "Kernel Debug Kit / MetallibSupportPkg missing"
        # (detect.py _handle_missing_network_connection()). preflight() would then
        # pass, nothing would be downloaded, and the offline boot daemon would install
        # the networking patches alone and report success. Try again at the next login
        # instead - often the network just wasn't up yet, so no notice for this.
        if network_handler.NetworkUtilities().verify_network_connection() is False:
            logging.info("- No internet connection, not updating root patches automatically until the next login")
            return RootPatchUpdate.DEFERRED

        # Held from the checks to the revert: root patching started meanwhile (ex. from
        # the GUI this update was started from) would otherwise run alongside it
        with system_lock.hold("Automatic root patch update") as locked:
            if not locked:
                logging.info("- Another process is changing the system, not updating root patches automatically until the next login")
                return RootPatchUpdate.DEFERRED
            return self._prepare_root_patch_update_locked()


    def _prepare_root_patch_update_locked(self) -> str:
        """
        prepare_root_patch_update() from the checks on, with the system change lock held
        """
        detection, reason = self.preflight()
        if detection is None:
            logging.info(f"- Not updating root patches automatically: {reason}")
            self._skip_notice(reason)
            return RootPatchUpdate.STOPPED

        if not detection.patches:
            logging.info("- This build has no root patches for this Mac, only removing the old ones")
            if not self._revert():
                self._notify_revert_failed()
                return RootPatchUpdate.STOPPED
            logging.info("- Old root patches removed, takes effect at the next restart")
            global_settings.GlobalEnviromentSettings().write_property(AUTO_ROOT_PATCH_REVERTED_KEY, {
                "Version":  self.constants.patcher_version,
                "Finished": datetime.now().isoformat(timespec="seconds"),
            })
            return RootPatchUpdate.REVERTED

        # Prepared without asking: nothing below needs a restart right away, the
        # user is only asked when to restart (see _offer_restart())
        logging.info("- Preparing the automatic root patch update")
        error = self.prepare_offline_resources(detection)
        if error:
            logging.error(f"- Preparing the automatic root patch update failed: {error}")
            # Once per build, like the other reasons: a failed download is tried
            # again at the next login and must not bring up a dialog every time
            self._skip_notice(f"Downloading what the update needs failed: {error}")
            return RootPatchUpdate.STOPPED

        error = self._stage(detection)
        if error:
            self._notify("Root Patches Not Updated", f"{error}\n\nNothing was changed.")
            return RootPatchUpdate.STOPPED

        if not self._revert():
            self.clear()
            self._notify_revert_failed()
            return RootPatchUpdate.STOPPED

        logging.info("- Old root patches removed, the new ones are installed at the next restart")
        return RootPatchUpdate.STAGED


    def _notify_revert_failed(self) -> None:
        self._notify(
            "Root Patches Not Updated",
            "Removing the old root patches failed. Nothing was changed, your Mac keeps its current root patches.",
        )


    def offer_restart(self) -> None:
        """
        Ask for the restart of an update prepare_root_patch_update() staged
        """
        self._offer_restart(self.load_state())


    def offer_revert_restart(self) -> None:
        """
        Ask for the restart after prepare_root_patch_update() only reverted

        No deadline: nothing is left to finish, any later restart does it. Until then
        every login asks again.
        """
        if self._ask(
            f"BridgePatcher {self.constants.patcher_version} needs no root patches on this Mac anymore, "
            "and has removed the old ones. This takes effect when your Mac restarts. "
            "Until then, it keeps working with its current root patches.\n\n"
            "Save your work before restarting.",
            "Later",
            "Restart Now",
        ):
            logging.info("- Restarting to finish removing the old root patches")
            self._restart_with_prompt()
        else:
            logging.info("- User chose to restart later, the old root patches are gone after the next restart")


    @staticmethod
    def _deadline(state: Optional[dict]) -> datetime:
        """
        When "Later" runs out and the Mac restarts on its own (see STATE_MAX_AGE)
        """
        try:
            created = datetime.fromisoformat(str((state or {}).get("Created")))
        except ValueError:
            created = datetime.now()
        return created + STATE_MAX_AGE


    def _deadline_enabled(self, after_macos_update: bool) -> bool:
        """
        Whether the Mac may restart on its own: not if the setting the update belongs to
        was turned off meanwhile
        """
        return auto_root_patch_after_macos_update_enabled(self.constants) if after_macos_update else auto_root_patch_updates_enabled(self.constants)


    def _offer_restart(self, state: Optional[dict]) -> None:
        """
        Ask for the restart that finishes a prepared root patch update

        The user decides when: "Later" keeps the update prepared, and it finishes at
        whatever restart comes next (asked again at every login until then). At the
        latest after STATE_MAX_AGE the Mac restarts on its own (run_deadline_restart()).
        """
        after_macos_update = self.repatched or (state or {}).get("After macOS Update") is True
        deadline_enabled = self._deadline_enabled(after_macos_update)
        if state is not None and not Path(DEADLINE_PATH).exists():
            state = self._renew_restart_deadline(state)
        deadline = self._deadline(state)
        deadline_str = ""
        if deadline_enabled and Path(DEADLINE_PATH).exists():
            deadline_str = f"If it hasn't restarted by {deadline:%Y-%m-%d %H:%M}, it restarts on its own then, after a 10 minute warning."
        if deadline_enabled and datetime.now() >= deadline:
            # The deadline passed while nobody was logged in or the Mac was asleep:
            # don't wait for the next calendar run, restart right away
            logging.info(f"- Restart deadline ({deadline:%Y-%m-%d %H:%M}) passed, restarting to finish the automatic root patch update")
            self._progress("Your Mac restarts now to finish updating the root patches.")
            self._restart_with_prompt()
            return

        if after_macos_update:
            message = (
                "macOS was updated, which removes all root patches. BridgePatcher has installed them again, "
                "and they're used once your Mac restarts.\n\n"
                f"Until then, some hardware (ex. graphics acceleration, Wi-Fi) may not work. {deadline_str}\n\n"
                "Save your work before restarting."
            )
        else:
            message = (
                f"BridgePatcher {self.constants.patcher_version} has prepared the update of your root patches. "
                "It finishes when your Mac restarts:\n"
                "1. the new root patches are installed before the login window shows up\n"
                "2. then your Mac restarts once more on its own\n\n"
                f"Until then, your Mac keeps working with its current root patches. {deadline_str}\n\n"
                "Save your work before restarting. Do not turn off your Mac while it updates."
            )
        if self._ask(message, "Later", "Restart Now"):
            logging.info("- Restarting to finish the automatic root patch update")
            self._restart_with_prompt()
        else:
            logging.info(f"- User chose to restart later, the update finishes at the next restart{f' (at the latest {deadline:%Y-%m-%d %H:%M})' if deadline_str else ''}")


    # ------------------------------------------------------------------
    # Root patches: after a macOS update
    # ------------------------------------------------------------------

    def remember_root_patched_os_build(self) -> None:
        """
        Remember which macOS build runs with root patches, see _macos_update_removed_root_patches()
        """
        # Missing root patches on the same macOS build don't mean that the user reverted them:
        # the automatic update can fail after its revert. See forget_root_patched_os_build().
        if utilities.check_seal() is True or not detect.read_root_volume_manifest():
            return
        settings = global_settings.GlobalEnviromentSettings()
        reverted = settings.read_property(ROOT_PATCHES_REVERTED_BY_USER_KEY)
        if reverted and not self._restarted_since(reverted):
            logging.info("- Root patches were reverted, waiting for a restart")
            return
        if settings.read_property(ROOT_PATCHED_OS_BUILD_KEY) != self.constants.detected_os_build:
            settings.write_property(ROOT_PATCHED_OS_BUILD_KEY, self.constants.detected_os_build)


    def _macos_update_removed_root_patches(self) -> bool:
        """
        Whether the Mac ran another macOS build with root patches, and now runs without any
        """
        remembered = global_settings.GlobalEnviromentSettings().read_property(ROOT_PATCHED_OS_BUILD_KEY)
        return bool(remembered) and remembered != self.constants.detected_os_build and utilities.check_seal() is True


    def _app_and_os_build(self) -> str:
        return f"{self.constants.patcher_version} ({self.constants.detected_os_build})"


    def _wait_for_network(self) -> bool:
        network = network_handler.NetworkUtilities()
        for delay in (*NETWORK_RETRY_DELAYS, None):
            if network.verify_network_connection():
                return True
            if delay is not None:
                time.sleep(delay)
        return False


    def _can_patch_offline(self, detection: HardwarePatchsetDetection) -> bool:
        """
        Whether everything root patching needs is already installed for this macOS build

        Offline, detection also accepts a Kernel Debug Kit or MetallibSupportPkg of a similar
        macOS version. After a macOS update, that's usually the previous version's, and Wi-Fi
        may just not be connected yet: only the ones made for this build count here.
        """
        if detection.requires_network_connection:
            return False

        from ...support import kdk_handler, metallib_handler

        build, os_version = self.constants.detected_os_build, self.constants.detected_os_version
        installed = []
        if detection.device_properties.get(HardwarePatchsetSettings.KERNEL_DEBUG_KIT_REQUIRED) is True:
            installed.append(kdk_handler.KernelDebugKitObject(self.constants, build, os_version, passive=True).kdk_installed_path)
        if detection.device_properties.get(HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_REQUIRED) is True:
            installed.append(metallib_handler.MetalLibraryObject(self.constants, build, os_version, passive=True).metallib_installed_path)
        # Named "KDK_<version>_<build>.kdk" (or .pkg, a backup) and "<version>-<build>"
        return all(re.search(rf"[_-]{re.escape(build)}(\.kdk|\.pkg)?$", Path(path or "").name) for path in installed)


    def _not_repatched(self, reason: str) -> bool:
        """
        Log and remember why the root patches weren't installed again after a macOS update

        Returns:
            bool: always False, repatch_after_macos_update()'s result
        """
        logging.info(f"- Not installing root patches automatically after the macOS update: {reason}")
        self.repatch_error = reason
        return False


    def notify_not_repatched(self) -> None:
        """
        Tell the user once per build, macOS build and reason why the root patches are still missing

        Per reason: being offline at the first login must not hide what blocks it later (ex. FileVault)
        """
        settings = global_settings.GlobalEnviromentSettings()
        build = f"{self._app_and_os_build()}: "
        told = settings.read_property(AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_NOTICE_KEY)
        told = [notice for notice in told if str(notice).startswith(build)] if isinstance(told, list) else []
        if build + self.repatch_error in told:
            return
        settings.write_property(AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_NOTICE_KEY, [*told, build + self.repatch_error])
        self._notify(
            "Root Patches Not Installed",
            f"macOS was updated, which removes all root patches. BridgePatcher could not install them again:\n\n{self.repatch_error}\n\n"
            "Until they're installed, some hardware (ex. graphics acceleration, Wi-Fi) may not work.",
        )


    def repatch_after_macos_update(self) -> bool:
        """
        Install the root patches again after a macOS update removed them

        Doesn't ask for the restart, call offer_restart() afterwards. If it returns False
        because something went wrong, 'repatch_error' says what.

        Returns:
            bool: True if the root patches were installed, and are used from the next restart
        """
        if not self._macos_update_removed_root_patches():
            return False
        if utilities.host_blocks_root_patching(self.constants.computer, self.constants):
            return False
        if not auto_root_patch_after_macos_update_enabled(self.constants):
            logging.info("- Installing root patches automatically after macOS updates is turned off")
            return False
        if global_settings.GlobalEnviromentSettings().read_property(AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_TRIED_KEY) == self._app_and_os_build():
            return self._not_repatched("An earlier attempt on this macOS version did not succeed")

        reason = self._host_blocker()
        if reason:
            return self._not_repatched(reason)
        if not self._helper_available():
            return self._not_repatched("BridgePatcher's privileged helper is not available")
        # Offline, root patch detection hides what's missing, see prepare_root_patch_update()
        if not self._can_patch_offline(HardwarePatchsetDetection(self.constants)) and not self._wait_for_network():
            return self._not_repatched("No internet connection")

        with system_lock.hold("Root patching after a macOS update") as locked:
            if not locked:
                return self._not_repatched("Another BridgePatcher process is changing the system right now")
            return self._repatch_after_macos_update_locked()


    def _repatch_after_macos_update_locked(self) -> bool:
        """
        repatch_after_macos_update() from the checks on, with the system change lock held
        """
        from ..sys_patch import PatchSysVolume

        detection = HardwarePatchsetDetection(self.constants)
        if not detection.patches:
            logging.info("- No root patches needed on this macOS version")
            return False
        if self._needs_coretrust_anchor_opencore(detection):
            return self._not_repatched(
                "Your Mac has to start with this version's OpenCore first (with CoreTrustAnchor.kext). "
                + ("Restart your Mac to continue" if self._coretrust_opencore_installed() else "Build and install OpenCore, and then restart your Mac")
            )
        blockers = self._blocking_validations(detection.device_properties)
        if blockers:
            return self._not_repatched("Root patching is not possible right now: " + "; ".join(blockers))
        reason = self._free_space_blocker(detection)
        if reason:
            return self._not_repatched(reason)
        if not self._wait_for_payloads():
            return self._not_repatched("Failed to mount BridgePatcher's internal payloads")

        self._progress("macOS was updated. BridgePatcher is installing your root patches again, don't turn off your Mac.")
        error = self.prepare_offline_resources(detection)
        if error:
            # Not counted as an attempt: nothing was changed, tried again at the next login
            return self._not_repatched(f"Downloading what root patching needs failed: {error}")

        settings = global_settings.GlobalEnviromentSettings()
        if settings.write_property(AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_TRIED_KEY, self._app_and_os_build()) is False:
            # Without a recorded attempt, a failure would be repeated at every login
            return self._not_repatched("BridgePatcher's settings can't be written")

        utilities.disable_sleep_while_running()
        self.constants.root_patcher_succeeded = False
        patcher = None
        try:
            patcher = PatchSysVolume(self.constants.computer.real_model, self.constants, detection.device_properties)
            patcher.start_patch()
        except (Exception, SystemExit) as e:
            # Mounting and blessing the system volume call sys.exit(3) on failure
            logging.exception("Stack Trace:")
            self.repatch_error = f"Unexpected error: {e}"
        finally:
            utilities.enable_sleep_after_running()

        if self.constants.root_patcher_succeeded is not True:
            reason = getattr(patcher, "failure_reason", "") or self.repatch_error or "Root patching failed"
            if getattr(patcher, "restart_unsafe", False):
                self.repatch_unsafe = True
                self._notify(
                    "Root Patching Failed - Do Not Restart Yet",
                    f"Installing the root patches again after the macOS update failed, and cleanup could not finish:\n\n{reason}\n\n"
                    "Do NOT restart your Mac yet, it might not start afterwards. Save the log file and resolve this first.",
                )
            return self._not_repatched(reason)

        self.repatched = True
        self._stage_repatch_restart(detection)
        return True


    def _stage_repatch_restart(self, detection: HardwarePatchsetDetection) -> None:
        """
        Write the state file for the restart into the new root patches, and schedule its deadline

        The same state the boot daemon leaves behind: handle_previous_run() asks for the
        restart at every login until then, and reports success after it.
        """
        state = {
            **self._new_state(detection),
            "Stage":              Stage.COMPLETED,
            "Patched":            True,
            "After macOS Update": True,
            "Finished":           datetime.now().isoformat(timespec="seconds"),
        }
        try:
            self._services.install_root_owned_file(STATE_FILE, plistlib.dumps(state))
            self._schedule_restart_deadline(state)
        except Exception as e:
            # The root patches are installed, they only need any restart
            logging.error(f"- Failed to schedule the restart into the new root patches: {e}")
            logging.exception("Stack Trace:")
            self.remove_restart_deadline()


    def _waits_for_restart(self, state: Optional[dict]) -> bool:
        """
        Whether 'state' is still waiting for the restart its deadline is for
        """
        if state is None:
            return False
        if state.get("After macOS Update") is True:
            return state.get("Stage") == Stage.COMPLETED and not self._restarted_since(state.get("Finished"))
        # Only in the session that prepared the update: the boot daemon removes its own
        # plist at the next boot, after which there is nothing to restart for
        return state.get("Stage") == Stage.REVERTED and Path(DAEMON_PATH).exists()


    # ------------------------------------------------------------------
    # Root patches: boot daemon
    # ------------------------------------------------------------------

    @classmethod
    def load_state(cls) -> Optional[dict]:
        """
        Read the state file, only if it (and its directory) can only have been
        written by root
        """
        path = Path(STATE_FILE)
        if not path.exists():
            return None
        if not system_lock.path_is_root_only(Path(STATE_DIRECTORY)) or not system_lock.path_is_root_only(path):
            logging.error(f"- Ignoring {STATE_FILE}: not owned by root or writable by others")
            return None
        try:
            state = plistlib.loads(path.read_bytes())
        except Exception as e:
            logging.error(f"- Failed to read {STATE_FILE}: {e}")
            return None
        if not isinstance(state, dict) or state.get("Format") != STATE_FORMAT:
            logging.error(f"- Ignoring {STATE_FILE}: unknown format")
            return None
        return state


    @staticmethod
    def _write_state_as_root(state: dict) -> None:
        """
        Only used by the boot daemon, which runs as root
        """
        Path(STATE_DIRECTORY).mkdir(mode=0o755, parents=True, exist_ok=True)
        fd, temp_path = tempfile.mkstemp(dir=STATE_DIRECTORY, prefix=".state-")
        try:
            with os.fdopen(fd, "wb") as file:
                file.write(plistlib.dumps(state))
            os.chmod(temp_path, 0o644)
            os.replace(temp_path, STATE_FILE)
        except Exception:
            Path(temp_path).unlink(missing_ok=True)
            raise


    def _restore_settings_owner(self, state: dict) -> None:
        """
        Anything this root run wrote to the settings file must stay the user's
        """
        uid = state.get("Settings Owner UID")
        if not isinstance(uid, int) or uid == 0:
            return
        try:
            if Path(global_settings.SETTINGS_PLIST_PATH).exists() and os.stat(global_settings.SETTINGS_PLIST_PATH).st_uid == 0:
                os.chown(global_settings.SETTINGS_PLIST_PATH, uid, -1)
        except OSError as e:
            logging.error(f"- Failed to restore the owner of the settings file: {e}")


    def _finish(self, state: dict, stage: str, reason: str = "") -> None:
        state["Stage"]    = stage
        state["Reason"]   = reason
        state["Finished"] = datetime.now().isoformat(timespec="seconds")
        if reason:
            logging.error(f"- Automatic root patch update {stage}: {reason}")
        try:
            self._write_state_as_root(state)
        except Exception as e:
            logging.error(f"- Failed to write {STATE_FILE}: {e}")
        self._restore_settings_owner(state)


    def _check_state_still_valid(self, state: dict) -> str:
        if state.get("Target Version") != self.constants.patcher_version:
            return f"BridgePatcher changed in between ({state.get('Target Version')} -> {self.constants.patcher_version})."
        if state.get("PatcherSupportPkg") != self.constants.patcher_support_pkg_version:
            return "The PatcherSupportPkg changed in between."
        if state.get("OS Build") != self.constants.detected_os_build:
            return f"macOS changed in between ({state.get('OS Build')} -> {self.constants.detected_os_build})."
        try:
            datetime.fromisoformat(str(state.get("Created")))
        except ValueError:
            return "The update's state is invalid."
        return ""


    def _restart_now(self) -> None:
        """
        Restart after patching. Before login nobody can lose work; if somebody did log
        in meanwhile, ask through their loginwindow instead.
        """
        try:
            console_uid = os.stat("/dev/console").st_uid
        except OSError:
            console_uid = 0

        if console_uid == 0:
            logging.info("- Restarting")
            subprocess.run(["/sbin/shutdown", "-r", "now"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            return

        logging.info("- A user is logged in, asking them to restart")
        subprocess.run(
            ["/bin/launchctl", "asuser", str(console_uid),
             "/usr/bin/osascript", "-e", 'tell application "loginwindow" to «event aevtrrst»'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )


    def run_boot_daemon(self) -> None:
        """
        Boot daemon part of the automatic root patch update (--auto_root_patch_update)
        """
        logging.info("- Automatic root patch update (boot daemon)")
        if os.geteuid() != 0:
            logging.error("- Must run as root (from its LaunchDaemon)")
            return

        # First of all: never run again. launchd already loaded the job for this
        # boot, so removing the plist only stops the next boots from starting it.
        try:
            Path(DAEMON_PATH).unlink(missing_ok=True)
        except OSError as e:
            logging.error(f"- Failed to remove {DAEMON_PATH}: {e}")

        # The restart deadline is no longer needed once the Mac restarted. Never let
        # this cleanup stop the patching below.
        try:
            self._services.unload_launch_daemon(DEADLINE_LABEL)
        except Exception as e:
            logging.error(f"- Failed to unload {DEADLINE_LABEL}: {e}")
        try:
            Path(DEADLINE_PATH).unlink(missing_ok=True)
        except OSError as e:
            logging.error(f"- Failed to remove {DEADLINE_PATH}: {e}")

        state = self.load_state()
        if state is None:
            logging.info("- Nothing to do")
            return
        if state.get("Stage") != Stage.REVERTED:
            logging.info(f"- Stage is {state.get('Stage')}, nothing to do")
            return

        state["Attempts"] = int(state.get("Attempts", 0)) + 1
        state["Stage"]    = Stage.PATCHING
        state["Started"]  = datetime.now().isoformat(timespec="seconds")
        try:
            self._write_state_as_root(state)
        except Exception as e:
            # Without a recorded attempt the loop guard can't work: don't patch
            logging.error(f"- Failed to write {STATE_FILE}: {e}")
            return

        try:
            # Before login, but with auto-login the GUI root patcher can already be
            # started while this patches
            with system_lock.hold("Automatic root patch update (boot daemon)") as locked:
                if not locked:
                    self._finish(state, Stage.FAILED, "Another BridgePatcher process was changing the system while the Mac started up.")
                    return
                self._patch_from_boot_daemon(state)
        except BaseException as e:
            logging.exception("Stack Trace:")
            self._finish(state, Stage.FAILED, f"Unexpected error: {e}")


    def _patch_from_boot_daemon(self, state: dict) -> None:
        from ..sys_patch import PatchSysVolume

        if state["Attempts"] > MAX_ATTEMPTS:
            self._finish(state, Stage.FAILED, "An earlier attempt did not finish.")
            return

        # Not asked from MDM again: the old root patches are already reverted, and if the
        # enrollment can't be read this early, an ignored opt-out would leave the Mac without any
        if state.get("Required By Organization") is not True and not auto_root_patch_updates_enabled():
            self._finish(state, Stage.CANCELLED, "Automatic root patch updates were turned off in Settings.")
            return

        reason = self._check_state_still_valid(state)
        if reason:
            self._finish(state, Stage.FAILED, reason)
            return

        if utilities.check_seal() is False:
            # The revert didn't take effect (or something else patched meanwhile):
            # patching over it is what a revert was required for in the first place
            self._finish(state, Stage.FAILED, "The system volume still has root patches, the revert did not take effect.")
            return

        if not self._wait_for_payloads():
            self._finish(state, Stage.FAILED, f"Failed to mount internal payloads, see {DAEMON_LOG}.")
            return

        detection = HardwarePatchsetDetection(self.constants)

        # Offline, detection can drop everything but the networking patches and clear
        # "Kernel Debug Kit / MetallibSupportPkg missing" with them (detect.py
        # _handle_missing_network_connection()), so the checks below would pass for a
        # partial patch. Compare with what was detected online when the update was staged.
        expected = state.get("Patchsets")
        if not isinstance(expected, list):
            self._finish(state, Stage.FAILED, "The update's state is invalid.")
            return
        left_out = sorted(set(expected) - set(detection.patches))
        if left_out:
            self._finish(state, Stage.FAILED, f"Only part of the root patches could be installed while the Mac starts up, without: {', '.join(left_out)}.")
            return

        if not detection.patches:
            self._finish(state, Stage.COMPLETED, "")
            return
        properties = detection.device_properties
        for missing in (HardwarePatchsetSettings.KERNEL_DEBUG_KIT_MISSING, HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_MISSING):
            if properties.get(missing) is True:
                self._finish(state, Stage.FAILED, f"{missing.replace('Settings: ', '')}, and the internet is not available while the Mac starts up.")
                return
        if not detection.can_patch:
            detection.detailed_errors()
            blockers = self._blocking_validations(properties)
            self._finish(state, Stage.FAILED, "Root patching is not possible: " + ("; ".join(blockers) or "see the log"))
            return

        utilities.disable_sleep_while_running()
        self.constants.root_patcher_succeeded = False
        PatchSysVolume(self.constants.computer.real_model, self.constants, properties).start_patch()

        if self.constants.root_patcher_succeeded is not True:
            # No new snapshot was sealed: the Mac stays on Apple's snapshot
            self._finish(state, Stage.FAILED, f"Root patching failed, see {DAEMON_LOG}.")
            return

        # A new snapshot waits for the restart: handle_previous_run() only reports
        # success once it's booted
        state["Patched"] = True
        self._finish(state, Stage.COMPLETED, "")
        self._restart_now()


    def run_deadline_restart(self) -> None:
        """
        Restart deadline (--auto_root_patch_restart): "Later" ran out, restart the Mac
        so the boot daemon finishes the update

        Warns the logged-in user first, restarts through their loginwindow so apps can
        still save, and forces the restart only if that didn't happen in time.
        """
        logging.info("- Automatic root patch update (restart deadline)")
        if os.geteuid() != 0:
            logging.error("- Must run as root (from its LaunchDaemon)")
            return

        state = self.load_state()
        if not self._waits_for_restart(state):
            logging.info("- No prepared update waits for a restart, nothing to do")
            return
        after_macos_update = state.get("After macOS Update") is True
        if not self._deadline_enabled(after_macos_update):
            # Cancelled by the boot daemon at the next restart, see the Settings warning
            logging.info("- Automatic root patch updates were turned off, not restarting")
            return
        deadline = self._deadline(state)
        if datetime.now() < deadline:
            logging.info(f"- Restart deadline is {deadline:%Y-%m-%d %H:%M}, not yet")
            return

        try:
            console_uid = os.stat("/dev/console").st_uid
        except OSError:
            console_uid = 0

        if console_uid == 0:
            logging.info("- Nobody is logged in, restarting")
            subprocess.run(["/sbin/shutdown", "-r", "now"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            return

        logging.info(f"- Restart deadline reached, restarting in {DEADLINE_WARNING_SECONDS // 60} minutes")
        message = subprocess_wrapper.applescript_quote(
            ("BridgePatcher installed your root patches again after a macOS update" if after_macos_update else "BridgePatcher prepared the update of your root patches")
            + f" {STATE_MAX_AGE.days} days ago, and your Mac hasn't restarted since.\n\n"
            f"Your Mac restarts in {DEADLINE_WARNING_SECONDS // 60} minutes to finish the update. Save your work now."
        )
        icon_clause = subprocess_wrapper.applescript_icon_clause(self.constants.app_icon_path)
        try:
            subprocess.run(
                ["/bin/launchctl", "asuser", str(console_uid), "/usr/bin/osascript", "-e",
                 f'display dialog "{message}" with title "BridgePatcher" buttons {{"Restart Now"}} default button "Restart Now"'
                 f'{icon_clause} giving up after {DEADLINE_WARNING_SECONDS}'],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=DEADLINE_WARNING_SECONDS + 60
            )
        except subprocess.TimeoutExpired:
            pass

        self._restart_now()
        # Still running after the grace period: an app or the user kept loginwindow
        # from restarting. Restart anyway, the update must not wait any longer.
        time.sleep(DEADLINE_GRACEFUL_SECONDS)
        logging.info("- The Mac didn't restart through loginwindow, forcing the restart")
        subprocess.run(["/sbin/shutdown", "-r", "now"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


    # ------------------------------------------------------------------
    # Login: report what the boot daemon did
    # ------------------------------------------------------------------

    @staticmethod
    def _restarted_since(timestamp) -> bool:
        """
        Whether the Mac booted after 'timestamp' (local time, isoformat)

        Unknown counts as restarted: waiting for a restart that already happened would
        ask for it at every login.
        """
        try:
            finished = datetime.fromisoformat(str(timestamp))
            output = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.boottime"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, check=False).stdout.decode("utf-8", errors="replace")
        except (ValueError, OSError, subprocess.SubprocessError) as e:
            logging.info(f"- Could not tell when the Mac last booted: {e}")
            return True
        match = re.search(r"sec = (\d+)", output)
        if match is None:
            logging.info(f"- Could not tell when the Mac last booted: {output.strip()}")
            return True
        # 'finished' is local time, like every timestamp in the state
        return int(match.group(1)) > finished.timestamp()


    @staticmethod
    def _boot_daemon_running() -> bool:
        try:
            output = subprocess.run(["/bin/ps", "-axo", "command="], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10).stdout
        except Exception:
            return False
        return any(DAEMON_ARGUMENT in line for line in output.decode("utf-8", errors="replace").splitlines())


    def handle_previous_run(self, open_root_patcher: Callable[[], None] = None) -> bool:
        """
        Called at login: report the outcome of the boot daemon and clean up

        Returns:
            bool: True while an automatic root patch update is in progress or just
                  failed - the auto patcher must not offer root patching on its own then.
                  False as well while a prepared one still needs the new OpenCore.
        """
        if not Path(STATE_FILE).exists() and not Path(DAEMON_PATH).exists() and not Path(DEADLINE_PATH).exists():
            return False

        state = self.load_state()
        if state is None:
            # Unreadable or not ours: nothing to act on, but don't leave a daemon behind
            if not self._boot_daemon_running():
                self.clear()
            return False

        stage = state.get("Stage")
        if stage in (Stage.REVERTED, Stage.PATCHING):
            if self._boot_daemon_running():
                logging.info("- Automatic root patch update is still running")
                return True
            if self.update_staged():
                if self.restart_needs_new_opencore():
                    # start.py tries to install OpenCore again before it offers the restart
                    logging.info("- Automatic root patch update waits for the new OpenCore")
                    return False
                logging.info("- Automatic root patch update waits for a restart")
                self._offer_restart(state)
                return True
            # Neither running nor scheduled: it died
            stage = Stage.FAILED
            state["Reason"] = state.get("Reason") or "The update stopped before it finished."

        if stage == Stage.COMPLETED and state.get("Patched") is True:
            # The boot daemon's restart can be cancelled (a user logged in meanwhile):
            # until the new snapshot is booted, the Mac runs on Apple's, and the auto
            # patcher must not offer root patching on top of the update
            booted_version = _strip_v(utilities.manifest_patcher_version(detect.read_root_volume_manifest()))
            if booted_version != state.get("Target Version"):
                if not self._restarted_since(state.get("Finished")):
                    logging.info("- Root patches were updated, the restart into them is still pending")
                    if state.get("After macOS Update") is True:
                        self._offer_restart(state)
                        return True
                    if self._ask(
                        f"BridgePatcher has updated your root patches to {state.get('Target Version')}. "
                        "They're used once your Mac restarts.\n\nSave your work before restarting.",
                        "Later",
                        "Restart Now",
                    ):
                        self._restart_with_prompt()
                    return True
                stage = Stage.FAILED
                state["Reason"] = "Your Mac restarted, but not into the updated root patches."

        self.clear()

        if (
            stage == Stage.FAILED
            and state.get("OS Build") != self.constants.detected_os_build
            and auto_root_patch_after_macos_update_enabled(self.constants)
            and self._macos_update_removed_root_patches()
        ):
            # macOS was updated before the update finished: repatch_after_macos_update()
            # installs the root patches for the new macOS build
            logging.info(f"- Automatic root patch update was interrupted by a macOS update: {state.get('Reason')}")
            return False

        if stage == Stage.COMPLETED and state.get("After macOS Update") is True:
            self._notify("Root Patches Installed", "Your root patches were installed again after the macOS update.")
            return False

        if stage == Stage.COMPLETED:
            self._notify("Root Patches Updated", f"Your root patches were updated to BridgePatcher {state.get('Target Version')}.")
            return False

        reason = state.get("Reason") or "Unknown error."
        if stage == Stage.CANCELLED:
            message = f"The automatic root patch update was cancelled:\n\n{reason}\n\nYour Mac runs without root patches right now."
        else:
            message = (
                f"The automatic root patch update failed:\n\n{reason}\n\n"
                "Your Mac was left without root patches, which it always boots with - "
                "only some hardware (ex. graphics acceleration, Wi-Fi) may not work until it is patched again."
            )
        logging.error(f"- {message}")
        if self._ask(f"{message}\n\nWould you like to open BridgePatcher's root patcher now?", "Not Now", "Open Root Patcher"):
            if open_root_patcher is not None:
                open_root_patcher()
        return True
