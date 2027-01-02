"""
start.py: Start automatic patching of host
"""

import wx
import wx.html2

import logging
import plistlib
import subprocess
import webbrowser

from pathlib import Path

from packaging import version

from ... import constants

from ...wx_gui import (
    gui_entry,
    gui_support,
    gui_update
)
from ...support import (
    utilities,
    updates,
    global_settings,
    network_handler,
    notifications,
    subprocess_wrapper,
    endpoint_health,
    mdm,
)
from ..patchsets import (
    HardwarePatchsetDetection,
    HardwarePatchsetValidation
)
from .auto_update import (
    AutomaticUpdates,
    RootPatchUpdate,
    AUTO_OPENCORE_INSTALLED_KEY,
)


# Installed by the PKG (ci_tooling/build_modules/package.py), see
# support/arguments.py _check_updates_handler()
UPDATE_CHECK_AGENT_PATH: str = "/Library/LaunchAgents/com.bridgepatcher.bridgepatcher.update-check.plist"


class StartAutomaticPatching:
    """
    Start automatic patching of host
    """

    def __init__(self, global_constants: constants.Constants):
        self.constants: constants.Constants = global_constants
        # Why the automatic OpenCore update didn't happen, shown in the outdated OpenCore prompt
        self._opencore_error: str = ""
        # The old root patches are already reverted and the next boot needs the new OpenCore:
        # the outdated OpenCore prompt must be shown
        self._opencore_required: bool = False
        # Whether AutomaticUpdates confirmed this build's (or a newer) OpenCore is
        # already installed on the target EFI waiting for a reboot
        self._opencore_ready: bool = False
        # True when OpenCore was deferred because old root patches should be updated first
        self._opencore_wait_for_root_patches: bool = False


    def start_auto_patch(self):
        """
        Initiates automatic patching

        Auto Patching's main purpose is to try and tell the user they're missing root patches
        New users may not realize OS updates remove our patches, so we try and run when nessasary

        Conditions for running:
            - Verify running GUI (TUI users can write their own scripts)
            - Verify the Snapshot Seal is intact (if not, assume user is running patches)
            - Verify this model needs patching (if not, assume user upgraded hardware and BridgePatcher was not removed)
            - Verify there are no updates for BridgePatcher (ensure we have the latest patch sets), unless the user
              chose "Update Later"

        If all these tests pass, start Root Patcher

        After an update of BridgePatcher itself, OpenCore and the root patches are
        brought up to date automatically (see auto_update.py), unless turned off in
        Settings > App.

        After a macOS update, the root patches are installed again the same way, unless
        turned off in Settings > Software updates. The prompt below is the fallback.

        """

        logging.info("- Starting Automatic Patching")
        if self.constants.wxpython_variant is False:
            logging.info("- Auto Patch option is not supported on TUI, please use GUI")
            return

        automatic = AutomaticUpdates(self.constants)
        automatic.remember_root_patched_os_build()

        # Report what the automatic root patch update did at boot. While one is in
        # progress (or just failed and was reported), offering root patching on top
        # of it would only get in its way.
        if automatic.handle_previous_run(open_root_patcher=self._open_root_patcher) is True:
            return

        # Not while a prepared root patch update waits for the new OpenCore: the boot
        # daemon only finishes it with the build that prepared it
        if not automatic.update_staged() and self._check_for_updates() is True:
            return

        # Before anything below returns early or offers a restart
        if automatic.update_t2_wifi_firmware():
            notifications.post(
                self.constants,
                "Wi-Fi Firmware Installed",
                "The Wi-Fi firmware for your Mac was installed automatically. "
                "Restart your Mac for Wi-Fi to use it."
            )

        # Root patches first: OpenCore is only installed on its own once the next boot
        # can't meet the previous build's root patches (auto_update.py, step 3).
        # OpenCore-only setups (no root patches installed) get NOT_NEEDED.
        root_patch_update = automatic.prepare_root_patch_update()
        if root_patch_update == RootPatchUpdate.DEFERRED:
            # Offline: OpenCore waits for the root patches, both are tried again at
            # the next login. No OpenCore prompt either, it would come up every login.
            return

        if automatic.opencore_outdated():
            # A notification, not a dialog: a dialog blocked the restart prompt below
            # until the user clicked OK, so the update wasn't really automatic
            if automatic.update_opencore(root_patch_update):
                notifications.post(
                    self.constants,
                    "OpenCore Updated",
                    f"OpenCore was updated to {self.constants.patcher_version} automatically. "
                    "Restart your Mac for the update to take effect."
                )
            elif automatic.opencore_failed:
                notifications.post(
                    self.constants,
                    "OpenCore Not Updated",
                    f"OpenCore could not be updated automatically: {automatic.opencore_error}. See the log for details."
                )
        self._opencore_error = automatic.opencore_error
        self._opencore_ready = automatic.opencore_ready()
        self._opencore_wait_for_root_patches = getattr(automatic, "opencore_wait_for_root_patches", False)

        if root_patch_update == RootPatchUpdate.STAGED:
            # After the OpenCore update: "Restart Now" restarts right away
            if not automatic.restart_needs_new_opencore():
                automatic.offer_restart()
                return
            automatic.remove_restart_deadline()
        if root_patch_update == RootPatchUpdate.REVERTED and automatic.opencore_ready():
            automatic.offer_revert_restart()
            return
        if root_patch_update in (RootPatchUpdate.STAGED, RootPatchUpdate.REVERTED):
            # Restarting with the old OpenCore could leave the Mac without Wi-Fi: goes on
            # to the OpenCore prompt below instead, which says why
            self._opencore_required = True
            self._opencore_error = (
                f"{self._opencore_error or 'Automatic OpenCore updates are turned off'}. The old root patches are already removed, "
                "so install the new OpenCore before you restart. Otherwise some hardware (ex. Wi-Fi) may stop working"
            )
        # TURNED_OFF / STOPPED: the old root patches stay active. The seal is broken, so
        # this goes on to the OpenCore prompt below (_determine_if_versions_match()),
        # which says why OpenCore wasn't updated automatically.

        if utilities.check_seal() is True:
            if automatic.repatch_after_macos_update():
                automatic.offer_restart()
                return
            if automatic.repatch_unsafe:
                return

            logging.info("- Detected Snapshot seal intact, detecting patches")
            patches = HardwarePatchsetDetection(self.constants).device_properties
            if not any(not patch.startswith("Settings") and not patch.startswith("Validation") and patches[patch] is True for patch in patches):
                patches = {}
            if patches:
                logging.info("- Detected applicable patches, determining whether possible to patch")
                if patches[HardwarePatchsetValidation.PATCHING_NOT_POSSIBLE] is True:
                    logging.info("- Cannot run patching")
                    if automatic.repatch_error:
                        automatic.notify_not_repatched()
                    return

                logging.info("- Determined patching is possible, checking for BridgePatcher updates")
                patch_string = ""
                for patch in patches:
                    if patches[patch] is True and not patch.startswith("Settings") and not patch.startswith("Validation"):
                        patch_string += f"- {patch}\n"

                logging.info("- No new binaries found on Github, proceeding with patching")

                warning_str = ""
                if network_handler.NetworkUtilities(self.constants.update_releases_api_url).verify_network_connection() is False:
                    warning_str = (
                        "\n\nWARNING: We're unable to verify whether there are any new releases of BridgePatcher on Github. "
                        "Be aware that you may be using an outdated version for this OS. If you're unsure, verify on Github "
                        f"that BridgePatcher {self.constants.patcher_version} is the latest official release"
                    )

                # The automatic installation (auto_update.py) was tried and didn't happen: say why
                failure_str = ""
                if automatic.repatch_error:
                    failure_str = f"They could not be installed automatically: {automatic.repatch_error.rstrip('.')}. See the log for details.\n\n"

                dialog_message = (
                    "BridgePatcher has detected you're running without Root Patches, and would like to install them.\n\n"
                    "macOS wipes all root patches during OS installs and updates, so they need to be reinstalled.\n\n"
                    f"{failure_str}"
                    f"Following Patches have been detected for your system: \n{patch_string}\n"
                    f"Would you like to apply these patches?{warning_str}"
                )
                if self._show_confirm_dialog(dialog_message, "missing root patches"):
                    gui_entry.EntryPoint(self.constants).start(entry=gui_entry.SupportedEntryPoints.SYS_PATCH, start_patching=True)
                return

            else:
                logging.info("- No patches detected")
        else:
            logging.info("- Detected Snapshot seal not intact, skipping")

        if self._determine_if_versions_match():
            self._determine_if_boot_matches()


    def _show_confirm_dialog(self, message: str, context: str) -> bool:
        """
        Show an AppleScript confirmation dialog, safely escaping the message,
        omitting the icon clause if missing, and logging non-cancel failures.
        """
        quoted = subprocess_wrapper.applescript_quote(message)
        icon_clause = subprocess_wrapper.applescript_icon_clause(self.constants.app_icon_path)
        args = [
            "/usr/bin/osascript",
            "-e",
            f'display dialog "{quoted}"{icon_clause}',
        ]
        try:
            output = subprocess.run(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
        except Exception as e:
            logging.error(f"- Failed to show {context} dialog: {e}")
            return False
        if output.returncode == 0:
            return True
        detail = (output.stdout or b"").decode("utf-8", errors="replace").strip()
        if "(-128)" in detail:
            logging.info(f"- User dismissed {context} dialog")
        else:
            logging.error(f"- {context} dialog failed (exit {output.returncode}): {detail or 'no output'}")
        return False


    def _open_root_patcher(self) -> None:
        gui_entry.EntryPoint(self.constants).start(entry=gui_entry.SupportedEntryPoints.SYS_PATCH_MENU)


    def _check_for_updates(self) -> bool:
        """
        Check whether a newer patcher build exists and prompt the user if so

        Mirrors wx_gui/gui_main_menu.py's _check_for_updates():
        - a failing update check can never abort auto patching
        - the remote version is re-validated locally instead of being trusted
        - every network call has a timeout

        Returns:
            bool: True if the update is being installed or looked at (caller stops), False to
                  continue patching, also after "Update Later"
        """

        try:
            checker = updates.CheckBinaryUpdates(self.constants)
            update_dict = checker.check_binary_updates()
        except Exception as e:
            # CheckBinaryUpdates() can raise before it ever returns a dict
            # (InvalidVersion/AssertionError on an unparsable patcher_version,
            # the privileged helper permission repair, ...). None of that may
            # take the auto patcher down - its job is reinstalling root patches,
            # not checking for updates. The "unable to verify releases" warning
            # further down in start_auto_patch() already covers this case.
            logging.error(f"- Update check failed: {e}")
            logging.exception("Stack Trace:")
            return False

        if not update_dict:
            if checker.unsupported_version:
                updates.notify_unsupported_version(self.constants, checker.unsupported_version)
            logging.info(f"- No update available ({checker.last_error if checker.last_error else 'already on the latest version'})")
            return False

        remote_version_str = str(update_dict["Version"])
        local_version_str  = self.constants.patcher_version

        try:
            if version.parse(remote_version_str) <= version.parse(local_version_str):
                logging.info(f"- Already up to date (Local: {local_version_str}, Remote: {remote_version_str})")
                return False
        except version.InvalidVersion:
            # "Version" is derived from a GitHub release tag, i.e. remote input.
            # gui_main_menu.py still prompts here when the two strings differ;
            # the auto patcher deliberately does not - offering a download based
            # on a version we cannot even parse is the one case worth skipping.
            logging.error(f"- Unparsable version (Local: {local_version_str}, Remote: {remote_version_str}), skipping update prompt")
            return False

        logging.info(f"- Found new version: {remote_version_str}")

        if self._update_installed_in_background(update_dict):
            # The update-check LaunchAgent (also started at login) opens the patcher,
            # which installs this update without asking. Asking here as well put a
            # second "Update Now?" dialog on top of an update already being installed.
            # The new build updates OpenCore and the root patches on its own once it's
            # installed (--update_installed, gui_main_menu.py _start_automatic_updates()).
            logging.info("- Installed automatically by the background update check, leaving it to that")
            return True

        updates.notify_new_version(self.constants, remote_version_str)
        if self._show_update_dialog(update_dict, remote_version_str):
            return True
        # Otherwise root patches stay missing after a macOS update for as long as the user waits
        logging.info("- User chose to update later, continuing with this version")
        return False


    def _update_installed_in_background(self, update_dict: dict) -> bool:
        """
        Whether the background update check installs this update without asking

        Same conditions as the main menu's automatic install (gui_main_menu.py
        _check_for_updates(), 'ask_first'), which is what that check ends up in.
        """
        if self.constants.launcher_script is not None:
            return False
        if update_dict.get("ChannelSwitch", False):
            return False
        if not mdm.auto_app_updates_enabled(self.constants) and not endpoint_health.updates_forced():
            return False
        return Path(UPDATE_CHECK_AGENT_PATH).exists()


    def _fetch_changelog(self, remote_version_str: str, sha256: str = None, asset: str = None) -> str:
        """
        Fetch the release notes for the version we are about to offer

        Parameters:
            remote_version_str (str): Version reported by the update check

        Returns:
            str: Markdown changelog, or a fallback notice on any failure
        """

        fallback = """## Unable to fetch changelog\n\nPlease check the Github page for more information about this release."""

        # updates.py picks the highest version across /releases (pre-releases
        # included), so /releases/latest can point at a different release than
        # the one we are offering. Match the tag instead of assuming "latest".
        api_url = self.constants.update_releases_api_url

        try:
            response = network_handler.NetworkUtilities().get(
                api_url,
                headers=updates.RELEASES_HEADERS,
                timeout=10,
            )
            releases = response.json()
        except Exception as e:
            # Includes the JSON decode error from NetworkUtilities.get()'s empty
            # Response() fallback, and GitHub's rate limit body.
            logging.error(f"- Failed to fetch changelog: {e}")
            return fallback

        if not isinstance(releases, list):
            return fallback

        for release in releases:
            tag = release.get("tag_name")
            if not tag:
                continue
            try:
                if version.parse(tag) != version.parse(remote_version_str):
                    continue
            except version.InvalidVersion:
                continue

            return updates.changelog_from_release_notes(updates.release_notes(release), sha256, asset) or fallback

        return fallback


    def _show_update_dialog(self, update_dict: dict, remote_version_str: str) -> bool:
        """
        Display the update prompt

        Duplicate of gui_main_menu.py's on_update() - keep both in sync.

        Returns:
            bool: False if the user chose "Update Later"
        """

        # Auto patching runs outside the GUI, so there is no wx.App yet. Keep a
        # reference on self; letting it be collected takes the dialog with it.
        if wx.GetApp() is None:
            self._wx_app = wx.App()

        ID_GITHUB = wx.NewIdRef() if hasattr(wx, "NewIdRef") else wx.NewId()
        ID_UPDATE = wx.NewIdRef() if hasattr(wx, "NewIdRef") else wx.NewId()
        ID_OLDER  = wx.NewIdRef() if hasattr(wx, "NewIdRef") else wx.NewId()
        older_releases = updates.older_versions_offered(self.constants, update_dict)
        older_release = None

        changelog_html = gui_support.changelog_html(
            self._fetch_changelog(remote_version_str, update_dict.get("SHA256"), update_dict.get("Name"))
        )

        frame = wx.Dialog(None, -1, title="", size=(650, 500))
        try:
            frame.SetMinSize((650, 500))
            frame.SetWindowStyle(wx.STAY_ON_TOP)
            panel = wx.Panel(frame)

            title_text = wx.StaticText(panel, label=f"A new version of {self.constants.patcher_name} is available!")
            description = wx.StaticText(panel, label=f"{self.constants.patcher_name} {remote_version_str} is now available - You have {self.constants.patcher_version_label}. Would you like to update?")
            title_text.SetFont(gui_support.font_factory(19, wx.FONTWEIGHT_BOLD))
            description.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_NORMAL))
            # Ohne Wrap() ragt der Text bei langen Versions-/Produktnamen ueber die
            # feste Dialogbreite hinaus und wird abgeschnitten (Commit 573d55e).
            description.Wrap(600)

            self.web_view = wx.html2.WebView.New(panel, style=wx.BORDER_SUNKEN)
            network_handler.set_web_view_user_agent(self.web_view, "release notes view's")
            self.web_view.SetPage(changelog_html, "")
            self.web_view.Bind(wx.html2.EVT_WEBVIEW_NEWWINDOW, self._onWebviewNav)
            self.web_view.EnableContextMenu(False)

            close_button = gui_support.Button(panel, label="Update Later")
            close_button.Bind(wx.EVT_BUTTON, lambda event: frame.EndModal(wx.ID_CANCEL))
            def on_older_version(event: wx.Event) -> None:
                # Cancelling returns to this dialog
                nonlocal older_release
                install, older_release = gui_update.pick_older_version(frame, self.constants, older_releases)
                if install:
                    frame.EndModal(ID_OLDER if older_release else ID_UPDATE)

            view_button = gui_support.Button(panel, ID_GITHUB, label="View on GitHub")
            view_button.Bind(wx.EVT_BUTTON, lambda event: frame.EndModal(ID_GITHUB))
            install_button = gui_support.Button(panel, label="Update Now")
            install_button.Bind(wx.EVT_BUTTON, lambda event: frame.EndModal(ID_UPDATE))
            install_button.SetDefault()

            buttonsizer = wx.BoxSizer(wx.HORIZONTAL)
            buttonsizer.Add(close_button,   0, wx.ALIGN_CENTRE | wx.RIGHT, 5)
            buttonsizer.AddStretchSpacer(1)  # push "Update Later" to the far left
            if older_releases:
                older_button = gui_support.Button(panel, ID_OLDER, label="Older Versions...")
                older_button.Bind(wx.EVT_BUTTON, on_older_version)
                buttonsizer.Add(older_button, 0, wx.ALIGN_CENTRE | wx.LEFT | wx.RIGHT, 5)
            buttonsizer.Add(view_button,    0, wx.ALIGN_CENTRE | wx.LEFT | wx.RIGHT, 5)
            buttonsizer.Add(install_button, 0, wx.ALIGN_CENTRE | wx.LEFT, 5)

            sizer = wx.BoxSizer(wx.VERTICAL)
            sizer.Add(title_text,  0, wx.ALIGN_CENTRE | wx.TOP, 20)
            sizer.Add(description, 0, wx.ALIGN_CENTRE | wx.BOTTOM, 20)
            sizer.Add(self.web_view, 1, wx.EXPAND | wx.LEFT | wx.RIGHT, 10)
            sizer.Add(buttonsizer, 0, wx.EXPAND | wx.ALL, 20)
            panel.SetSizer(sizer)
            frame.Centre()

            result = frame.ShowModal()
        finally:
            frame.Destroy()

        if result == ID_GITHUB:
            webbrowser.open(update_dict["Github Link"])
        elif result == ID_UPDATE:
            gui_entry.EntryPoint(self.constants).start(entry=gui_entry.SupportedEntryPoints.UPDATE_APP)
        elif result == ID_OLDER:
            gui_entry.EntryPoint(self.constants).start(
                entry=gui_entry.SupportedEntryPoints.UPDATE_APP,
                entry_arguments={
                    "url": older_release["Link"],
                    "version_label": str(older_release["Version"]),
                    "changelog": older_release["Changelog"],
                    "sha256": older_release["SHA256"],
                }
            )
        else:
            return False
        return True


    def _onWebviewNav(self, event):
        network_handler.open_web_link(event.GetURL(), "release notes")


    def _determine_if_versions_match(self):
        """
        Determine if the booted version of BridgePatcher matches the installed version

        ie. Installed app is 0.2.0, but EFI version is 0.1.0

        Returns:
            bool: True if versions match, False if not
        """

        logging.info("- Checking booted vs installed BridgePatcher Build")
        if self.constants.computer.booted_patcher_version is None:
            logging.info("- Booted version not found")
            return True

        if self.constants.computer.booted_patcher_version == self.constants.patcher_version:
            logging.info("- Versions match")
            return True

        # Installed automatically already (auto_update.py) or already on the target EFI
        # waiting for a reboot (e.g. a manually installed build of the same or newer version)
        if getattr(self, "_opencore_ready", False) or global_settings.GlobalEnviromentSettings().read_property(AUTO_OPENCORE_INSTALLED_KEY) == self.constants.patcher_version:
            logging.info("- OpenCore of this build (or newer) is already installed, waiting for a restart")
            return True

        if self.constants.special_build is True and self._opencore_required is False:
            # Version doesn't match and we're on a special build
            # Special builds don't have good ways to compare versions
            logging.info("- Special build detected, assuming installed is older")
            return False

        # Check if installed version is newer than booted version
        if updates.CheckBinaryUpdates(self.constants).check_if_newer(self.constants.computer.booted_patcher_version):
            logging.info("- Installed version is newer than booted version")
            return True

        # computer.booted_patcher_version is read out of the BridgePatcher-Version NVRAM variable (OCLP-Version on EFIs from before the rename), i.e. it is
        # whatever the booted EFI put there - fully controlled by whoever built it.
        # _show_confirm_dialog() passes the full message through applescript_quote().
        booted_version = self.constants.computer.booted_patcher_version
        installed_version = self.constants.patcher_version

        # The automatic update (auto_update.py) was tried and didn't happen: say why,
        # instead of looking like the ordinary manual prompt
        failure_str = ""
        if self._opencore_error:
            failure_str = f"\n\nOpenCore could not be updated automatically: {self._opencore_error}. See the log for details."

        prompt_question = (
            "Would you still like to update the OpenCore bootloader now?"
            if self._opencore_wait_for_root_patches
            else "Would you like to update the OpenCore bootloader?"
        )
        dialog_message = (
            f"BridgePatcher has detected that you are booting {'a different' if self.constants.special_build else 'an outdated'} OpenCore build\n"
            f"- Booted: {booted_version}\n"
            f"- Installed: {installed_version}{failure_str}\n\n"
            f"{prompt_question}"
        )
        if self._show_confirm_dialog(dialog_message, "outdated OpenCore"):
            logging.info("- Launching GUI's Build/Install menu")
            self.constants.start_build_install = True
            gui_entry.EntryPoint(self.constants).start(entry=gui_entry.SupportedEntryPoints.BUILD_OC)

        return False


    def _determine_if_boot_matches(self):
        """
        Determine if the boot drive matches the macOS drive
        ie. Booted from USB, but macOS is on internal disk

        Goal of this function is to determine whether the user
        is using a USB drive to Boot OpenCore but macOS does not
        reside on the same drive as the USB.

        If we determine them to be mismatched, notify the user
        and ask if they want to install to install to disk.
        """

        logging.info("- Determining if macOS drive matches boot drive")

        should_notify = global_settings.GlobalEnviromentSettings().read_property("AutoPatch_Notify_Mismatched_Disks")
        if should_notify is False:
            logging.info("- Skipping due to user preference")
            return
        if self.constants.host_is_hackintosh is True:
            logging.info("- Skipping due to hackintosh")
            return
        if not self.constants.booted_oc_disk:
            logging.info("- Failed to find disk OpenCore launched from")
            return

        root_disk = self.constants.booted_oc_disk.strip("disk")
        root_disk = "disk" + root_disk.split("s")[0]

        logging.info(f"  - Boot Drive: {self.constants.booted_oc_disk} ({root_disk})")
        macOS_disk = utilities.get_disk_path()
        logging.info(f"  - macOS Drive: {macOS_disk}")
        physical_stores = utilities.find_apfs_physical_volume(macOS_disk)
        logging.info(f"  - APFS Physical Stores: {physical_stores}")

        disk_match = False
        for disk in physical_stores:
            if root_disk in disk:
                logging.info(f"- Boot drive matches macOS drive ({disk})")
                disk_match = True
                break

        if disk_match is True:
            return

        # Check if OpenCore is on a USB drive
        logging.info("- Boot Drive does not match macOS drive, checking if OpenCore is on a USB drive")

        disk_info = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", root_disk], stdout=subprocess.PIPE).stdout)
        try:
            if disk_info["Ejectable"] is False:
                logging.info("- Boot Disk is not removable, skipping prompt")
                return

            logging.info("- Boot Disk is ejectable, prompting user to install to internal")

            dialog_message = (
                "BridgePatcher has detected that you are booting OpenCore from an USB or External drive.\n\n"
                "If you would like to boot your Mac normally without a USB drive plugged in, you can install OpenCore to the internal hard drive.\n\n"
                "Would you like to launch BridgePatcher and install to disk?"
            )
            if self._show_confirm_dialog(dialog_message, "external OpenCore drive"):
                logging.info("- Launching GUI's Build/Install menu")
                self.constants.start_build_install = True
                gui_entry.EntryPoint(self.constants).start(entry=gui_entry.SupportedEntryPoints.BUILD_OC)

        except KeyError:
            logging.info("- Unable to determine if boot disk is removable, skipping prompt")
