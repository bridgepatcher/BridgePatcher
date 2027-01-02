"""
gui_sys_patch_start.py: Root Patching Frame
"""

import wx
import sys
import time
import logging
import traceback
import threading
import subprocess

from .. import constants

from ..datasets import os_data

from ..support import (
    kdk_handler,
    metallib_handler,
)
from ..sys_patch import (
    sys_patch,
)
from ..wx_gui import (
    gui_main_menu,
    gui_support,
    gui_download,
)

from ..sys_patch.auto_patcher.auto_update import forget_root_patched_os_build
from ..sys_patch.patchsets import (
    HardwarePatchsetDetection,
    HardwarePatchsetSettings,
    HardwarePatchsetValidation,
)


class SysPatchStartFrame(gui_support.Frame):
    """
    Create a frame for root patching
    Uses a Modal Dialog for smoother transition from other frames
    """
    def __init__(self, parent: wx.Frame, title: str, global_constants: constants.Constants, screen_location: tuple = None, patches: dict = {}):
        logging.info("Initializing Root Patching Frame")

        self.title = title
        self.constants: constants.Constants = global_constants
        self.frame_modal: wx.Dialog = None
        self.modal_title: wx.StaticText = None
        self.return_button: wx.Button = None
        self.reveal_log_button: wx.Button = None
        self.available_patches: bool = False
        self.patches: dict = patches
        self._last_patcher: sys_patch.PatchSysVolume = None
        self._internal_error: str = ""

        super(SysPatchStartFrame, self).__init__(parent, title=title, size=(350, 200), style=wx.DEFAULT_FRAME_STYLE & ~(wx.RESIZE_BORDER | wx.MAXIMIZE_BOX))
        gui_support.GenerateMenubar(self, self.constants).generate()
        self.Centre()
        self.Bind(wx.EVT_CLOSE, self.on_close)

        if self.patches == {}:
            self.patches = HardwarePatchsetDetection(constants=self.constants).device_properties


    def on_close(self, event: wx.Event = None) -> None:
        """
        Release any active sheet modal before this frame is destroyed (Cmd+Q, window close).
        """
        if self.frame_modal:
            gui_support.end_window_modal(self.frame_modal)
            self.frame_modal = None
        if event:
            event.Skip()
        else:
            self.Destroy()


    def _kdk_download(self, frame: wx.Frame = None) -> bool:
        frame = self if not frame else frame

        logging.info("KDK missing, generating KDK download frame")

        header = wx.StaticText(frame, label="Downloading Kernel Debug Kit", pos=(-1,5))
        header.SetFont(gui_support.font_factory(19, wx.FONTWEIGHT_BOLD))
        header.Centre(wx.HORIZONTAL)

        subheader = wx.StaticText(frame, label="Fetching KDK database...", pos=(-1, header.GetPosition()[1] + header.GetSize()[1] + 5))
        subheader.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_NORMAL))
        subheader.Centre(wx.HORIZONTAL)

        progress_bar = wx.Gauge(frame, range=100, pos=(-1, subheader.GetPosition()[1] + subheader.GetSize()[1] + 5), size=(250, 20))
        progress_bar.Centre(wx.HORIZONTAL)

        progress_bar_animation = gui_support.GaugePulseCallback(self.constants, progress_bar)
        progress_bar_animation.start_pulse()

        # Set size of frame
        frame.SetSize((-1, progress_bar.GetPosition()[1] + progress_bar.GetSize()[1] + 35))
        frame.Show()

        try:
            # Generate KDK object
            self.kdk_obj: kdk_handler.KernelDebugKitObject = None
            def _kdk_thread_spawn():
                self.kdk_obj = kdk_handler.KernelDebugKitObject(self.constants, self.constants.detected_os_build, self.constants.detected_os_version)

            kdk_thread = threading.Thread(target=_kdk_thread_spawn)
            kdk_thread.start()

            gui_support.wait_for_thread(kdk_thread)

            if self.kdk_obj.success is False:
                progress_bar_animation.stop_pulse()
                progress_bar.SetValue(0)
                wx.MessageBox(
                    f"KDK download failed: {self.kdk_obj.error_msg}\n\nNo changes were made to your system.",
                    "Error",
                    wx.OK | wx.ICON_ERROR,
                )
                return False

            kdk_download_obj = self.kdk_obj.retrieve_download()
            if not kdk_download_obj:
                # KDK is already downloaded; clear progress widgets before any next stage
                progress_bar_animation.stop_pulse()
                for child in frame.GetChildren():
                    child.Destroy()
                return True

            gui_download.DownloadFrame(
                self,
                title=self.title,
                global_constants=self.constants,
                download_obj=kdk_download_obj,
                item_name=f"KDK Build {self.kdk_obj.kdk_url_build}"
            )
            if kdk_download_obj.download_complete is False:
                return False

            logging.info("KDK download complete, validating with hdiutil")
            header.SetLabel(f"Validating KDK: {self.kdk_obj.kdk_url_build}")
            header.Centre(wx.HORIZONTAL)

            subheader.SetLabel("Checking if checksum is valid...")
            subheader.Centre(wx.HORIZONTAL)
            wx.Yield()

            progress_bar_animation.stop_pulse()

            if self.kdk_obj.validate_kdk_checksum() is False:
                progress_bar.SetValue(0)
                logging.error("KDK checksum validation failed")
                logging.error(self.kdk_obj.error_msg)
                msg = wx.MessageDialog(
                    frame,
                    f"KDK checksum validation failed: {self.kdk_obj.error_msg}\n\nNo changes were made to your system.",
                    "Error",
                    wx.OK | wx.ICON_ERROR,
                )
                msg.ShowModal()
                msg.Destroy()
                return False

            progress_bar.SetValue(100)

            logging.info("KDK download complete")

            for child in frame.GetChildren():
                child.Destroy()

            return True
        finally:
            progress_bar_animation.stop_pulse()


    def _metallib_download(self, frame: wx.Frame = None) -> bool:
        frame = self if not frame else frame

        logging.info("MetallibSupportPkg missing, generating Metallib download frame")

        header = wx.StaticText(frame, label="Downloading Metal Libraries", pos=(-1,5))
        header.SetFont(gui_support.font_factory(19, wx.FONTWEIGHT_BOLD))
        header.Centre(wx.HORIZONTAL)

        subheader = wx.StaticText(frame, label="Fetching MetallibSupportPkg database...", pos=(-1, header.GetPosition()[1] + header.GetSize()[1] + 5))
        subheader.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_NORMAL))
        subheader.Centre(wx.HORIZONTAL)

        progress_bar = wx.Gauge(frame, range=100, pos=(-1, subheader.GetPosition()[1] + subheader.GetSize()[1] + 5), size=(250, 20))
        progress_bar.Centre(wx.HORIZONTAL)

        progress_bar_animation = gui_support.GaugePulseCallback(self.constants, progress_bar)
        progress_bar_animation.start_pulse()

        # Set size of frame
        frame.SetSize((-1, progress_bar.GetPosition()[1] + progress_bar.GetSize()[1] + 35))
        frame.Show()

        try:
            self.metallib_obj: metallib_handler.MetalLibraryObject = None
            def _metallib_thread_spawn():
                self.metallib_obj = metallib_handler.MetalLibraryObject(self.constants, self.constants.detected_os_build, self.constants.detected_os_version)

            metallib_thread = threading.Thread(target=_metallib_thread_spawn)
            metallib_thread.start()

            gui_support.wait_for_thread(metallib_thread)

            if self.metallib_obj.success is False:
                progress_bar_animation.stop_pulse()
                progress_bar.SetValue(0)
                wx.MessageBox(
                    f"Metallib download failed: {self.metallib_obj.error_msg}\n\nNo changes were made to your system.",
                    "Error",
                    wx.OK | wx.ICON_ERROR,
                )
                return False

            self.metallib_download_obj = self.metallib_obj.retrieve_download()
            if not self.metallib_download_obj:
                # Metallib is already downloaded; clear progress widgets before modal opens
                progress_bar_animation.stop_pulse()
                for child in frame.GetChildren():
                    child.Destroy()
                return True

            gui_download.DownloadFrame(
                self,
                title=self.title,
                global_constants=self.constants,
                download_obj=self.metallib_download_obj,
                item_name=f"Metallib Build {self.metallib_obj.metallib_url_build}"
            )
            if self.metallib_download_obj.download_complete is False:
                return False

            logging.info("Metallib download complete, installing Metallib PKG")

            header.SetLabel(f"Installing Metallib: {self.metallib_obj.metallib_url_build}")
            header.Centre(wx.HORIZONTAL)

            subheader.SetLabel("Installing MetallibSupportPkg PKG...")
            subheader.Centre(wx.HORIZONTAL)

            self.result = False
            def _install_metallib():
                self.result = self.metallib_obj.install_metallib()

            install_thread = threading.Thread(target=_install_metallib)
            install_thread.start()

            gui_support.wait_for_thread(install_thread)

            if self.result is False:
                progress_bar_animation.stop_pulse()
                progress_bar.SetValue(0)
                detail = self.metallib_obj.error_msg or "Installer exited with an error."
                wx.MessageBox(
                    f"Metallib installation failed: {detail}\n\nNo changes were made to your system.",
                    "Error",
                    wx.OK | wx.ICON_ERROR,
                )
                return False

            progress_bar_animation.stop_pulse()
            progress_bar.SetValue(100)

            logging.info("Metallib installation complete")

            for child in frame.GetChildren():
                child.Destroy()

            return True
        finally:
            progress_bar_animation.stop_pulse()


    def _generate_modal(self, patches: dict = {}, variant: str = "Root Patching"):
        """
        Create UI for root patching/unpatching
        """
        supported_variants = ["Root Patching", "Revert Root Patches"]
        if variant not in supported_variants:
            logging.error(f"Unsupported variant: {variant}")
            return

        self.frame_modal.Close() if self.frame_modal else None

        dialog = wx.Dialog(self, title=self.title, size=(400, 200))

        # Title
        title = wx.StaticText(dialog, label=variant, pos=(-1, 10))
        title.SetFont(gui_support.font_factory(19, wx.FONTWEIGHT_BOLD))
        title.Centre(wx.HORIZONTAL)
        self.modal_title = title

        if variant == "Root Patching":
            # Label
            label = wx.StaticText(dialog, label="Root Patching will patch the following:", pos=(-1, title.GetPosition()[1] + 30))
            label.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_NORMAL))
            label.Centre(wx.HORIZONTAL)


            # Get longest patch label, then create anchor for patch labels
            longest_patch = ""
            for patch in patches:
                if (not patch.startswith("Settings") and not patch.startswith("Validation") and patches[patch] is True):
                    if len(patch) > len(longest_patch):
                        longest_patch = patch

            anchor = wx.StaticText(dialog, label=longest_patch, pos=(label.GetPosition()[0], label.GetPosition()[1] + 20))
            anchor.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_NORMAL))
            anchor.Centre(wx.HORIZONTAL)
            anchor.Hide()

            # Labels
            i = 0
            logging.info("Available patches:")
            for patch in patches:
                if (not patch.startswith("Settings") and not patch.startswith("Validation") and patches[patch] is True):
                    logging.info(f"- {patch}")
                    patch_label = wx.StaticText(dialog, label=f"- {patch}", pos=(anchor.GetPosition()[0], label.GetPosition()[1] + 20 + i))
                    patch_label.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_BOLD))
                    i = i + 20

            if i == 20:
                patch_label.SetLabel(patch_label.GetLabel().replace("-", ""))
                patch_label.Centre(wx.HORIZONTAL)

            elif i == 0:
                patch_label = wx.StaticText(dialog, label="No patches to apply", pos=(label.GetPosition()[0], label.GetPosition()[1] + 20))
                patch_label.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_BOLD))
                patch_label.Centre(wx.HORIZONTAL)
        else:
            patch_label = wx.StaticText(dialog, label="Reverting to last sealed snapshot", pos=(-1, title.GetPosition()[1] + 30))
            patch_label.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_NORMAL))
            patch_label.Centre(wx.HORIZONTAL)


        # Text box
        text_box = wx.TextCtrl(dialog, pos=(10, patch_label.GetPosition()[1] + 30), size=(380, 400), style=wx.TE_READONLY | wx.TE_MULTILINE | wx.TE_RICH2)
        text_box.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_NORMAL))
        text_box.Centre(wx.HORIZONTAL)
        self.text_box = text_box

        # Buttons: Reveal Log File + Return to Main Menu
        button_y = text_box.GetPosition()[1] + text_box.GetSize()[1] + 5

        reveal_log_button = gui_support.Button(dialog, label="Reveal Log File", pos=(50, button_y), size=(140, 30))
        reveal_log_button.Bind(wx.EVT_BUTTON, self.on_reveal_log_file)
        reveal_log_button.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_NORMAL))
        self.reveal_log_button = reveal_log_button

        return_button = gui_support.Button(dialog, label="Return to Main Menu", pos=(200, button_y), size=(150, 30))
        return_button.Bind(wx.EVT_BUTTON, self.on_return_to_main_menu)
        return_button.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_NORMAL))
        self.return_button = return_button

        # Set frame size
        dialog.SetSize((-1, return_button.GetPosition().y + return_button.GetSize().height + 33))
        self.frame_modal = dialog
        dialog.ShowWindowModal()


    def start_root_patching(self):
        logging.info("Starting root patching")

        if self.patches.get(HardwarePatchsetValidation.MISSING_NETWORK_CONNECTION) is True:
            # Refresh when the Post-Install menu opened offline so reconnecting
            # before clicking Start Root Patching still drives KDK/Metallib
            # download frames and shows the updated patch list in the modal.
            self.patches = HardwarePatchsetDetection(constants=self.constants).device_properties

        if self.patches.get(HardwarePatchsetValidation.T2_SSV_PROTECTED) is True:
            logging.error("Root patching is disabled on Apple T2 Macs to keep the Signed System Volume sealed.")
            wx.MessageBox(
                "Root patching is disabled on Apple T2 Macs to keep the Signed System Volume sealed.\n\n"
                "For BCM4355 or BCM4377b Wi-Fi, use Stage T2 Wi-Fi Firmware instead.",
                "Root Patching Disabled on T2 Mac",
                wx.OK | wx.ICON_INFORMATION,
            )
            self._return_to_main_menu()
            return

        while gui_support.PayloadMount(self.constants, self).is_unpack_finished() is False:
            wx.Yield()
            time.sleep(self.constants.thread_sleep_interval)

        if self.patches.get(HardwarePatchsetSettings.KERNEL_DEBUG_KIT_REQUIRED) is True:
            if self._kdk_download(self) is False:
                self._return_to_main_menu()
                return

        if self.patches.get(HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_REQUIRED) is True:
            if self._metallib_download(self) is False:
                self._return_to_main_menu()
                return

        self._generate_modal(self.patches, "Root Patching")
        self.return_button.Disable()
        self.reveal_log_button.Disable()

        self._last_patcher = None
        self._internal_error = ""
        thread = threading.Thread(target=self._start_root_patching, args=(self.patches,))
        thread.start()

        gui_support.wait_for_thread(thread)
        if gui_support.is_app_exiting():
            return

        self._post_patch(variant="Root Patching")
        if self.return_button:
            self.return_button.Enable()
        if self.reveal_log_button:
            self.reveal_log_button.Enable()


    def _start_root_patching(self, patches: dict):
        logger = logging.getLogger()
        logger.addHandler(gui_support.ThreadHandler(self.text_box))
        try:
            patcher = sys_patch.PatchSysVolume(self.constants.computer.real_model, self.constants, patches)
            self._last_patcher = patcher
            patcher.start_patch()
        except BaseException as e:
            self._internal_error = str(e).strip() or type(e).__name__
            logging.error("An internal error occurred while running the Root Patcher:\n")
            logging.error(traceback.format_exc())
        finally:
            # Sicheres Entfernen des spezifischen ThreadHandlers. Im finally, damit
            # der Handler auch bei KeyboardInterrupt/SystemExit nicht an einer
            # bereits zerstoerten wx.TextCtrl haengen bleibt.
            for handler in logger.handlers[:]:
                if isinstance(handler, gui_support.ThreadHandler):
                    logger.removeHandler(handler)


    def revert_root_patching(self):
        logging.info("Reverting root patches")

        self._generate_modal(self.patches, "Revert Root Patches")
        self.return_button.Disable()
        self.reveal_log_button.Disable()

        self._last_patcher = None
        self._internal_error = ""
        thread = threading.Thread(target=self._revert_root_patching, args=(self.patches,))
        thread.start()

        gui_support.wait_for_thread(thread)
        if gui_support.is_app_exiting():
            return

        self._post_patch(variant="Revert Root Patches")
        if self.return_button:
            self.return_button.Enable()
        if self.reveal_log_button:
            self.reveal_log_button.Enable()


    def _revert_root_patching(self, patches: dict):
        logger = logging.getLogger()
        logger.addHandler(gui_support.ThreadHandler(self.text_box))
        try:
            patcher = sys_patch.PatchSysVolume(self.constants.computer.real_model, self.constants, patches)
            self._last_patcher = patcher
            patcher.start_unpatch()
            # Unsafe to restart: reverted as well, only the cleanup failed
            if self.constants.root_patcher_succeeded is True or patcher.restart_unsafe:
                forget_root_patched_os_build()
        except BaseException as e:
            self._internal_error = str(e).strip() or type(e).__name__
            logging.error("An internal error occurred while running the Root Patcher:\n")
            logging.error(traceback.format_exc())
        finally:
            # Sicheres Entfernen des spezifischen ThreadHandlers. Im finally, damit
            # der Handler auch bei KeyboardInterrupt/SystemExit nicht an einer
            # bereits zerstoerten wx.TextCtrl haengen bleibt.
            for handler in logger.handlers[:]:
                if isinstance(handler, gui_support.ThreadHandler):
                    logger.removeHandler(handler)


    def _reveal_log_file(self) -> None:
        log_path = getattr(self.constants, "log_filepath", None)
        if not log_path:
            logging.warning("No log file path configured")
            return
        try:
            subprocess.run(["/usr/bin/open", "--reveal", str(log_path)], check=False)
        except Exception as e:
            logging.error(f"Failed to reveal log file {log_path}: {e}")


    def on_reveal_log_file(self, event: wx.Event = None):
        self._reveal_log_file()


    def _return_to_main_menu(self) -> None:
        if gui_support.is_app_exiting():
            return
        if self.frame_modal:
            gui_support.end_window_modal(self.frame_modal)
            self.frame_modal.Hide()
        self.Hide()

        main_menu_frame = gui_main_menu.MainFrame(
            None,
            title=self.title,
            global_constants=self.constants,
        )
        main_menu_frame.Show()
        wx.CallAfter(self.Destroy)


    def on_return_to_main_menu(self, event: wx.Event = None):
        self._return_to_main_menu()


    def on_return_dismiss(self, event: wx.Event = None):
        if self.frame_modal:
            gui_support.end_window_modal(self.frame_modal)
            self.frame_modal.Hide()
            wx.CallAfter(self.frame_modal.Destroy)
            self.frame_modal = None


    def _build_failure_dialog_content(self, variant: str = "Root Patching") -> tuple:
        """
        Build user-facing status header, dialog title, message, and icon for a
        failed root-patching or revert run.
        """
        patcher = self._last_patcher
        reason = ""
        restart_unsafe = False
        rollback_performed = False
        if patcher is not None:
            reason = (getattr(patcher, "failure_reason", "") or "").strip()
            restart_unsafe = bool(getattr(patcher, "restart_unsafe", False))
            rollback_performed = bool(getattr(patcher, "rollback_performed", False))
        if not reason:
            reason = self._internal_error or "Check the log for details."

        if restart_unsafe:
            short_variant = "Revert" if variant == "Revert Root Patches" else "Patching"
            header_label = f"{short_variant} Failed - Do Not Restart"
            dialog_title = f"{variant} Failed - Do Not Restart Yet"
            dialog_message = (
                f"{variant} failed and cleanup could not finish.\n\n"
                f"Reason: {reason}\n\n"
                "Do NOT restart your Mac yet. Your system volume and Auxiliary Kernel Collection "
                "may be out of sync, and restarting right now could prevent macOS from booting.\n\n"
                "Reveal and save the log file, then resolve this issue before restarting."
            )
            return header_label, dialog_title, dialog_message, wx.ICON_ERROR

        header_label = f"{variant} Failed"
        dialog_title = f"{variant} Failed"
        if variant == "Revert Root Patches":
            status_line = (
                "No snapshot change was finalized, so your current system is unchanged. "
                "You do not need to restart; check the log for details before trying again."
            )
            lead = "Reverting root patches did not complete."
        elif rollback_performed:
            status_line = (
                "No new snapshot was created and temporary kext changes were rolled back, "
                "so your current system is unchanged. You do not need to restart; check the log for details before trying again."
            )
            lead = "Root patching failed and was rolled back."
        else:
            status_line = (
                "No new snapshot was created, so your current system is unchanged. "
                "You do not need to restart; check the log for details before trying again."
            )
            lead = "Root patching did not complete."

        dialog_message = f"{lead}\n\nReason: {reason}\n\n{status_line}"
        return header_label, dialog_title, dialog_message, wx.ICON_ERROR


    def _format_relocated_kexts_notice(self) -> str:
        relocated = getattr(self._last_patcher, "relocated_kexts", None)
        if not isinstance(relocated, (list, tuple)) or not relocated:
            return ""
        names = [name for name in relocated if isinstance(name, str) and name]
        if not names:
            return ""
        items = "\n".join(f"- {name}" for name in names)
        return (
            "\n\nThe following incompatible kexts were moved from /Library/Extensions "
            f"to /Library/Relocated Extensions:\n{items}\n"
            "If an app needs one of these kexts, move it back to /Library/Extensions."
        )


    def _post_patch(self, variant: str = "Root Patching"):
        if self.constants.root_patcher_succeeded is False:
            header_label, dialog_title, dialog_message, icon_style = self._build_failure_dialog_content(variant)
            if self.modal_title:
                self.modal_title.SetLabel(header_label)
                self.modal_title.Fit()
                self.modal_title.Centre(wx.HORIZONTAL)

            already_prompted = bool(getattr(self._last_patcher, "user_already_prompted", False))
            if not already_prompted and not gui_support.is_app_exiting():
                popup = wx.MessageDialog(
                    self.frame_modal or self,
                    dialog_message,
                    dialog_title,
                    wx.YES_NO | wx.NO_DEFAULT | icon_style,
                )
                popup.SetYesNoLabels("Reveal Log File", "OK")
                try:
                    if popup.ShowModal() == wx.ID_YES:
                        self._reveal_log_file()
                finally:
                    popup.Destroy()
            return

        relocated_notice = self._format_relocated_kexts_notice()

        if self.constants.needs_to_open_preferences is False:
            gui_support.RestartHost(self.frame_modal).restart(
                message=f"Root Patcher finished successfully!{relocated_notice}\n\nWould you like to restart now?"
            )
            return

        if self.constants.detected_os >= os_data.os_data.ventura:
            gui_support.RestartHost(self.frame_modal).restart(
                message=(
                    "Root Patcher finished successfully!\n"
                    "If you were prompted to open System Settings to authorize new kexts, "
                    f"this can be ignored. Your system is ready once restarted.{relocated_notice}\n\n"
                    "Would you like to reboot now?"
                )
            )
            return

        # Create dialog box to open System Preferences -> Security and Privacy
        self.popup = wx.MessageDialog(
            self.frame_modal,
            (
                "We just finished installing the patches to your Root Volume!\n\n"
                "However, Apple requires users to manually approve the kernel extensions "
                f"installed before they can be used next restart.{relocated_notice}\n\n"
                "Would you like to open System Preferences/System Settings?"
            ),
            "Open System Preferences/System Settings?",
            wx.YES_NO | wx.ICON_INFORMATION
        )
        self.popup.SetYesNoLabels("Open System Preferences", "Ignore")
        answer = self.popup.ShowModal()
        if answer == wx.ID_YES:
            output =subprocess.run(
                [
                    "/usr/bin/osascript", "-e",
                    'tell app "System Preferences" to activate',
                    "-e", 'tell app "System Preferences" to reveal anchor "General" of pane id "com.apple.preference.security"',
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            if output.returncode != 0:
                # Some form of fallback if unaccelerated state errors out
                subprocess.run(["/usr/bin/open", "-a", "System Preferences"])
            time.sleep(5)
            sys.exit(0)


