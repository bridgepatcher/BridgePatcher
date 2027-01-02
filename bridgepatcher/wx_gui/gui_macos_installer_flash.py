"""
gui_macos_installer_flash.py: macOS Installer Flash Frame
"""

import re
import wx
import logging
import plistlib
import tempfile
import threading
import subprocess
from datetime import datetime

from pathlib import Path

from .. import constants

from ..datasets import os_data
from ..volume   import generate_copy_arguments

from ..wx_gui import (
    gui_main_menu,
    gui_build,
    gui_support
)
from ..support import (
    macos_installer_handler,
    utilities,
    network_handler,
    kdk_handler,
    metallib_handler,
    subprocess_wrapper,
    updates,
)


_TCC_MSG_ID_RE = re.compile(r"\bmsgID=([^\s,]+)")
_TCC_AUTH_DENIED_RE = re.compile(r"\bauthValue=0\b")
_TCC_SERVICE_RE = re.compile(r"\bservice=([^\s,]+)")
_TCC_SUBJECT_RE = re.compile(r"\bsubject=([^\s,]+)")
_TCC_RESPONSIBLE_RE = re.compile(r"responsible=\{TCCDProcess:\s*identifier=([^,}]+)")
_TCC_ACCESSING_RE = re.compile(r"accessing=\{TCCDProcess:\s*identifier=([^,}]+)")
_TCC_REASON_RE = re.compile(r"\bauthReason=([^\s,]+)")
_TCC_RELEVANT_TOKENS = (
    "createinstallmedia",
    "bridgepatcher",
    "privileged-helper",
    "diskutil",
    "security_authtrampoline",
    "ktccservicesystempolicyremovablevolumes",
    "ktccservicesystempolicyallfiles",
)
_TCC_DIALOG_MAX_LINES = 4
_DIALOG_STREAM_MAX_LINES = 12
_DIALOG_STREAM_MAX_CHARS = 800


def extract_relevant_tcc_denials(tcc_output: str) -> tuple:
    """
    Extract real TCC denials relevant to macOS installer creation from compact
    com.apple.TCC log output.

    Groups lines by msgID= so AUTHREQ_RESULT (authValue=0) is correlated with
    its AUTHREQ_CTX / AUTHREQ_ATTRIBUTION / AUTHREQ_SUBJECT entries, filtering
    out unrelated system noise such as 'Platform binary prompting is Deny'.

    Returns:
        tuple[list[str], list[str]]: (deduplicated concise summaries, raw matched lines)
    """
    if not tcc_output:
        return [], []

    groups: dict = {}
    standalone_lines: list = []
    for line in tcc_output.splitlines():
        match = _TCC_MSG_ID_RE.search(line)
        if match:
            groups.setdefault(match.group(1), []).append(line)
        else:
            standalone_lines.append(line)

    summaries: list = []
    seen_summaries: set = set()
    raw_matched: list = []

    def _add_summary(text: str) -> None:
        if text and text not in seen_summaries:
            seen_summaries.add(text)
            summaries.append(text)

    for lines in groups.values():
        denied = any("AUTHREQ_RESULT" in line and _TCC_AUTH_DENIED_RE.search(line) for line in lines)
        if not denied:
            continue
        group_text = "\n".join(lines)
        lower_group = group_text.lower()
        if not any(token in lower_group for token in _TCC_RELEVANT_TOKENS):
            continue

        raw_matched.extend(lines)

        service = next((m.group(1) for line in lines if (m := _TCC_SERVICE_RE.search(line))), "")
        subject = next((m.group(1) for line in lines if (m := _TCC_SUBJECT_RE.search(line))), "")
        responsible = next((m.group(1) for line in lines if (m := _TCC_RESPONSIBLE_RE.search(line))), "")
        accessing = next((m.group(1) for line in lines if (m := _TCC_ACCESSING_RE.search(line))), "")
        reason = next((m.group(1) for line in lines if (m := _TCC_REASON_RE.search(line))), "")

        details = []
        if subject:
            details.append(f"subject={subject}")
        elif responsible:
            details.append(f"responsible={responsible}")
        if accessing and accessing not in (subject, responsible):
            details.append(f"accessing={accessing}")
        if reason:
            details.append(f"reason={reason}")

        prefix = f"{service} denied" if service else "TCC access denied"
        summary = f"{prefix} ({', '.join(details)})" if details else prefix
        _add_summary(summary)

    for line in standalone_lines:
        lower = line.lower()
        if "platform binary prompting is 'deny'" in lower:
            continue
        if not any(token in lower for token in _TCC_RELEVANT_TOKENS):
            continue
        if "deny" in lower or "denied" in lower or _TCC_AUTH_DENIED_RE.search(line):
            raw_matched.append(line)
            _add_summary(line.strip())

    return summaries, raw_matched


def _truncate_dialog_text(text: str, max_chars: int = _DIALOG_STREAM_MAX_CHARS, max_lines: int = _DIALOG_STREAM_MAX_LINES) -> str:
    cleaned = (text or "").strip()
    if not cleaned:
        return ""
    lines = cleaned.splitlines()
    truncated = False
    if len(lines) > max_lines:
        lines = lines[-max_lines:]
        truncated = True
    joined = "\n".join(lines)
    if len(joined) > max_chars:
        joined = joined[-max_chars:].lstrip()
        truncated = True
    if truncated:
        return "... (truncated; see BridgePatcher log for full output)\n" + joined
    return joined


def format_flash_error_message(output: str, error: str, tcc_summaries: list = None) -> str:
    """
    Build a concise, bounded error message for the modal dialog so the OK button
    always remains visible on smaller screens.
    """
    parts = ["Failed to create macOS installer."]

    truncated_output = _truncate_dialog_text(output)
    truncated_error = _truncate_dialog_text(error)
    if truncated_output:
        parts.append(f"Output:\n{truncated_output}")
    if truncated_error:
        parts.append(f"Error:\n{truncated_error}")

    tcc_summaries = list(tcc_summaries or [])
    if tcc_summaries:
        shown = tcc_summaries[:_TCC_DIALOG_MAX_LINES]
        extra_count = len(tcc_summaries) - len(shown)
        tcc_block = "\n".join(f"- {entry}" for entry in shown)
        if extra_count > 0:
            tcc_block += f"\n... (+{extra_count} more in BridgePatcher log)"
        parts.append(f"TCC Denials During Run:\n{tcc_block}")

    combined_lower = f"{output or ''}\n{error or ''}".lower()
    if "operation not permitted" in combined_lower or tcc_summaries:
        parts.append(
            "macOS blocked access to the removable volume. Open System Settings > "
            "Privacy & Security > Files & Folders (or Full Disk Access), allow "
            "BridgePatcher, and try again."
        )

    return "\n\n".join(parts)


def _collect_relevant_tcc_denials(since_timestamp: str) -> list:
    """Query com.apple.TCC entries since 'since_timestamp', log details, and return summaries."""
    try:
        proc = subprocess.run(
            [
                "/usr/bin/log", "show",
                "--start", since_timestamp,
                "--style", "compact",
                "--predicate", 'subsystem == "com.apple.TCC"',
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        logging.info(f"Could not query TCC log: {e}")
        return []

    summaries, raw_lines = extract_relevant_tcc_denials(proc.stdout or "")
    if raw_lines:
        logging.info("Relevant TCC denials during installer creation:\n" + "\n".join(raw_lines))
    return summaries


class macOSInstallerFlashFrame(gui_support.Frame):

    def __init__(self, parent: wx.Frame, title: str, global_constants: constants.Constants, screen_location: tuple = None):
        logging.info("Initializing macOS Installer Flash Frame")
        super(macOSInstallerFlashFrame, self).__init__(parent, title=title, size=(350, 200), style=wx.DEFAULT_FRAME_STYLE & ~(wx.RESIZE_BORDER | wx.MAXIMIZE_BOX))
        gui_support.GenerateMenubar(self, global_constants).generate()

        self.constants: constants.Constants = global_constants
        self.title: str = title

        self.available_installers_local: dict = {}
        self.available_disks: dict = {}
        self.prepare_result: bool = False
        self.installer_commands = None
        self.flash_error_message: str = ""
        self.flash_canceled: bool = False
        self._flash_stop_event = threading.Event()
        self._autopkg_download = None

        self.progress_bar_animation: gui_support.GaugePulseCallback = None

        self.frame_modal: wx.Dialog = None

        self._generate_elements()

        self.Centre()
        self.Show()

        self._populate_installers()


    def _generate_elements(self) -> None:
        """
        Fetches local macOS Installers for users to select from
        """

        # Title: Fetching local macOS Installers
        title_label = wx.StaticText(self, label="Fetching local macOS Installers", pos=(-1,1))
        title_label.SetFont(gui_support.font_factory(19, wx.FONTWEIGHT_BOLD))
        title_label.Centre(wx.HORIZONTAL)

        # Progress bar
        progress_bar = wx.Gauge(self, range=100, pos=(-1, 30), size=(200, 30))
        progress_bar.Centre(wx.HORIZONTAL)

        progress_bar_animation = gui_support.GaugePulseCallback(self.constants, progress_bar)
        progress_bar_animation.start_pulse()
        self.progress_bar_animation = progress_bar_animation

        # Set size of frame
        self.SetSize((-1, progress_bar.GetPosition()[1] + progress_bar.GetSize()[1] + 40))


    def _populate_installers(self) -> None:
        # Grab installer catalog
        def fetch_installers():
            self.available_installers_local = macos_installer_handler.LocalInstallerCatalog().available_apps

        thread = threading.Thread(target=fetch_installers)
        thread.start()

        gui_support.wait_for_thread(thread)

        frame_modal = wx.Dialog(self, title=self.title, size=(350, 200))

        # Title: Select macOS Installer
        title_label = wx.StaticText(frame_modal, label="Select local macOS Installer", pos=(-1,5))
        title_label.SetFont(gui_support.font_factory(19, wx.FONTWEIGHT_BOLD))
        title_label.Centre(wx.HORIZONTAL)

        # List of installers
        if self.available_installers_local:
            logging.info("Installer(s) found:")
            spacer = 10
            entries = len(self.available_installers_local)
            for app in self.available_installers_local:
                logging.info(f"- {self.available_installers_local[app]['Short Name']}: {self.available_installers_local[app]['Version']} ({self.available_installers_local[app]['Build']})")

                app_str = f"{self.available_installers_local[app]['Short Name']}"
                unsupported: bool = self.available_installers_local[app]['Minimum Host OS'] > self.constants.detected_os

                if unsupported:
                    min_str = os_data.os_conversion.convert_kernel_to_marketing_name(self.available_installers_local[app]['Minimum Host OS'])
                    app_str += f" (Requires {min_str})"
                else:
                    app_str += f": {self.available_installers_local[app]['Version']} ({self.available_installers_local[app]['Build']})"

                installer_button = gui_support.Button(frame_modal, label=app_str, pos=(-1, title_label.GetPosition()[1] + title_label.GetSize()[1] + spacer), size=(300, 30))
                installer_button.Bind(wx.EVT_BUTTON, lambda event, temp=app: self.on_select(self.available_installers_local[temp]))
                installer_button.Centre(wx.HORIZONTAL)
                spacer += 35
                if unsupported:
                    installer_button.Disable()
                elif entries == 1:
                    installer_button.SetDefault()

        else:
            installer_button = wx.StaticText(frame_modal, label="No installers found in '/Applications'", pos=(-1, title_label.GetPosition()[1] + title_label.GetSize()[1] + 5))
            installer_button.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_NORMAL))
            installer_button.Centre(wx.HORIZONTAL)

        # Button: Return to Main Menu
        cancel_button = gui_support.Button(frame_modal, label="Return to Main Menu", pos=(-1, installer_button.GetPosition()[1] + installer_button.GetSize()[1] + 5), size=(150, 30))
        cancel_button.Bind(wx.EVT_BUTTON, self.on_return_to_main_menu)
        cancel_button.Centre(wx.HORIZONTAL)

        # Set size of frame
        frame_modal.SetSize((-1, cancel_button.GetPosition()[1] + cancel_button.GetSize()[1] + 40))

        self.progress_bar_animation.stop_pulse()

        frame_modal.ShowWindowModal()
        self.frame_modal = frame_modal


    def on_select(self, installer: dict) -> None:
        logging.info(f"Selected installer: {installer['Short Name']} ({installer['Version']} ({installer['Build']}))")
        self.frame_modal.Destroy()

        for child in self.GetChildren():
            child.Destroy()

        # Fetching information on local disks
        title_label = wx.StaticText(self, label="Fetching information on local disks", pos=(-1,1))
        title_label.SetFont(gui_support.font_factory(19, wx.FONTWEIGHT_BOLD))
        title_label.Centre(wx.HORIZONTAL)

        # Progress bar
        progress_bar = wx.Gauge(self, range=100, pos=(-1, 30), size=(200, 30))
        progress_bar.Centre(wx.HORIZONTAL)

        progress_bar_animation = gui_support.GaugePulseCallback(self.constants, progress_bar)
        progress_bar_animation.start_pulse()

        # Set size of frame
        self.SetSize((-1, progress_bar.GetPosition()[1] + progress_bar.GetSize()[1] + 40))

        # Fetch local disks
        def _fetch_disks():
            self.available_disks = macos_installer_handler.InstallerCreation().list_disk_to_format(installer['OS'])

            # Need to clean up output on pre-Sierra
            # Disk images are mixed in with regular disks (ex. payloads.dmg)
            ignore = ["disk image", "read-only", "virtual"]
            for disk in self.available_disks.copy():
                if any(string in self.available_disks[disk]['name'].lower() for string in ignore):
                    del self.available_disks[disk]


        thread = threading.Thread(target=_fetch_disks)
        thread.start()

        gui_support.wait_for_thread(thread)

        self.frame_modal = wx.Dialog(self, title=self.title, size=(350, 200))

        # Title: Select local disk
        title_label = wx.StaticText(self.frame_modal, label="Select local disk", pos=(-1,5))
        title_label.SetFont(gui_support.font_factory(19, wx.FONTWEIGHT_BOLD))
        title_label.Centre(wx.HORIZONTAL)

        # Label: Selected USB will be erased, please backup any data
        warning_label = wx.StaticText(self.frame_modal, label="Selected USB will be erased, please backup any data", pos=(-1, title_label.GetPosition()[1] + title_label.GetSize()[1] + 5))
        warning_label.SetFont(gui_support.font_factory(11, wx.FONTWEIGHT_NORMAL))
        warning_label.Centre(wx.HORIZONTAL)

        # List of disks
        if self.available_disks:
            spacer = 5
            entries = len(self.available_disks)
            logging.info("Available disks:")
            for disk in self.available_disks:
                logging.info(f" - {disk}: {self.available_disks[disk]['name']} - {utilities.human_fmt(self.available_disks[disk]['size'])}")
                disk_button = gui_support.Button(self.frame_modal, label=f"{disk}: {self.available_disks[disk]['name']} - {utilities.human_fmt(self.available_disks[disk]['size'])}", pos=(-1, warning_label.GetPosition()[1] + warning_label.GetSize()[1] + spacer), size=(300, 30))
                disk_button.Bind(wx.EVT_BUTTON, lambda event, temp=disk: self.on_select_disk(self.available_disks[temp], installer))
                disk_button.Centre(wx.HORIZONTAL)
                if entries == 1:
                    disk_button.SetDefault()
                spacer += 35
        else:
            disk_button = wx.StaticText(self.frame_modal, label="No disks found", pos=(-1, warning_label.GetPosition()[1] + warning_label.GetSize()[1] + 5))
            disk_button.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_BOLD))
            disk_button.Centre(wx.HORIZONTAL)

        # Create an installer image (.iso) instead, no disk needed
        iso_button = gui_support.Button(self.frame_modal, label="Create ISO Image Instead", pos=(-1, disk_button.GetPosition()[1] + disk_button.GetSize()[1] + 5), size=(200, 30))
        iso_button.Bind(wx.EVT_BUTTON, lambda event, temp=installer: self.on_create_iso(temp))
        iso_button.Centre(wx.HORIZONTAL)

        # Search for disks again
        search_button = gui_support.Button(self.frame_modal, label="Search for disks again", pos=(-1, iso_button.GetPosition()[1] + iso_button.GetSize()[1] + 5), size=(150, 30))
        search_button.Bind(wx.EVT_BUTTON, lambda event, temp=installer: self.on_select(temp))
        search_button.Centre(wx.HORIZONTAL)

        # Button: Return to Main Menu
        cancel_button = gui_support.Button(self.frame_modal, label="Return to Main Menu", pos=(-1, search_button.GetPosition()[1] + search_button.GetSize()[1] + 5), size=(150, 30))
        cancel_button.Bind(wx.EVT_BUTTON, self.on_return_to_main_menu)
        cancel_button.Centre(wx.HORIZONTAL)

        # Set size of frame
        self.frame_modal.SetSize((-1, cancel_button.GetPosition()[1] + cancel_button.GetSize()[1] + 40))

        progress_bar_animation.stop_pulse()

        self.frame_modal.ShowWindowModal()


    def on_select_disk(self, disk: dict, installer: dict) -> None:
        # Offer to only wipe a single partition when the disk has usable ones
        if disk.get("partitions"):
            dialog = wx.MessageDialog(
                self.frame_modal,
                f"Do you want to erase the entire disk '{disk['name']}', or only a single partition on it?\n\nChoosing a partition leaves all other partitions on this disk untouched.",
                "Erase Entire Disk or Partition?",
                wx.YES_NO | wx.CANCEL | wx.ICON_QUESTION
            )
            dialog.SetYesNoCancelLabels("Erase Entire Disk", "Choose Partition", "Cancel")
            answer = dialog.ShowModal()
            dialog.Destroy()
            if answer == wx.ID_NO:
                self._select_partition(disk, installer)
                return
            if answer != wx.ID_YES:
                return

        answer = wx.MessageBox(f"Are you sure you want to erase '{disk['name']}'?\nAll data will be lost, this cannot be undone.", "Confirmation", wx.YES_NO | wx.NO_DEFAULT | wx.ICON_QUESTION)
        if answer != wx.YES:
            return

        logging.info(f"Selected disk: {disk['name']}")
        self._start_flash(disk, installer)


    def _select_partition(self, disk: dict, installer: dict) -> None:
        """
        Replace the disk picker with a partition picker for the given disk
        """
        self.frame_modal.Destroy()
        self.frame_modal = wx.Dialog(self, title=self.title, size=(350, 200))

        # Build labels first so buttons and dialog can be sized to the longest one,
        # partition labels (name + type + size) don't fit into the fixed 300px used for disks.
        # Sort by slice number so the list matches the on-disk order (disk3s2, disk3s3, ...)
        partitions = sorted(disk["partitions"].items(), key=lambda item: int(item[0].rsplit("s", 1)[1]))
        labels = {identifier: f"{identifier}: {partition['name']} ({partition['content']}) - {utilities.human_fmt(partition['size'])}" for identifier, partition in partitions}
        button_width = max([300] + [self.frame_modal.GetTextExtent(label)[0] + 40 for label in labels.values()])
        self.frame_modal.SetSize((button_width + 50, 200))

        # Title: Select partition
        title_label = wx.StaticText(self.frame_modal, label="Select partition", pos=(-1,5))
        title_label.SetFont(gui_support.font_factory(19, wx.FONTWEIGHT_BOLD))
        title_label.Centre(wx.HORIZONTAL)

        # Label: Only the selected partition will be erased
        warning_label = wx.StaticText(self.frame_modal, label=f"Only the selected partition on '{disk['name']}' will be erased", pos=(-1, title_label.GetPosition()[1] + title_label.GetSize()[1] + 5))
        warning_label.SetFont(gui_support.font_factory(11, wx.FONTWEIGHT_NORMAL))
        warning_label.Centre(wx.HORIZONTAL)

        spacer = 5
        logging.info(f"Available partitions on {disk['identifier']}:")
        for identifier, partition in partitions:
            label = labels[identifier]
            logging.info(f" - {label}")
            partition_button = gui_support.Button(self.frame_modal, label=label, pos=(-1, warning_label.GetPosition()[1] + warning_label.GetSize()[1] + spacer), size=(button_width, 30))
            partition_button.Bind(wx.EVT_BUTTON, lambda event, temp=identifier: self.on_select_partition(disk, disk["partitions"][temp], installer))
            partition_button.Centre(wx.HORIZONTAL)
            spacer += 35

        # Button: Back to disk selection
        back_button = gui_support.Button(self.frame_modal, label="Back to Disk Selection", pos=(-1, partition_button.GetPosition()[1] + partition_button.GetSize()[1] + 5), size=(150, 30))
        back_button.Bind(wx.EVT_BUTTON, lambda event, temp=installer: self.on_select(temp))
        back_button.Centre(wx.HORIZONTAL)

        # Button: Return to Main Menu
        cancel_button = gui_support.Button(self.frame_modal, label="Return to Main Menu", pos=(-1, back_button.GetPosition()[1] + back_button.GetSize()[1] + 5), size=(150, 30))
        cancel_button.Bind(wx.EVT_BUTTON, self.on_return_to_main_menu)
        cancel_button.Centre(wx.HORIZONTAL)

        self.frame_modal.SetSize((-1, cancel_button.GetPosition()[1] + cancel_button.GetSize()[1] + 40))
        self.frame_modal.ShowWindowModal()


    def on_select_partition(self, disk: dict, partition: dict, installer: dict) -> None:
        message = f"Are you sure you want to erase the partition '{partition['name']}' ({partition['identifier']}) on '{disk['name']}'?\nAll data on this partition will be lost, this cannot be undone.\nOther partitions on this disk will not be touched."
        if partition["content"] == "Apple_APFS":
            message += "\n\nThis partition is an APFS container: every volume inside it will be erased."
        if disk.get("scheme") != "GUID_partition_scheme":
            message += "\n\nWarning: this disk does not use a GUID partition map. Macs may not boot the installer from it, and installing OpenCore to this disk afterwards may fail."

        answer = wx.MessageBox(message, "Confirmation", wx.YES_NO | wx.NO_DEFAULT | wx.ICON_QUESTION)
        if answer != wx.YES:
            return

        logging.info(f"Selected partition: {partition['identifier']} ({partition['name']}) on {disk['name']}")
        self._start_flash(disk, installer, partition)


    def _start_flash(self, disk: dict, installer: dict, partition: dict = None) -> None:
        self.frame_modal.Destroy()

        for child in self.GetChildren():
            child.Destroy()

        self.SetSize((450, -1))

        # Title: Creating Installer: {installer_name}
        title_label = wx.StaticText(self, label=f"Creating Installer: {installer['Short Name']}", pos=(-1,1))
        title_label.SetFont(gui_support.font_factory(19, wx.FONTWEIGHT_BOLD))
        title_label.Centre(wx.HORIZONTAL)

        # Label: Creating macOS installers can take 30min+ on slower USB drives.
        warning_label = wx.StaticText(self, label="Creating macOS installers can take 30min+ on slower USB drives.", pos=(-1, title_label.GetPosition()[1] + title_label.GetSize()[1] + 5))
        warning_label.SetFont(gui_support.font_factory(11, wx.FONTWEIGHT_NORMAL))
        warning_label.Centre(wx.HORIZONTAL)

        # Label: We will notify you when the installer is ready.
        warning_label = wx.StaticText(self, label="We will notify you when the installer is ready.", pos=(-1, warning_label.GetPosition()[1] + warning_label.GetSize()[1] + 5))
        warning_label.SetFont(gui_support.font_factory(11, wx.FONTWEIGHT_NORMAL))
        warning_label.Centre(wx.HORIZONTAL)

        # Label: Bytes Written: 0 MB
        bytes_written_label = wx.StaticText(self, label="Bytes Written: 0.00 MB", pos=(-1, warning_label.GetPosition()[1] + warning_label.GetSize()[1] + 5))
        bytes_written_label.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_NORMAL))
        bytes_written_label.Centre(wx.HORIZONTAL)

        # Progress bar
        progress_bar = wx.Gauge(self, range=100, pos=(-1, bytes_written_label.GetPosition()[1] + bytes_written_label.GetSize()[1] + 5), size=(300, 30))
        progress_bar.Centre(wx.HORIZONTAL)

        progress_bar_animation = gui_support.GaugePulseCallback(self.constants, progress_bar)
        progress_bar_animation.start_pulse()

        # Set size of frame
        self.SetSize((-1, progress_bar.GetPosition()[1] + progress_bar.GetSize()[1] + 40))
        self.Show()

        # Prepare resources
        if self._prepare_resources(installer['Path'], disk['identifier'], partition) is False:
            logging.error("Failed to prepare resources, cannot continue.")
            wx.MessageBox("Failed to prepare resources, cannot continue.", "Error", wx.OK | wx.ICON_ERROR)
            self.on_return_to_main_menu()
            return

        # Base Size
        estimated_size = 16000
        # AutoPkg (700MB~)
        estimated_size += 700 if installer['OS'] >= os_data.os_data.big_sur else 0
        # KDK (700MB~, and overhead for copying to installer)
        estimated_size += 700 * 2 if installer['OS'] >= os_data.os_data.ventura else 0

        progress_bar_animation.stop_pulse()
        progress_bar.SetRange(estimated_size)

        # /dev/diskX -> diskX
        root_disk = disk['identifier'][5:]
        # Volume createinstallmedia writes to:
        # - Whole disk: eraseDisk creates the ESP at s1 and the main partition at s2
        # - Partition:  the selected partition keeps its identifier
        target_partition = partition['identifier'] if partition else root_disk + "s2"
        initial_bytes_written = float(utilities.monitor_disk_output(root_disk))
        self.result = False
        def _flash():
            logging.info(f"Flashing {installer['Path']} to {target_partition}")
            self.result = self._flash_installer(target_partition)

        thread = threading.Thread(target=_flash)
        thread.start()

        # Wait for installer to be created
        while thread.is_alive():
            try:
                total_bytes_written = float(utilities.monitor_disk_output(root_disk))
            except:
                total_bytes_written = initial_bytes_written
            bytes_written = total_bytes_written - initial_bytes_written
            bytes_written_label.SetLabel(f"Bytes Written: {bytes_written:.2f} MB")
            try:
                bytes_written = int(bytes_written)
            except:
                bytes_written = 0
            clamped_progress = min(max(bytes_written, 0), estimated_size)
            progress_bar.SetValue(clamped_progress)

            wx.Yield()
            thread.join(timeout=self.constants.thread_sleep_interval)

        if self.result is False:
            progress_bar.SetValue(0)
            if self.flash_canceled:
                logging.info("Installer creation canceled by user.")
                wx.MessageBox(
                    "Administrator authentication was canceled. Your disk was not modified.",
                    "Canceled",
                    wx.OK | wx.ICON_INFORMATION,
                )
            else:
                logging.error("Failed to flash installer, cannot continue.")
                wx.MessageBox(
                    self.flash_error_message or "Failed to create macOS installer.",
                    "Error",
                    wx.OK | wx.ICON_ERROR,
                )
            self.on_return_to_main_menu()
            return

        # Next verify the installer
        progress_bar_animation = gui_support.GaugePulseCallback(self.constants, progress_bar)
        progress_bar_animation.start_pulse()

        bytes_written_label.SetLabel("Validating Installer Integrity...")
        error_message = self._validate_installer_pkg(target_partition)

        progress_bar_animation.stop_pulse()

        if error_message != "":
            progress_bar.SetValue(0)
            wx.MessageBox(f"Failed to validate installer, cannot continue.\n This can generally happen due to a faulty USB drive, as flashing is an intensive process that can trigger hardware faults not normally seen. \n\n{error_message}", "Corrupted Installer!", wx.OK | wx.ICON_ERROR)
            self.on_return_to_main_menu()
            return

        progress_bar.SetValue(estimated_size)

        if gui_support.CheckProperties(self.constants).host_can_build() is False:
            wx.MessageBox("Installer created successfully! If you want to install OpenCore to this USB, you will need to change the Target Model in settings", "Successfully created the macOS installer!", wx.OK | wx.ICON_INFORMATION)
            self.on_return_to_main_menu()
            return

        answer = wx.MessageBox("Installer created successfully, would you like to continue and Install OpenCore to this disk?", "Successfully created the macOS installer!", wx.YES_NO | wx.ICON_QUESTION)
        if answer != wx.YES:
            self.on_return_to_main_menu()
            return

        # Install OpenCore
        self.Hide()
        gui_build.BuildFrame(
            parent=None,
            title=self.title,
            global_constants=self.constants,
            screen_location=self.GetPosition(),
            install=True
        )
        self.Destroy()


    def on_create_iso(self, installer: dict) -> None:
        """
        Ask where to save the installer image, then create it
        """
        # wx.FileDialog(wx.FD_SAVE) asserts on macOS with a single wildcard pair
        # (see gui_oc_settings.on_save), so pick the folder and name the file ourselves
        with wx.DirDialog(self.frame_modal, "Select where to save the macOS installer image", style=wx.DD_DEFAULT_STYLE | wx.DD_NEW_DIR_BUTTON) as dirDialog:
            if dirDialog.ShowModal() == wx.ID_CANCEL:
                return
            output_path = Path(dirDialog.GetPath()) / macos_installer_handler.InstallerImageCreation.default_file_name(installer)

        if output_path.is_dir():
            wx.MessageBox(f"'{output_path}' is a folder, please choose another location.", "Error", wx.OK | wx.ICON_ERROR)
            return
        if output_path.exists() or output_path.is_symlink():
            answer = wx.MessageBox(f"'{output_path.name}' already exists in this folder.\nDo you want to replace it?", "Replace Existing Image?", wx.YES_NO | wx.NO_DEFAULT | wx.ICON_QUESTION)
            if answer != wx.YES:
                return

        image = macos_installer_handler.InstallerImageCreation(installer, str(output_path))
        if image.has_enough_space() is False:
            wx.MessageBox(image.error_msg, "Not Enough Free Space", wx.OK | wx.ICON_ERROR)
            return

        logging.info(f"Creating installer image of {installer['Short Name']} at {output_path}")
        self._start_iso(installer, image)


    def _start_iso(self, installer: dict, image: macos_installer_handler.InstallerImageCreation) -> None:
        self.frame_modal.Destroy()

        for child in self.GetChildren():
            child.Destroy()

        self.SetSize((450, -1))

        # Title: Creating Installer Image: {installer_name}
        title_label = wx.StaticText(self, label=f"Creating Installer Image: {installer['Short Name']}", pos=(-1,1))
        title_label.SetFont(gui_support.font_factory(19, wx.FONTWEIGHT_BOLD))
        title_label.Centre(wx.HORIZONTAL)

        # Label: Creating installer images can take 30min+.
        warning_label = wx.StaticText(self, label="Creating installer images can take 30min+.", pos=(-1, title_label.GetPosition()[1] + title_label.GetSize()[1] + 5))
        warning_label.SetFont(gui_support.font_factory(11, wx.FONTWEIGHT_NORMAL))
        warning_label.Centre(wx.HORIZONTAL)

        # Label: We will notify you when the image is ready.
        warning_label = wx.StaticText(self, label="We will notify you when the image is ready.", pos=(-1, warning_label.GetPosition()[1] + warning_label.GetSize()[1] + 5))
        warning_label.SetFont(gui_support.font_factory(11, wx.FONTWEIGHT_NORMAL))
        warning_label.Centre(wx.HORIZONTAL)

        # Label: current step
        status_label = wx.StaticText(self, label="Creating disk image...", pos=(-1, warning_label.GetPosition()[1] + warning_label.GetSize()[1] + 5))
        status_label.SetFont(gui_support.font_factory(13, wx.FONTWEIGHT_NORMAL))
        status_label.Centre(wx.HORIZONTAL)

        # Progress bar
        progress_bar = wx.Gauge(self, range=100, pos=(-1, status_label.GetPosition()[1] + status_label.GetSize()[1] + 5), size=(300, 30))
        progress_bar.Centre(wx.HORIZONTAL)

        progress_bar_animation = gui_support.GaugePulseCallback(self.constants, progress_bar)
        progress_bar_animation.start_pulse()

        # Set size of frame
        self.SetSize((-1, progress_bar.GetPosition()[1] + progress_bar.GetSize()[1] + 40))
        self.Show()

        def _set_status(label: str) -> None:
            status_label.SetLabel(label)
            status_label.Centre(wx.HORIZONTAL)

        def _run_step(target) -> object:
            result = None
            def _step():
                nonlocal result
                result = target()
            thread = threading.Thread(target=_step)
            thread.start()
            gui_support.wait_for_thread(thread)
            return result

        error_message = ""
        self._flash_stop_event.clear()
        utilities.disable_sleep_while_running()
        package_thread = threading.Thread(target=self._auto_package_handler)
        package_thread.start()
        try:
            if _run_step(image.create_and_attach) is False:
                error_message = image.error_msg
                return

            _set_status("Running createinstallmedia...")
            success, output = _run_step(image.run_createinstallmedia)
            if success is False:
                truncated_output = _truncate_dialog_text(output)
                error_message = f"{image.error_msg}\n\nOutput:\n{truncated_output}" if truncated_output else image.error_msg
                return

            _set_status("Adding Root Patcher packages...")
            gui_support.wait_for_thread(package_thread)
            _run_step(lambda: self._install_installer_pkg(image.partition))

            _set_status("Validating Installer Integrity...")
            validation_error = self._validate_installer_pkg(image.partition)
            if validation_error != "":
                error_message = f"Failed to validate installer image.\n\n{validation_error}"
                return

            _set_status("Converting to .iso...")
            if _run_step(image.finalize) is False:
                error_message = image.error_msg
                return
        finally:
            if error_message != "":
                self._stop_autopkg_download()
            gui_support.wait_for_thread(package_thread)
            _run_step(image.cleanup)
            utilities.enable_sleep_after_running()
            progress_bar_animation.stop_pulse()

            if error_message != "":
                logging.error(f"Failed to create installer image: {error_message}")
                progress_bar.SetValue(0)
                wx.MessageBox(f"Failed to create installer image.\n\n{error_message}", "Error", wx.OK | wx.ICON_ERROR)
                self.on_return_to_main_menu()

        progress_bar.SetValue(100)
        wx.MessageBox(f"Installer image created successfully:\n{image.output_path}\n\nYou can boot it in a virtual machine or write it to a USB drive.", "Successfully created the macOS installer image!", wx.OK | wx.ICON_INFORMATION)
        self.on_return_to_main_menu()


    def _prepare_resources(self, installer_path: str, disk: str, partition: dict = None) -> bool:

        def prepare_commands(self, installer_path: str, disk: str, partition: dict):
            self.installer_commands = macos_installer_handler.InstallerCreation().prepare_installer_creation_commands(installer_path, disk, partition)
            self.prepare_result = self.installer_commands is not None

        thread = threading.Thread(target=prepare_commands, args=(self, installer_path, disk, partition))
        thread.start()

        gui_support.wait_for_thread(thread)

        return self.prepare_result


    def _stop_autopkg_download(self) -> None:
        self._flash_stop_event.set()
        download = self._autopkg_download
        if download is not None:
            download.stop()


    def _flash_installer(self, disk) -> bool:
        self.flash_error_message = ""
        self.flash_canceled = False
        self._flash_stop_event.clear()

        if not self.installer_commands:
            logging.error("Installer commands were not prepared")
            self.flash_error_message = "Installer commands were not prepared."
            return False

        erase_cmd, createinstallmedia_cmd = self.installer_commands
        utilities.disable_sleep_while_running()
        logging.info("Creating macOS installer")

        download_thread = threading.Thread(target=self._auto_package_handler)
        download_thread.start()
        success = False

        try:
            logging.info(f"Running disk erase command: {erase_cmd}")
            logging.info(f"Prepared createinstallmedia command: {createinstallmedia_cmd}")

            run_started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            result = subprocess_wrapper.run_sequence_as_root_with_app_tcc(
                [erase_cmd, createinstallmedia_cmd],
                reason="BridgePatcher needs your administrative password to format the target disk and create the macOS installer",
                capture_output=True,
                text=True,
            )

            if subprocess_wrapper.is_authorization_canceled(result):
                self.flash_canceled = True
                logging.info("macOS installer creation canceled by user")
                return False

            output = result.stdout or ""
            error = result.stderr or ""

            if result.returncode != 0 or "Install media now available at" not in output:
                logging.error(f"Failed to create macOS installer (exit {result.returncode})")
                if output:
                    logging.error(f"Installer stdout:\n{output}")
                if error:
                    logging.error(f"Installer stderr:\n{error}")
                tcc_summaries = _collect_relevant_tcc_denials(run_started)
                self.flash_error_message = format_flash_error_message(output, error, tcc_summaries)
                return False

            logging.info("Successfully created macOS installer")

            # Wait for the background AutoPkg download without touching the wx main loop
            download_thread.join()

            logging.info("Installing Root Patcher to drive")
            self._install_installer_pkg(disk)

            success = True
            return True
        except Exception as exc:
            logging.exception("Unexpected error while creating macOS installer")
            self.flash_error_message = f"Failed to create macOS installer.\n\n{exc}"
            return False
        finally:
            if not success:
                self._stop_autopkg_download()
                download_thread.join(timeout=5)
            utilities.enable_sleep_after_running()


    def _auto_package_handler(self):
        """
        Function's main goal is to grab the correct AutoPkg-Assets-T2.pkg and unzip it
        Note the following:
            - When running a release build, pull from Github's release page with the same versioning
            - When running from source/unable to find on Github, use the nightly.link variant
            - If nightly also fails, fall back to the manually uploaded variant
        """
        if self._flash_stop_event.is_set():
            return

        link = self.constants.installer_pkg_url

        if link.endswith(".zip"):
            path = self.constants.installer_pkg_zip_path
        else:
            path = self.constants.installer_pkg_path

        autopkg_download = network_handler.DownloadObject(link, path)
        self._autopkg_download = autopkg_download
        try:
            if self._flash_stop_event.is_set():
                return
            autopkg_download.download(spawn_thread=False)
        finally:
            self._autopkg_download = None

        if self._flash_stop_event.is_set() or autopkg_download.download_complete is False:
            if not self._flash_stop_event.is_set():
                logging.warning("Failed to download Install.pkg")
                logging.warning(autopkg_download.error_msg)
            return

        # Download thread will re-enable Idle Sleep after downloading
        utilities.disable_sleep_while_running()

        # Verify against the release's published SHA256 when downloading from a GitHub release
        if link.startswith("https://github.com/") and "/releases/download/" in link:
            published, checksum_error = updates.published_sha256(link)
            if published is None:
                logging.error(f"Refusing unverified AutoPkg download ({checksum_error})")
                Path(path).unlink(missing_ok=True)
                return
            actual = updates.sha256_of_file(path)
            if actual != published:
                logging.error(f"AutoPkg SHA256 mismatch (expected {published}, got {actual})")
                Path(path).unlink(missing_ok=True)
                return

        if not str(path).endswith(".zip"):
            return
        try:
            utilities.validate_zip_members(Path(self.constants.installer_pkg_zip_path), Path(self.constants.payload_path))
        except (ValueError, OSError) as exc:
            logging.error(f"Refusing unsafe AutoPkg ZIP archive: {exc}")
            Path(self.constants.installer_pkg_zip_path).unlink(missing_ok=True)
            return
        if Path(self.constants.installer_pkg_path).exists():
            subprocess.run(["/bin/rm", self.constants.installer_pkg_path])
        subprocess.run(["/usr/bin/ditto", "-V", "-x", "-k", "--sequesterRsrc", "--rsrc", self.constants.installer_pkg_zip_path, self.constants.payload_path])


    def _install_installer_pkg(self, disk):
        # 'disk' is the partition createinstallmedia wrote to (ex. disk4s2)

        if not Path(self.constants.installer_pkg_path).exists():
            return

        path = utilities.grab_mount_point_from_disk(disk)
        if not Path(path + "/System/Library/CoreServices/SystemVersion.plist").exists():
            return

        os_version = plistlib.load(Path(path + "/System/Library/CoreServices/SystemVersion.plist").open("rb"))
        kernel_version = os_data.os_conversion.os_to_kernel(os_version["ProductVersion"])
        if int(kernel_version) < os_data.os_data.big_sur:
            logging.info("Installer unsupported, requires Big Sur or newer")
            return

        subprocess.run(["/bin/mkdir", "-p", f"{path}/Library/Packages/"])
        subprocess.run(generate_copy_arguments(self.constants.installer_pkg_path, f"{path}/Library/Packages/"))

        # Chainload KDK and Metallib
        self._chainload_metallib(os_version["ProductBuildVersion"], os_version["ProductVersion"], Path(path + "/Library/Packages/"))
        self._kdk_chainload(os_version["ProductBuildVersion"], os_version["ProductVersion"], Path(path + "/Library/Packages/"))


    def _kdk_chainload(self, build: str, version: str, download_dir: str):
        """
        Download the correct KDK to be chainloaded in the macOS installer

        Parameters
            build (str): The build number of the macOS installer (e.g. 20A5343j)
            version (str): The version of the macOS installer (e.g. 11.0.1)
        """

        kdk_dmg_path = Path(download_dir) / "KDK.dmg"
        kdk_pkg_path = Path(download_dir) / "KDK.pkg"

        if kdk_dmg_path.exists():
            kdk_dmg_path.unlink()
        if kdk_pkg_path.exists():
            kdk_pkg_path.unlink()

        logging.info("Initiating KDK download")
        logging.info(f"- Build: {build}")
        logging.info(f"- Version: {version}")
        logging.info(f"- Working Directory: {download_dir}")

        kdk_obj = kdk_handler.KernelDebugKitObject(self.constants, build, version, ignore_installed=True)
        if kdk_obj.success is False:
            logging.info("Failed to retrieve KDK")
            logging.info(kdk_obj.error_msg)
            return

        kdk_download_obj = kdk_obj.retrieve_download(override_path=kdk_dmg_path)
        if kdk_download_obj is None:
            logging.info("Failed to retrieve KDK")
            logging.info(kdk_obj.error_msg)

        # Check remaining disk space before downloading
        space = utilities.get_free_space(download_dir)
        if space < (kdk_obj.kdk_url_expected_size * 2):
            logging.info("Not enough disk space to download and install KDK")
            logging.info("Attempting to download locally first")
            if space < kdk_obj.kdk_url_expected_size:
                logging.info("Not enough disk space to install KDK, skipping")
                return
            # Ideally we'd download the KDK onto the disk to display progress in the UI
            # However we'll just download to our temp directory and move it to the target disk
            kdk_dmg_path = self.constants.kdk_download_path

        kdk_download_obj.download(spawn_thread=False)
        if kdk_download_obj.download_complete is False:
            logging.info("Failed to download KDK")
            logging.info(kdk_download_obj.error_msg)
            return

        if not kdk_dmg_path.exists():
            logging.info(f"KDK missing: {kdk_dmg_path}")
            return

        # Now that we have a KDK, extract it to get the pkg
        with tempfile.TemporaryDirectory() as mount_point:
            logging.info("Mounting KDK")
            result = subprocess.run(["/usr/bin/hdiutil", "attach", kdk_dmg_path, "-mountpoint", mount_point, "-nobrowse"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if result.returncode != 0:
                logging.info("Failed to mount KDK")
                subprocess_wrapper.log(result)
                return

            logging.info("Copying KDK")
            subprocess.run(generate_copy_arguments(f"{mount_point}/KernelDebugKit.pkg", kdk_pkg_path))

            logging.info("Unmounting KDK")
            result = subprocess.run(["/usr/bin/hdiutil", "detach", mount_point], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if result.returncode != 0:
                logging.info("Failed to unmount KDK")
                subprocess_wrapper.log(result)
                return

        logging.info("Removing KDK Disk Image")
        kdk_dmg_path.unlink()


    def _chainload_metallib(self, build: str, version: str, download_dir: str):
        """
        Download the correct Metallib to be chainloaded in the macOS installer
        """

        metallib_pkg_path = Path(download_dir) / "MetallibSupportPkg.pkg"

        if metallib_pkg_path.exists():
            metallib_pkg_path.unlink()

        logging.info("Initiating Metallib download")
        logging.info(f"- Build: {build}")
        logging.info(f"- Version: {version}")
        logging.info(f"- Working Directory: {download_dir}")

        metallib_obj = metallib_handler.MetalLibraryObject(self.constants, build, version, ignore_installed=True)
        if metallib_obj.success is False:
            logging.info("Failed to retrieve Metallib")
            logging.info(metallib_obj.error_msg)
            return

        metallib_download_obj = metallib_obj.retrieve_download(override_path=metallib_pkg_path)
        if metallib_download_obj is None:
            logging.info("Failed to retrieve Metallib")
            logging.info(metallib_obj.error_msg)

        # Check remaining disk space before downloading
        space = utilities.get_free_space(download_dir)
        size = 100 * 1024 * 1024
        if space < size:
            logging.info("Not enough disk space to download and install Metallib")
            return

        metallib_download_obj.download(spawn_thread=False)
        if metallib_download_obj.download_complete is False:
            logging.info("Failed to download Metallib")
            logging.info(metallib_download_obj.error_msg)
            return

        if not metallib_pkg_path.exists():
            logging.info(f"Metallib missing: {metallib_pkg_path}")
            return


    def _validate_installer_pkg(self, disk: str) -> bool:
        logging.info("Validating installer pkg")
        error_message = ""
        def _integrity_check():
            nonlocal error_message
            for folder in Path(utilities.grab_mount_point_from_disk(disk)).glob("*.app"):
                if folder.is_dir():
                    dmg_path = folder / "Contents" / "SharedSupport" / "SharedSupport.dmg"
                    break

            if not Path(dmg_path).exists():
                logging.error(f"Failed to find {dmg_path}")
                error_message = f"Failed to find {dmg_path}"
                return error_message
            result = subprocess.run(["/usr/bin/hdiutil", "verify", dmg_path],stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if result.returncode != 0:
                if result.stdout:
                    logging.error(result.stdout.decode("utf-8"))
                    error_message = "STDOUT: " + result.stdout.decode("utf-8")
                if result.stderr:
                    logging.error(result.stderr.decode("utf-8"))
                    error_message += "\n\nSTDERR: " + result.stderr.decode("utf-8")


        thread = threading.Thread(target=_integrity_check)
        thread.start()
        gui_support.wait_for_thread(thread)

        if error_message == "":
            logging.info("Installer pkg validated")
            return error_message

        return error_message


    def on_return_to_main_menu(self, event: wx.Event = None):
        if self.frame_modal:
            self.frame_modal.Hide()
        if self:
            if isinstance(self, wx.Frame):
                self.Hide()
        main_menu_frame = gui_main_menu.MainFrame(
            None,
            title=self.title,
            global_constants=self.constants,
            screen_location=self.GetScreenPosition()
        )
        main_menu_frame.Show()
        if self.frame_modal:
            self.frame_modal.Destroy()
        if self:
            if isinstance(self, wx.Frame):
                self.Destroy()
