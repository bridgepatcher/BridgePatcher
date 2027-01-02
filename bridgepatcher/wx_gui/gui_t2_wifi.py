"""
gui_t2_wifi.py: SSV-safe T2 Broadcom Wi-Fi firmware staging dialog and helpers
"""

from __future__ import annotations

import logging
import threading
from pathlib import Path

import wx

from .. import constants
from ..datasets import os_data
from ..support import t2_wifi_firmware
from . import gui_support


class T2WifiFirmwareDialog(wx.Dialog):
    """
    Modal dialog for verifying and staging user-owned Apple Broadcom Wi-Fi firmware
    into /usr/local/share/firmware/wifi/<subdir>/ without modifying the SSV.
    """

    def __init__(
        self,
        parent: wx.Window,
        global_constants: constants.Constants,
        offer_restart: bool = True,
    ) -> None:
        super().__init__(
            parent,
            title="Stage T2 Wi-Fi Firmware",
            style=wx.DEFAULT_DIALOG_STYLE,
        )
        self.constants: constants.Constants = global_constants
        self.offer_restart: bool = offer_restart

        spec = t2_wifi_firmware.get_verified_host_wifi_spec(self.constants.computer)
        if spec is None:
            raise RuntimeError("This Mac does not support verified SSV-safe T2 Wi-Fi firmware staging.")

        self.model, self.chip, self.subdir = spec
        self.selected_source: Path | None = None
        self.use_apple_download: bool = False
        self.target_root: Path = Path("/")
        self.staged_ok: bool = False
        self._staging_in_progress: bool = False
        self._pulse: gui_support.GaugePulseCallback | None = None

        self._build_ui()
        self._refresh_state()
        self.Bind(wx.EVT_CLOSE, self._on_close)
        self.CentreOnParent()

    def _build_ui(self) -> None:
        outer = wx.BoxSizer(wx.VERTICAL)

        title = wx.StaticText(self, label="Stage T2 Wi-Fi Firmware (SSV-Safe)")
        title.SetFont(gui_support.font_factory(16, wx.FONTWEIGHT_BOLD))
        outer.Add(title, 0, wx.ALL, 14)

        subtitle = wx.StaticText(self, label=f"{self.model}  \u2014  Broadcom {self.chip} ({self.subdir})")
        subtitle.SetFont(gui_support.font_factory(12, wx.FONTWEIGHT_BOLD))
        outer.Add(subtitle, 0, wx.LEFT | wx.RIGHT | wx.BOTTOM, 14)

        intro = wx.StaticText(
            self,
            label=(
                f"macOS Tahoe removed the Broadcom {self.chip} firmware folder. "
                f"BridgePatcher verifies your Mac's own Apple firmware against known SHA-256 digests "
                f"and copies it into /usr/local/share/firmware/wifi/{self.subdir} without modifying "
                f"/System (SSV and SIP stay untouched)."
            ),
        )
        intro.SetFont(gui_support.font_factory(11, wx.FONTWEIGHT_NORMAL))
        intro.Wrap(480)
        outer.Add(intro, 0, wx.LEFT | wx.RIGHT | wx.BOTTOM, 14)

        # Target section
        target_box = wx.StaticBox(self, label="Target macOS Volume")
        target_sizer = wx.StaticBoxSizer(target_box, wx.VERTICAL)

        self.target_path_label = wx.StaticText(target_box, label="")
        self.target_path_label.SetFont(gui_support.font_factory(11, wx.FONTWEIGHT_NORMAL))
        target_sizer.Add(self.target_path_label, 0, wx.LEFT | wx.RIGHT | wx.TOP, 8)

        self.target_status_label = wx.StaticText(target_box, label="")
        self.target_status_label.SetFont(gui_support.font_factory(11, wx.FONTWEIGHT_BOLD))
        target_sizer.Add(self.target_status_label, 0, wx.LEFT | wx.RIGHT | wx.TOP, 6)

        target_btn_row = wx.BoxSizer(wx.HORIZONTAL)
        self.change_target_btn = gui_support.Button(target_box, label="Change Target Volume...")
        self.change_target_btn.Bind(wx.EVT_BUTTON, self._on_choose_target)
        target_btn_row.Add(self.change_target_btn, 0, wx.RIGHT, 8)

        self.reset_target_btn = gui_support.Button(target_box, label="Use Current Volume (/)")
        self.reset_target_btn.Bind(wx.EVT_BUTTON, self._on_reset_target)
        target_btn_row.Add(self.reset_target_btn, 0)

        target_sizer.Add(target_btn_row, 0, wx.ALL, 8)
        outer.Add(target_sizer, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 14)

        # Donor source section
        source_box = wx.StaticBox(self, label="Donor Apple Firmware Source (macOS 12\u201315)")
        source_sizer = wx.StaticBoxSizer(source_box, wx.VERTICAL)

        self.source_status_label = wx.StaticText(source_box, label="")
        self.source_status_label.SetFont(gui_support.font_factory(11, wx.FONTWEIGHT_NORMAL))
        source_sizer.Add(self.source_status_label, 0, wx.LEFT | wx.RIGHT | wx.TOP, 8)

        source_btn_row1 = wx.BoxSizer(wx.HORIZONTAL)
        self.choose_source_btn = gui_support.Button(source_box, label="Choose Donor Folder...")
        self.choose_source_btn.Bind(wx.EVT_BUTTON, self._on_choose_source)
        source_btn_row1.Add(self.choose_source_btn, 0, wx.RIGHT, 8)

        self.choose_installer_btn = gui_support.Button(source_box, label="Choose Installer...")
        self.choose_installer_btn.Bind(wx.EVT_BUTTON, self._on_choose_installer)
        source_btn_row1.Add(self.choose_installer_btn, 0)

        source_btn_row2 = wx.BoxSizer(wx.HORIZONTAL)
        self.fetch_apple_btn = gui_support.Button(source_box, label="Fetch from Apple (~60 MB)")
        self.fetch_apple_btn.Bind(wx.EVT_BUTTON, self._on_use_apple_download)
        source_btn_row2.Add(self.fetch_apple_btn, 0, wx.RIGHT, 8)

        self.auto_source_btn = gui_support.Button(source_box, label="Auto-Detect")
        self.auto_source_btn.Bind(wx.EVT_BUTTON, self._on_auto_source)
        source_btn_row2.Add(self.auto_source_btn, 0)

        source_sizer.Add(source_btn_row1, 0, wx.LEFT | wx.RIGHT | wx.TOP, 8)
        source_sizer.Add(source_btn_row2, 0, wx.ALL, 8)
        outer.Add(source_sizer, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 14)

        # Progress bar (shown only while staging)
        self.progress_bar = wx.Gauge(self, range=100, size=(460, 16))
        self.progress_bar.Hide()
        outer.Add(self.progress_bar, 0, wx.ALIGN_CENTER_HORIZONTAL | wx.LEFT | wx.RIGHT | wx.BOTTOM, 10)

        # Action buttons
        action_row = wx.BoxSizer(wx.HORIZONTAL)
        action_row.AddStretchSpacer()

        self.close_btn = gui_support.Button(self, id=wx.ID_CANCEL, label="Close")
        self.close_btn.Bind(wx.EVT_BUTTON, self._on_close)
        action_row.Add(self.close_btn, 0, wx.RIGHT, 8)

        self.stage_btn = gui_support.Button(self, id=wx.ID_ANY, label="Stage Firmware")
        self.stage_btn.Bind(wx.EVT_BUTTON, self._on_stage)
        action_row.Add(self.stage_btn, 0)

        outer.Add(action_row, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 14)

        self.SetSizerAndFit(outer)

    def _inspect_target(self) -> tuple[bool, Path | None, bool, str]:
        """
        Return (target_valid, dest_dir, already_staged, status_text).
        """
        try:
            dest_dir = t2_wifi_firmware.staged_firmware_dir(self.model, target_root=self.target_root)
        except (ValueError, OSError) as exc:
            return False, None, False, f"Invalid target: {exc}"

        if dest_dir is None:
            return False, None, False, "Model is not eligible for firmware staging."

        if dest_dir.is_dir():
            result = t2_wifi_firmware.verify_firmware_dir(self.subdir, dest_dir)
            if result.ok:
                return True, dest_dir, True, f"Staged and verified ({result.matched_files}/{result.expected_files} files)."
            detail = result.errors[0] if result.errors else "incomplete files"
            return True, dest_dir, False, f"Incomplete or unverified files at destination ({detail})."

        return True, dest_dir, False, "Not staged yet."

    def _refresh_state(self) -> None:
        target_valid, dest_dir, already_staged, target_status = self._inspect_target()

        if self.target_root == Path("/"):
            target_desc = f"Destination: {dest_dir or '/usr/local/share/firmware/wifi/' + self.subdir} (current volume)"
        elif dest_dir is not None:
            target_desc = f"Destination: {dest_dir}"
        else:
            target_desc = f"Selected target: {self.target_root}"

        self.target_path_label.SetLabel(target_desc)
        self.target_path_label.Wrap(460)
        self.target_status_label.SetLabel(f"Status: {target_status}")
        self.target_status_label.Wrap(460)
        self.reset_target_btn.Enable(self.target_root != Path("/"))

        donor_dir, checked = t2_wifi_firmware.find_verified_donor_dir(
            self.model,
            explicit_source=self.selected_source,
        )
        installer_source: Path | None = None
        if donor_dir is None:
            if self.selected_source is not None and t2_wifi_firmware.is_installer_source(self.selected_source):
                installer_source = self.selected_source
            elif self.selected_source is None:
                local_installers = t2_wifi_firmware.find_local_installer_sources(subdir=self.subdir)
                if local_installers:
                    installer_source = local_installers[0]

        self._active_installer_source = installer_source
        using_apple = self.use_apple_download and donor_dir is None and self.selected_source is None
        self.fetch_apple_btn.Enable(donor_dir is None)
        self.auto_source_btn.Enable(self.selected_source is not None or self.use_apple_download)

        if donor_dir is not None:
            prefix = "Selected donor (verified):" if self.selected_source is not None else "Auto-detected donor (verified):"
            source_text = f"{prefix} {donor_dir}"
        elif using_apple:
            hint = t2_wifi_firmware.installer_hint_for_subdir(self.subdir)
            source_text = (
                f"Selected source: Official Apple CDN ({hint}, downloads ~60 MB partial slices "
                f"on stage and verifies every file by SHA-256)."
            )
        elif installer_source is not None:
            prefix = (
                "Selected macOS installer (extracts on stage):"
                if self.selected_source is not None
                else "Auto-detected macOS installer (extracts on stage):"
            )
            source_text = f"{prefix} {installer_source}"
        elif self.selected_source is not None:
            detail = checked[0].errors[0] if checked and checked[0].errors else "no matching firmware files found"
            source_text = f"No verified {self.subdir} firmware under {self.selected_source} ({detail})."
        elif checked and checked[0].errors:
            hint = t2_wifi_firmware.installer_hint_for_subdir(self.subdir)
            source_text = (
                f"Checked {checked[0].directory}, but verification failed ({checked[0].errors[0]}). "
                f"Choose another macOS 12\u201315 volume, {self.subdir} folder, {hint}, or click Fetch from Apple (~60 MB)."
            )
        else:
            hint = t2_wifi_firmware.installer_hint_for_subdir(self.subdir)
            source_text = (
                f"No local {self.subdir} firmware found automatically. Click Fetch from Apple (~60 MB) "
                f"to pull only the required files directly from Apple's update CDN, mount a macOS 12\u201315 "
                f"volume, or choose a local {self.subdir} folder / {hint}."
            )

        self.source_status_label.SetLabel(source_text)
        self.source_status_label.Wrap(460)

        has_source = donor_dir is not None or installer_source is not None or using_apple
        if not target_valid:
            self.stage_btn.SetLabel("Stage Firmware")
            self.stage_btn.Disable()
        elif already_staged:
            self.stage_btn.SetLabel("Already Staged")
            self.stage_btn.Disable()
        elif not has_source:
            self.stage_btn.SetLabel("Stage Firmware")
            self.stage_btn.Disable()
        else:
            self.stage_btn.SetLabel("Stage Firmware")
            self.stage_btn.Enable()
            self.stage_btn.SetDefault()

        self.Fit()
        self.Layout()

    def _set_busy(self, busy: bool) -> None:
        self._staging_in_progress = busy
        for control in (
            self.change_target_btn,
            self.reset_target_btn,
            self.choose_source_btn,
            self.choose_installer_btn,
            self.fetch_apple_btn,
            self.auto_source_btn,
            self.stage_btn,
            self.close_btn,
        ):
            control.Enable(not busy)

        if busy:
            if self.use_apple_download:
                busy_label = "Status: Fetching firmware slices from Apple (~60 MB), verifying, and staging..."
            elif getattr(self, "_active_installer_source", None) is not None:
                busy_label = "Status: Extracting, verifying, and staging firmware..."
            else:
                busy_label = "Status: Verifying and staging firmware..."
            self.target_status_label.SetLabel(busy_label)
            self.progress_bar.Show()
            self._pulse = gui_support.GaugePulseCallback(self.constants, self.progress_bar)
            self._pulse.start_pulse()
        else:
            if self._pulse:
                self._pulse.stop_pulse()
                self._pulse = None
            self.progress_bar.Hide()

        self.Fit()
        self.Layout()

    def _on_choose_source(self, event: wx.Event) -> None:
        default_dir = str(self.selected_source) if self.selected_source and self.selected_source.is_dir() else "/Volumes"
        with wx.DirDialog(
            self,
            f"Select a pre-Tahoe macOS volume or folder containing {self.subdir}",
            defaultPath=default_dir,
            style=wx.DD_DEFAULT_STYLE | wx.DD_DIR_MUST_EXIST,
        ) as dlg:
            if dlg.ShowModal() == wx.ID_OK:
                self.use_apple_download = False
                self.selected_source = Path(dlg.GetPath())
                self._refresh_state()

    def _on_choose_installer(self, event: wx.Event) -> None:
        default_dir = (
            str(self.selected_source.parent)
            if self.selected_source and self.selected_source.parent.is_dir()
            else "/Applications"
        )
        hint = t2_wifi_firmware.installer_hint_for_subdir(self.subdir)
        with wx.FileDialog(
            self,
            f"Select {hint} (.app, InstallAssistant.pkg, SharedSupport.dmg, or .zip)",
            defaultDir=default_dir,
            wildcard="macOS Installers (*.app;*.pkg;*.dmg;*.zip)|*.app;*.pkg;*.dmg;*.zip|All files (*.*)|*.*",
            style=wx.FD_OPEN | wx.FD_FILE_MUST_EXIST,
        ) as dlg:
            if dlg.ShowModal() == wx.ID_OK:
                self.use_apple_download = False
                self.selected_source = Path(dlg.GetPath())
                self._refresh_state()

    def _on_use_apple_download(self, event: wx.Event) -> None:
        self.selected_source = None
        self.use_apple_download = True
        self._refresh_state()

    def _on_auto_source(self, event: wx.Event) -> None:
        self.selected_source = None
        self.use_apple_download = False
        self._refresh_state()

    def _on_choose_target(self, event: wx.Event) -> None:
        default_dir = "/Volumes" if self.target_root == Path("/") else str(self.target_root)
        with wx.DirDialog(
            self,
            "Select target macOS volume mount point",
            defaultPath=default_dir,
            style=wx.DD_DEFAULT_STYLE | wx.DD_DIR_MUST_EXIST,
        ) as dlg:
            if dlg.ShowModal() == wx.ID_OK:
                self.target_root = Path(dlg.GetPath())
                self._refresh_state()

    def _on_reset_target(self, event: wx.Event) -> None:
        self.target_root = Path("/")
        self._refresh_state()

    def _on_stage(self, event: wx.Event) -> None:
        if self._staging_in_progress:
            return

        self._set_busy(True)
        outcome: dict[str, object] = {"ok": False, "message": "Unexpected error while staging firmware."}

        def _worker() -> None:
            try:
                ok, message = t2_wifi_firmware.stage_firmware(
                    self.model,
                    self.constants.computer,
                    explicit_source=self.selected_source,
                    target_root=self.target_root,
                    allow_apple_download=self.use_apple_download,
                )
                outcome["ok"] = ok
                outcome["message"] = message
            except Exception as exc:
                logging.exception("Unexpected error while staging T2 Wi-Fi firmware")
                outcome["ok"] = False
                outcome["message"] = f"Unexpected error while staging firmware: {exc}"

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        gui_support.wait_for_thread(thread)

        self._set_busy(False)
        self._refresh_state()

        ok = bool(outcome["ok"])
        message = str(outcome["message"])

        if ok:
            self.staged_ok = True
            logging.info(f"- {message}")
            try:
                resolved_target = t2_wifi_firmware.resolve_target_root(self.target_root)
            except (ValueError, OSError):
                resolved_target = self.target_root
            needs_reboot = (
                self.offer_restart
                and resolved_target == Path("/")
                and self.constants.detected_os >= os_data.os_data.tahoe
            )
            if needs_reboot:
                gui_support.RestartHost(self).restart(
                    message=(
                        f"{message}\n\n"
                        "Restart your Mac for macOS Tahoe to load the staged Wi-Fi firmware.\n\n"
                        "Would you like to restart now?"
                    )
                )
            else:
                dlg = wx.MessageDialog(
                    self,
                    message,
                    "T2 Wi-Fi Firmware Staged",
                    style=wx.OK | wx.ICON_INFORMATION,
                )
                dlg.ShowModal()
                dlg.Destroy()
        else:
            logging.error(f"- {message}")
            dlg = wx.MessageDialog(
                self,
                message,
                "T2 Wi-Fi Firmware Staging Failed",
                style=wx.OK | wx.ICON_ERROR,
            )
            dlg.ShowModal()
            dlg.Destroy()

    def _on_close(self, event: wx.Event) -> None:
        if self._staging_in_progress:
            return
        if self._pulse:
            self._pulse.stop_pulse()
            self._pulse = None
        self.EndModal(wx.ID_OK if self.staged_ok else wx.ID_CANCEL)


def open_t2_wifi_staging_dialog(
    parent: wx.Window,
    global_constants: constants.Constants,
    offer_restart: bool = True,
) -> bool:
    """
    Open the SSV-safe T2 Wi-Fi firmware staging dialog for verified dropped-Wi-Fi T2 Macs.
    Returns True if firmware was staged during the dialog session.
    """
    if t2_wifi_firmware.get_verified_host_wifi_spec(global_constants.computer) is None:
        return False

    dialog = T2WifiFirmwareDialog(parent, global_constants, offer_restart=offer_restart)
    try:
        dialog.ShowModal()
        return dialog.staged_ok
    finally:
        dialog.Destroy()


def prompt_if_t2_wifi_unstaged(
    parent: wx.Window,
    global_constants: constants.Constants,
) -> bool:
    """
    After OpenCore installs on a verified dropped-Wi-Fi T2 host (e.g. MacBookAir8,1 / 8,2),
    offer to stage its local Broadcom firmware if it is not yet staged on /.
    Returns True if firmware was staged.
    """
    spec = t2_wifi_firmware.get_verified_host_wifi_spec(global_constants.computer)
    if spec is None:
        return False

    model, chip, subdir = spec
    if t2_wifi_firmware.is_firmware_staged(model):
        return False

    if global_constants.detected_os >= os_data.os_data.tahoe:
        message = (
            f"OpenCore includes SSV-safe Wi-Fi support for your {model} ({chip}), "
            f"but the Apple {subdir} firmware files are not yet staged in "
            f"/usr/local/share/firmware/wifi/{subdir}.\n\n"
            "Would you like to stage them now before restarting?"
        )
    else:
        message = (
            f"OpenCore includes SSV-safe Wi-Fi support for macOS Tahoe on your {model} ({chip}).\n\n"
            f"Would you like to stage your Mac's {subdir} firmware now (without modifying /System) "
            "before upgrading or booting into Tahoe?"
        )

    prompt = wx.MessageDialog(
        parent,
        message,
        "Stage T2 Wi-Fi Firmware",
        style=wx.YES_NO | wx.YES_DEFAULT | wx.ICON_INFORMATION,
    )
    prompt.SetYesNoLabels("Stage Wi-Fi Firmware", "Skip")
    try:
        answer = prompt.ShowModal()
    finally:
        prompt.Destroy()

    if answer != wx.ID_YES:
        return False

    return open_t2_wifi_staging_dialog(parent, global_constants, offer_restart=False)
