"""Unit tests for bridgepatcher.support.t2_preflight."""

from __future__ import annotations

import json
import subprocess
import unittest
from types import SimpleNamespace
from unittest import mock

from bridgepatcher.datasets import os_data
from bridgepatcher.support import t2_preflight, utilities


def _clean_t2_state(host_model: str = "Macmini8,1", **overrides) -> t2_preflight.T2HostState:
    base = {
        "host_model": host_model,
        "coprocessor_version": t2_preflight.T2_COPROCESSOR_VERSION,
        "secure_boot_policy": 0,
        "external_boot_allowed": True,
        "hardware_model": "J174AP",
        "bridge_build": "22P6105",
        "boot_rom_version": "22.16.15391.0.0,0",
        "bos_update_started": False,
        "ignition_failure_present": False,
        "failed_boot_policy": None,
        "failed_boot_volume_uuid": None,
        "activation_lock_present": False,
        "apple_vtd_attached": True,
        "wifi_firmware_staged": None,
    }
    base.update(overrides)
    return t2_preflight.T2HostState(**base)


class TestParseBridgeTrain(unittest.TestCase):
    def test_parses_build_and_boot_rom_formats(self) -> None:
        self.assertEqual(t2_preflight.parse_bridge_train("17P6610"), 17)
        self.assertEqual(t2_preflight.parse_bridge_train("22P6105"), 22)
        self.assertEqual(t2_preflight.parse_bridge_train("23P2048"), 23)
        self.assertEqual(t2_preflight.parse_bridge_train("24P6005"), 24)
        self.assertEqual(t2_preflight.parse_bridge_train("22.16.15391.0.0,0"), 22)
        self.assertEqual(t2_preflight.parse_bridge_train(None, "22.16.15391.0.0,0"), 22)
        self.assertEqual(t2_preflight.parse_bridge_train(None, "2075.140.4.0.0 (iBridge: 23.16.10306.0.0,0)"), 23)
        self.assertEqual(t2_preflight.parse_bridge_train(None, "24.16.16005.0.0,0"), 24)
        self.assertIsNone(t2_preflight.parse_bridge_train(None, "2075.140.4.0.0"))
        self.assertIsNone(t2_preflight.parse_bridge_train(None, "481.0.0.0.0"))
        self.assertIsNone(t2_preflight.parse_bridge_train(None, None))
        self.assertIsNone(t2_preflight.parse_bridge_train("unknown", "none"))


class TestProbeSpIbridge(unittest.TestCase):
    def test_parses_json_fields(self) -> None:
        payload = {
            "SPiBridgeDataType": [
                {
                    "ibridge_build": "22P6105",
                    "ibridge_boot_rom_version": "22.16.15391.0.0,0",
                    "ibridge_external_boot": "ibridge_external_boot_disallowed",
                }
            ]
        }
        fake_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout=json.dumps(payload), stderr="")
        with mock.patch("bridgepatcher.support.t2_preflight.subprocess.run", return_value=fake_proc):
            build, rom, ext = t2_preflight._probe_sp_ibridge()
        self.assertEqual(build, "22P6105")
        self.assertEqual(rom, "22.16.15391.0.0,0")
        self.assertFalse(ext)

    def test_external_boot_parses_external_drive_and_disallowed(self) -> None:
        self.assertTrue(t2_preflight._parse_external_boot("External Drive"))
        self.assertTrue(t2_preflight._parse_external_boot("Allowed"))
        self.assertFalse(t2_preflight._parse_external_boot("Disallowed"))
        self.assertIsNone(t2_preflight._parse_external_boot("Unknown"))

    def test_falls_back_to_sp_hardware_when_sp_ibridge_lacks_version(self) -> None:
        empty_ibridge = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps({"SPiBridgeDataType": []}), stderr=""
        )
        hw_payload = {
            "SPHardwareDataType": [
                {"boot_rom_version": "2075.140.4.0.0 (iBridge: 23.16.12048.0.0,0)"}
            ]
        }
        hw_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout=json.dumps(hw_payload), stderr="")
        with mock.patch(
            "bridgepatcher.support.t2_preflight.subprocess.run",
            side_effect=[empty_ibridge, hw_proc],
        ):
            build, rom, ext = t2_preflight._probe_sp_ibridge()
        self.assertIsNone(build)
        self.assertEqual(rom, "2075.140.4.0.0 (iBridge: 23.16.12048.0.0,0)")
        self.assertIsNone(ext)
        self.assertEqual(t2_preflight.parse_bridge_train(build, rom), 23)


class TestProbeAppleVtd(unittest.TestCase):
    def test_uses_recursive_root_flag_for_apple_vtd(self) -> None:
        fake_proc = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="+-o AppleVTD  <class AppleVTD, id 0x10000013b, registered, matched, active>",
            stderr="",
        )
        with mock.patch("bridgepatcher.support.t2_preflight.subprocess.run", return_value=fake_proc) as run_mock:
            attached = t2_preflight._probe_apple_vtd_attached()
        self.assertTrue(attached)
        cmd = run_mock.call_args.args[0]
        self.assertEqual(cmd, ["/usr/sbin/ioreg", "-r", "-c", "AppleVTD", "-d", "1"])


class TestEvaluateT2Preflight(unittest.TestCase):
    def test_not_applicable_for_non_t2_cross_model_or_t1(self) -> None:
        res_non_t2 = t2_preflight.evaluate_t2_preflight(_clean_t2_state("iMac19,1"), "iMac19,1")
        self.assertEqual(res_non_t2.status, "not_applicable")

        res_cross = t2_preflight.evaluate_t2_preflight(_clean_t2_state("Macmini8,1"), "MacBookPro15,1")
        self.assertEqual(res_cross.status, "not_applicable")

        res_t1 = t2_preflight.evaluate_t2_preflight(
            _clean_t2_state("Macmini8,1", coprocessor_version=0x10000), "Macmini8,1"
        )
        self.assertEqual(res_t1.status, "not_applicable")

    def test_clean_sequoia_22p_and_tahoe_23p_pass_without_warnings(self) -> None:
        for build, rom, train in (
            ("22P6105", "22.16.15391.0.0,0", 22),
            (None, "22.16.15391.0.0,0", 22),
            ("23P2048", "23.16.10306.0.0,0", 23),
        ):
            res = t2_preflight.evaluate_t2_preflight(
                _clean_t2_state("Macmini8,1", bridge_build=build, boot_rom_version=rom),
                "Macmini8,1",
            )
            self.assertEqual(res.status, "pass")
            self.assertEqual(res.blocks, [])
            self.assertEqual(res.warnings, [])
            self.assertEqual(res.bridge_train, train)

    def test_pre_22p_catalina_and_sonoma_bridgeos_blocks_sequoia_models(self) -> None:
        for build, rom in (("17P6610", "17.16.16610.0.0,0"), (None, "21.16.6074.0.0,0")):
            res = t2_preflight.evaluate_t2_preflight(
                _clean_t2_state("MacBookAir9,1", bridge_build=build, boot_rom_version=rom, wifi_firmware_staged=True),
                "MacBookAir9,1",
            )
            self.assertEqual(res.status, "block")
            self.assertTrue(res.blocked)
            self.assertTrue(any("macOS Sequoia 15" in b for b in res.blocks))
            self.assertEqual(res.app_store_link, os_data.app_store_installer_links[os_data.os_data.sequoia])

    def test_pre_22p_macbookair8_blocks_with_sonoma_guidance_and_app_store_link(self) -> None:
        for model in ("MacBookAir8,1", "MacBookAir8,2"):
            res = t2_preflight.evaluate_t2_preflight(
                _clean_t2_state(
                    model,
                    bridge_build="21P6074",
                    boot_rom_version="21.16.6074.0.0,0",
                    wifi_firmware_staged=True,
                ),
                model,
            )
            self.assertEqual(res.status, "block")
            self.assertTrue(res.blocked)
            self.assertTrue(any("macOS Sonoma 14" in b for b in res.blocks))
            self.assertFalse(any("Sequoia" in b for b in res.blocks))
            self.assertEqual(res.app_store_link, os_data.app_store_installer_links[os_data.os_data.sonoma])

            unreadable = t2_preflight.evaluate_t2_preflight(
                _clean_t2_state(model, bridge_build=None, boot_rom_version=None, wifi_firmware_staged=True),
                model,
            )
            self.assertEqual(unreadable.status, "warn")
            self.assertTrue(any("macOS Sonoma 14" in w for w in unreadable.warnings))
            self.assertFalse(any("Sequoia" in w for w in unreadable.warnings))

    def test_native_tahoe_t2_mac_warns_instead_of_blocking_on_pre_22p_bridgeos(self) -> None:
        res = t2_preflight.evaluate_t2_preflight(
            _clean_t2_state("MacPro7,1", bridge_build="21P6074", boot_rom_version="21.16.6074.0.0,0"),
            "MacPro7,1",
        )
        self.assertEqual(res.status, "warn")
        self.assertFalse(res.blocked)
        self.assertEqual(res.blocks, [])
        self.assertIsNone(res.app_store_link)
        self.assertFalse(any("Unsupported T2 Macs" in w for w in res.warnings))

    def test_secure_boot_vtd_nvram_and_activation_lock_warn_without_blocking(self) -> None:
        state = _clean_t2_state(
            "MacBookPro15,1",
            secure_boot_policy=2,
            hardware_model="x86legacyap",
            bos_update_started=True,
            failed_boot_policy=1,
            apple_vtd_attached=False,
            activation_lock_present=True,
        )
        res = t2_preflight.evaluate_t2_preflight(state, "MacBookPro15,1")
        self.assertEqual(res.status, "warn")
        self.assertFalse(res.blocked)
        self.assertEqual(res.blocks, [])
        self.assertGreaterEqual(len(res.warnings), 6)
        summary = t2_preflight.format_preflight_summary(res)
        self.assertIn("Notes & warnings:", summary)
        self.assertNotIn("Required before continuing:", summary)

    def test_external_boot_disallowed_warns_when_no_security_set(self) -> None:
        state = _clean_t2_state("Macmini8,1", secure_boot_policy=0, external_boot_allowed=False)
        res = t2_preflight.evaluate_t2_preflight(state, "Macmini8,1")
        self.assertEqual(res.status, "warn")
        self.assertTrue(any("External boot is disallowed" in w for w in res.warnings))

    def test_ssv_safe_wifi_staging_warning_for_bcm4355_and_bcm4377b(self) -> None:
        for model, chip in (("MacBookAir8,2", "BCM4355"), ("MacBookAir9,1", "BCM4377b"), ("MacBookPro16,3", "BCM4377b")):
            unstaged = t2_preflight.evaluate_t2_preflight(
                _clean_t2_state(model, wifi_firmware_staged=False), model
            )
            self.assertEqual(unstaged.status, "warn")
            self.assertTrue(any(chip in w and "Stage T2 Wi-Fi Firmware" in w for w in unstaged.warnings))

            staged = t2_preflight.evaluate_t2_preflight(
                _clean_t2_state(model, wifi_firmware_staged=True), model
            )
            self.assertEqual(staged.status, "pass")
            self.assertEqual(staged.warnings, [])

    def test_tahoe_24p_bridgeos_passes_without_warnings(self) -> None:
        res = t2_preflight.evaluate_t2_preflight(
            _clean_t2_state("Macmini8,1", bridge_build="24P6005", boot_rom_version="24.16.16005.0.0,0"),
            "Macmini8,1",
        )
        self.assertEqual(res.status, "pass")
        self.assertEqual(res.blocks, [])
        self.assertEqual(res.warnings, [])
        self.assertEqual(res.bridge_train, 24)

    def test_unreadable_bridgeos_warning_suppression(self) -> None:
        state = _clean_t2_state("Macmini8,1", bridge_build=None, boot_rom_version=None)
        default_res = t2_preflight.evaluate_t2_preflight(state, "Macmini8,1")
        self.assertEqual(default_res.status, "warn")
        self.assertIsNone(default_res.bridge_train)
        self.assertTrue(any("SPiBridgeDataType" in w for w in default_res.warnings))

        suppressed_res = t2_preflight.evaluate_t2_preflight(
            state, "Macmini8,1", include_unreadable_bridge_warning=False
        )
        self.assertEqual(suppressed_res.status, "pass")
        self.assertIsNone(suppressed_res.bridge_train)
        self.assertEqual(suppressed_res.warnings, [])

        with_other_warning = t2_preflight.evaluate_t2_preflight(
            _clean_t2_state("Macmini8,1", bridge_build=None, boot_rom_version=None, secure_boot_policy=2),
            "Macmini8,1",
            include_unreadable_bridge_warning=False,
        )
        self.assertEqual(with_other_warning.status, "warn")
        self.assertFalse(any("SPiBridgeDataType" in w for w in with_other_warning.warnings))
        self.assertTrue(any("Full Security" in w for w in with_other_warning.warnings))

    def test_hackintosh_host_skips_preflight_and_probe(self) -> None:
        eval_res = t2_preflight.evaluate_t2_preflight(
            _clean_t2_state("Macmini8,1", bridge_build="21P6074"),
            "Macmini8,1",
            host_is_hackintosh=True,
        )
        self.assertEqual(eval_res.status, "not_applicable")

        with mock.patch("bridgepatcher.support.t2_preflight.probe_t2_host_state") as probe_mock:
            run_res = t2_preflight.run_t2_preflight("Macmini8,1", "Macmini8,1", host_is_hackintosh=True)
        self.assertEqual(run_res.status, "not_applicable")
        probe_mock.assert_not_called()


class TestOutdatedHostOsWarningT2Dedupe(unittest.TestCase):
    def test_include_t2_bridgeos_note_controls_t2_paragraph(self) -> None:
        fake_constants = SimpleNamespace(
            host_is_hackintosh=False,
            computer=SimpleNamespace(real_model="MacBookPro15,1"),
            custom_model=None,
            detected_os=os_data.os_data.sonoma,
        )
        with_note, link_with = utilities.outdated_host_os_warning(fake_constants)
        self.assertIn("macOS Sonoma 14", with_note)
        self.assertIn("macOS Sequoia 15", with_note)
        self.assertIn("update T2 bridgeOS firmware", with_note)
        self.assertEqual(link_with, os_data.app_store_installer_links[os_data.os_data.sequoia])

        without_note, link_without = utilities.outdated_host_os_warning(
            fake_constants, include_t2_bridgeos_note=False
        )
        self.assertIn("macOS Sonoma 14", without_note)
        self.assertIn("macOS Sequoia 15", without_note)
        self.assertNotIn("update T2 bridgeOS firmware", without_note)
        self.assertNotIn("SPiBridgeDataType", without_note)
        self.assertEqual(link_without, link_with)


class TestBuildFramePreflightDialogIntegration(unittest.TestCase):
    def _run_invoke(
        self,
        model: str,
        detected_os: int,
        state: t2_preflight.T2HostState,
        dialog_responses: list[int],
    ):
        from bridgepatcher.wx_gui import gui_build

        opened_links = []

        class _Harness:
            _warn_outdated_host_os = gui_build.BuildFrame._warn_outdated_host_os
            _abort_build_after_gate = gui_build.BuildFrame._abort_build_after_gate
            _invoke_build = gui_build.BuildFrame._invoke_build

            def __init__(self):
                self.constants = SimpleNamespace(
                    custom_model=None,
                    computer=SimpleNamespace(real_model=model),
                    detected_os=detected_os,
                    host_is_hackintosh=False,
                    validate=False,
                    Experimental_Features=True,
                )
                self.frame_modal = object()
                self.build_button = mock.MagicMock()
                self.return_button = mock.MagicMock()

            def _open_app_store(self, url: str) -> None:
                opened_links.append(url)

        frame = _Harness()

        dialogs = []
        responses = iter(dialog_responses)
        build_started = False

        class _BuildReached(Exception):
            pass

        class _FakeDialog:
            def __init__(self, parent=None, message="", caption="", style=0):
                self.parent = parent
                self.message = message
                self.caption = caption
                self.style = style
                self.yes_no_labels = None
                dialogs.append(self)

            def SetYesNoLabels(self, yes_label, no_label):
                self.yes_no_labels = (yes_label, no_label)

            def ShowModal(self):
                return next(responses)

            def Destroy(self):
                return None

        def _stop_before_build(*_args, **_kwargs):
            nonlocal build_started
            build_started = True
            raise _BuildReached

        with (
            mock.patch.object(gui_build.t2_preflight, "probe_t2_host_state", return_value=state),
            mock.patch.object(gui_build.wx, "MessageDialog", _FakeDialog),
            mock.patch.object(gui_build.gui_support, "wait_for_thread", side_effect=lambda t: t.join()),
            mock.patch.object(gui_build.gui_support, "PayloadMount", side_effect=_stop_before_build),
        ):
            try:
                frame._invoke_build()
            except _BuildReached:
                pass

        return dialogs, opened_links, build_started

    def test_macbookair8_on_sonoma_with_21p_shows_sonoma_app_store_button(self) -> None:
        from bridgepatcher.wx_gui import gui_build

        state = _clean_t2_state(
            "MacBookAir8,1", bridge_build="21P6074", boot_rom_version="21.16.6074.0.0,0", wifi_firmware_staged=True
        )
        dialogs, opened, build_started = self._run_invoke(
            "MacBookAir8,1",
            os_data.os_data.sonoma,
            state,
            [gui_build.wx.ID_YES],
        )
        self.assertFalse(build_started)
        self.assertEqual(len(dialogs), 1)
        self.assertEqual(dialogs[0].caption, "T2 Pre-Flight Check Failed")
        self.assertEqual(dialogs[0].yes_no_labels, ("Open App Store", "Close"))
        self.assertIn("macOS Sonoma 14", dialogs[0].message)
        self.assertNotIn("Sequoia", dialogs[0].message)
        self.assertEqual(opened, [os_data.app_store_installer_links[os_data.os_data.sonoma]])

        dialogs_close, opened_close, build_started_close = self._run_invoke(
            "MacBookAir8,1",
            os_data.os_data.sonoma,
            state,
            [gui_build.wx.ID_NO],
        )
        self.assertFalse(build_started_close)
        self.assertEqual(len(dialogs_close), 1)
        self.assertEqual(opened_close, [])

    def test_sequoia_t2_on_tahoe_with_stale_21p_still_shows_sequoia_app_store_button(self) -> None:
        from bridgepatcher.wx_gui import gui_build

        state = _clean_t2_state("Macmini8,1", bridge_build="21P6074", boot_rom_version="21.16.6074.0.0,0")
        dialogs, opened, build_started = self._run_invoke(
            "Macmini8,1",
            os_data.os_data.tahoe,
            state,
            [gui_build.wx.ID_YES],
        )
        self.assertFalse(build_started)
        self.assertEqual(len(dialogs), 1)
        self.assertEqual(dialogs[0].caption, "T2 Pre-Flight Check Failed")
        self.assertEqual(dialogs[0].yes_no_labels, ("Open App Store", "Close"))
        self.assertIn("macOS Sequoia 15", dialogs[0].message)
        self.assertEqual(opened, [os_data.app_store_installer_links[os_data.os_data.sequoia]])

    def test_outdated_sonoma_host_deduplicates_verified_and_unreadable_bridgeos(self) -> None:
        from bridgepatcher.wx_gui import gui_build

        verified_state = _clean_t2_state("Macmini8,1", bridge_build="22P6105", boot_rom_version="22.16.15391.0.0,0")
        dialogs, opened, build_started = self._run_invoke(
            "Macmini8,1",
            os_data.os_data.sonoma,
            verified_state,
            [gui_build.wx.ID_NO],
        )
        self.assertTrue(build_started)
        self.assertEqual(opened, [])
        self.assertEqual(len(dialogs), 1)
        self.assertEqual(dialogs[0].caption, "Outdated macOS Version")
        self.assertNotIn("update T2 bridgeOS firmware", dialogs[0].message)

        unreadable_state = _clean_t2_state("Macmini8,1", bridge_build=None, boot_rom_version=None)
        dialogs_u, opened_u, build_started_u = self._run_invoke(
            "Macmini8,1",
            os_data.os_data.sonoma,
            unreadable_state,
            [gui_build.wx.ID_NO],
        )
        self.assertTrue(build_started_u)
        self.assertEqual(opened_u, [])
        self.assertEqual(len(dialogs_u), 1)
        self.assertEqual(dialogs_u[0].caption, "Outdated macOS Version")
        self.assertIn("update T2 bridgeOS firmware", dialogs_u[0].message)


class TestFirmwareUpdateNotice(unittest.TestCase):
    def _open_app_store(self, model: str, response: int | None):
        from bridgepatcher.wx_gui import gui_build

        frame = SimpleNamespace(
            constants=SimpleNamespace(computer=SimpleNamespace(real_model=model)),
            frame_modal=object(),
        )
        frame._confirm_t2_firmware_update = lambda: gui_build.BuildFrame._confirm_t2_firmware_update(frame)
        with (
            mock.patch.object(gui_build.wx, "MessageDialog") as dialog,
            mock.patch.object(gui_build.subprocess, "run") as run,
        ):
            dialog.return_value.ShowModal.return_value = response
            gui_build.BuildFrame._open_app_store(frame, "macappstores://test")
        return dialog, run

    def test_notice_depends_on_mac_type(self) -> None:
        desktop = t2_preflight.firmware_update_notice("Macmini8,1")
        self.assertIn("power outages", desktop)
        self.assertIn("UPS", desktop)
        self.assertNotIn("charger", desktop)

        for model in ("MacBookAir8,1", "MacBookPro16,2"):
            laptop = t2_preflight.firmware_update_notice(model)
            self.assertIn("charger", laptop)
            self.assertNotIn("no battery", laptop)

        for model in ("iMac19,1", "MacBookPro14,1", None):
            self.assertEqual(t2_preflight.firmware_update_notice(model), "")

    def test_app_store_only_opens_after_continue_on_t2(self) -> None:
        from bridgepatcher.wx_gui import gui_build

        dialog, run = self._open_app_store("Macmini8,1", gui_build.wx.ID_YES)
        self.assertTrue(dialog.call_args.kwargs["style"] & gui_build.wx.NO_DEFAULT)
        run.assert_called_once()

        _, run = self._open_app_store("Macmini8,1", gui_build.wx.ID_NO)
        run.assert_not_called()

    def test_no_dialog_without_t2(self) -> None:
        dialog, run = self._open_app_store("iMac17,1", None)
        dialog.assert_not_called()
        run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
