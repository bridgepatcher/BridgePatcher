"""Unit tests for the automatic root patch and Wi-Fi firmware update settings on T2 Macs."""

import contextlib
import copy
import importlib
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import test_autopatch_followup as platform_stubs

HELPER_SOURCE = Path(__file__).resolve().parent.parent / "ci_tooling/privileged_helper_tool/main.m"

os_data = None
auto_update = None


def setUpModule():
    global os_data, auto_update
    platform_stubs.setUpModule()
    os_data = importlib.import_module("bridgepatcher.datasets.os_data")
    auto_update = importlib.import_module("bridgepatcher.sys_patch.auto_patcher.auto_update")


def tearDownModule():
    platform_stubs.tearDownModule()


def _constants(model="MacBookAir9,1", device_id=0x4488, detected_os=None):
    computer = SimpleNamespace(real_model=model, t2_chip=True, wifi=SimpleNamespace(vendor_id=0x14E4, device_id=device_id))
    return SimpleNamespace(computer=computer, detected_os=detected_os or os_data.os_data.tahoe, patcher_version="1.0")


class TestAutomaticWiFiFirmwareUpdate(unittest.TestCase):

    def _run(self, constants, settings=None, staged_already=False, helper=True, online=True, lock=True, result=(True, "ok")):
        self.settings = {} if settings is None else settings
        store = mock.MagicMock()
        store.read_property.side_effect = self.settings.get
        store.write_property.side_effect = self.settings.__setitem__
        updater = auto_update.AutomaticUpdates.__new__(auto_update.AutomaticUpdates)
        updater.constants = constants
        updater._notify = self.notify = mock.MagicMock()

        @contextlib.contextmanager
        def hold(_what):
            yield lock

        stage = mock.MagicMock(side_effect=result) if isinstance(result, Exception) else mock.MagicMock(return_value=result)
        self.stage = stage
        with mock.patch.object(auto_update.global_settings, "GlobalEnviromentSettings", return_value=store), \
             mock.patch.object(auto_update.t2_wifi_firmware, "is_firmware_staged", return_value=staged_already), \
             mock.patch.object(auto_update.t2_wifi_firmware, "stage_firmware", stage), \
             mock.patch.object(auto_update.subprocess_wrapper, "run_as_root_without_prompt",
                               return_value=subprocess.CompletedProcess([], 0) if helper else None) as self.probe, \
             mock.patch.object(auto_update.network_handler, "NetworkUtilities") as network, \
             mock.patch.object(auto_update.system_lock, "hold", hold):
            network.return_value.verify_network_connection.return_value = online
            return updater.update_t2_wifi_firmware()

    def test_stages_missing_firmware(self):
        self.assertTrue(self._run(_constants()))
        self.assertTrue(self.stage.call_args.kwargs["allow_apple_download"])
        self.notify.assert_not_called()

    def test_offline_uses_local_copy_only_and_stays_quiet(self):
        self.assertFalse(self._run(_constants(), online=False, result=(False, "no donor")))
        self.assertFalse(self.stage.call_args.kwargs["allow_apple_download"])
        self.notify.assert_not_called()

    def test_leaves_mac_alone(self):
        off = {auto_update.AUTO_T2_WIFI_FIRMWARE_UPDATES_KEY: False}
        for name, kwargs in {
            "turned off":     {"constants": _constants(), "settings": off},
            "already staged": {"constants": _constants(), "staged_already": True},
            "before Tahoe":   {"constants": _constants(detected_os=os_data.os_data.sequoia)},
            "native Wi-Fi":   {"constants": _constants("Macmini8,1", 0x4464)},
            "other card":     {"constants": _constants(device_id=0x4464)},
            "locked":         {"constants": _constants(), "lock": False},
        }.items():
            with self.subTest(name):
                self.assertFalse(self._run(**kwargs))
                self.stage.assert_not_called()
                self.notify.assert_not_called()

    def test_failure_is_reported_once_per_build(self):
        for result in ((False, "bad hash"), ValueError("bad hash")):
            with self.subTest(result=result):
                settings = {}
                self.assertFalse(self._run(_constants(), settings, result=result))
                self.notify.assert_called_once()
                self.assertFalse(self._run(_constants(), settings, result=result))
                self.notify.assert_not_called()

    def test_never_asks_for_a_password(self):
        self.assertFalse(self._run(_constants(), helper=False))
        self.stage.assert_not_called()
        self.notify.assert_called_once()

    def test_helper_check_uses_an_allowed_command(self):
        self._run(_constants())
        self.assertIn(f'@"{self.probe.call_args.args[0][0]}"', HELPER_SOURCE.read_text())


class TestRootPatchUpdateOptOutOnT2(unittest.TestCase):

    def _stored_after_launch(self, model, t2_chip, stored, hackintosh=False, target=None):
        constants = importlib.import_module("bridgepatcher.constants")
        defaults = importlib.import_module("bridgepatcher.support.defaults")
        example_data = importlib.import_module("bridgepatcher.datasets.example_data")
        settings = {auto_update.AUTO_ROOT_PATCH_UPDATES_KEY: stored, auto_update.AUTO_OPENCORE_UPDATES_KEY: False}
        store = mock.MagicMock()
        store.read_property.side_effect = settings.get
        store.write_property.side_effect = lambda key, value: settings.update({key: value}) or True
        store.delete_property.side_effect = lambda key: settings.pop(key, None) is None or True
        store.global_settings_plist = "/nonexistent"

        c = constants.Constants()
        c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
        c.computer.real_model = model
        c.computer.t2_chip = t2_chip
        c.detected_os = os_data.os_data.tahoe
        c.host_is_hackintosh = hackintosh
        c.custom_model = target
        with mock.patch.object(defaults.global_settings, "GlobalEnviromentSettings", return_value=store), \
             mock.patch.object(defaults.global_settings, "migrate_legacy_developer_marker"), \
             mock.patch.object(defaults.utilities, "get_nvram", return_value=None), \
             mock.patch.object(defaults.utilities, "get_rom", return_value=None), \
             mock.patch.object(defaults.utilities, "check_recovery", return_value=False):
            defaults.GenerateDefaults(target or model, target is None, c)
        # Only the root patch setting may change
        self.assertIs(settings[auto_update.AUTO_OPENCORE_UPDATES_KEY], False)
        return settings.get(auto_update.AUTO_ROOT_PATCH_UPDATES_KEY)

    def test_turned_back_on_for_t2_hosts(self):
        self.assertIsNone(self._stored_after_launch("Macmini8,1", True, False))
        self.assertIsNone(self._stored_after_launch("Macmini8,1", True, False, target="iMac17,1"))

    def test_kept_on_other_hosts(self):
        self.assertIs(self._stored_after_launch("iMac17,1", False, False), False)
        self.assertIs(self._stored_after_launch("iMac17,1", False, False, target="Macmini8,1"), False)
        self.assertIs(self._stored_after_launch("iMacPro1,1", False, False, hackintosh=True), False)


if __name__ == "__main__":
    unittest.main()
