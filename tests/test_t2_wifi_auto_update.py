"""Unit tests for the automatic root patch and Wi-Fi firmware update settings on T2 Macs."""

import contextlib
import copy
import hashlib
import importlib
import subprocess
import tempfile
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
    return SimpleNamespace(computer=computer, detected_os=detected_os or os_data.os_data.tahoe, patcher_version="1.0", t2wlanhashstore_version="1.2.0",
                           bundle_identifier="com.bridgepatcher.bridgepatcher", mdm_enrolled=False)


class TestAutomaticWiFiFirmwareUpdate(unittest.TestCase):

    def _run(self, constants, settings=None, staged_already=False, helper=True, online=True, lock=True, result=(True, "ok"),
             outdated=False, hashstore="1.2.0"):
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
             mock.patch.object(auto_update.t2_wifi_firmware, "is_firmware_outdated", return_value=outdated), \
             mock.patch.object(auto_update.utilities, "check_kext_loaded", return_value=hashstore), \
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
        self.assertIsNone(self.stage.call_args.kwargs["revision"])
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

    def test_updates_outdated_firmware_to_the_newest_revision(self):
        self.assertTrue(self._run(_constants("MacBookAir8,1", 0x43DC), staged_already=True, outdated=True))
        self.assertIn("Sonoma", self.stage.call_args.kwargs["revision"])

    def test_update_waits_for_the_hashstore(self):
        for loaded in ("", "1.1.9"):
            with self.subTest(loaded=loaded):
                self.assertFalse(self._run(_constants("MacBookAir8,1", 0x43DC), staged_already=True, outdated=True, hashstore=loaded))
                self.stage.assert_not_called()

    def test_failed_update_is_quiet_and_tried_once_per_build(self):
        kwargs = {"staged_already": True, "outdated": True, "result": (False, "no donor")}
        settings = {}
        # Offline doesn't count as a try
        for online, tried in ((False, True), (True, True), (True, False)):
            with self.subTest(online=online, tried=tried):
                self.assertFalse(self._run(_constants("MacBookAir8,1", 0x43DC), settings, online=online, **kwargs))
                self.assertEqual(self.stage.called, tried)
                self.notify.assert_not_called()

    def test_never_asks_for_a_password(self):
        self.assertFalse(self._run(_constants(), helper=False))
        self.stage.assert_not_called()
        self.notify.assert_called_once()

    def test_helper_check_uses_an_allowed_command(self):
        self._run(_constants())
        self.assertIn(f'@"{self.probe.call_args.args[0][0]}"', HELPER_SOURCE.read_text())


class TestWiFiFirmwareRevisions(unittest.TestCase):
    """Real staging code on temporary folders, with small made-up firmware files."""

    MODEL, SUBDIR = "MacBookAir8,1", "C-4355__s-C1"
    NEW, OLD = "macOS 14 New", "macOS 12 Old"

    def setUp(self):
        self.firmware = auto_update.t2_wifi_firmware
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        manifests = {
            name: {"a.trx": (hashlib.sha256(name.encode()).hexdigest(), len(name))} for name in (self.NEW, self.OLD)
        }
        data = self.firmware.t2_wifi_data
        for patcher in (
            mock.patch.object(data, "T2_WIFI_VERIFIED_MANIFEST_REVISIONS", {self.SUBDIR: manifests}),
            mock.patch.object(data, "T2_WIFI_VERIFIED_MANIFESTS", {}),
            mock.patch.object(self.firmware, "find_local_installer_sources", return_value=[]),
            mock.patch.object(self.firmware, "resolve_target_root", side_effect=lambda root, **_: root),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.dest = self._write(self.root / self.firmware.LOCAL_WIFI_FIRMWARE_ROOT / self.SUBDIR, self.OLD)

    @staticmethod
    def _write(folder, content):
        folder.mkdir(parents=True)
        (folder / "a.trx").write_text(content)
        return folder

    def _update(self, donor, **kwargs):
        with mock.patch.object(self.firmware, "_expand_source_candidates", return_value=[self.dest, donor]):
            return self.firmware.stage_firmware(
                self.MODEL, _constants(self.MODEL, 0x43DC).computer, target_root=self.root,
                revision=self.firmware.newest_firmware_revision(self.MODEL), **{"use_root": False, **kwargs},
            )

    def test_old_revision_is_replaced(self):
        self.assertTrue(self.firmware.is_firmware_outdated(self.MODEL, self.root))
        ok, message = self._update(self._write(self.root / "donor", self.NEW))
        self.assertTrue(ok, message)
        self.assertEqual((self.dest / "a.trx").read_text(), self.NEW)
        self.assertFalse(self.firmware.is_firmware_outdated(self.MODEL, self.root))

    def test_old_revision_stays_without_a_newer_one(self):
        for content in (self.OLD, "tampered"):
            with self.subTest(content):
                self.assertFalse(self._update(self._write(self.root / content, content))[0])
                self.assertEqual((self.dest / "a.trx").read_text(), self.OLD)

    def test_failed_privileged_copy_keeps_the_old_firmware(self):
        donor = self._write(self.root / "donor", self.NEW)
        for failing in (None, "/bin/cp", "/bin/chmod"):
            with self.subTest(failing=failing):
                def run(cmd, failing=failing, **_):
                    into_dest = any(".new" in arg for arg in cmd)
                    if cmd[0] == failing and into_dest:
                        return subprocess.CompletedProcess(cmd, 1, b"failed")
                    if cmd[0] == "/usr/sbin/chown":
                        return subprocess.CompletedProcess(cmd, 0, b"")
                    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

                (self.dest / "a.trx").write_text(self.OLD)
                with tempfile.TemporaryDirectory() as stage, \
                     mock.patch.object(self.firmware.os, "geteuid", return_value=501), \
                     mock.patch.object(self.firmware.subprocess_wrapper, "run_as_root", side_effect=run), \
                     mock.patch.object(self.firmware.subprocess_wrapper, "log"), \
                     mock.patch.object(self.firmware.utilities, "root_owned_staging_dir",
                                       return_value=contextlib.nullcontext(Path(stage))):
                    ok, message = self._update(donor, use_root=True)
                self.assertEqual(ok, failing is None, message)
                self.assertEqual((self.dest / "a.trx").read_text(), self.OLD if failing else self.NEW)

    def test_update_only_downloads_the_wanted_macos_version(self):
        candidates = [("14.8.9", "23J631", "new"), ("12.7.6", "21H1320", "old")]
        with mock.patch.object(self.firmware, "_extract_firmware_from_remote_ota_url", side_effect=ValueError("offline")) as fetch, \
             self.assertRaises(ValueError):
            self.firmware.extract_firmware_from_apple_ota(self.SUBDIR, self.root / "ota", candidates, revision=self.NEW)
        self.assertEqual([call.args[1] for call in fetch.call_args_list], ["new"])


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
