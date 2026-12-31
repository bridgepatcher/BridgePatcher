"""Unit tests for installing the root patches again automatically after a macOS update."""

import contextlib
import importlib
import plistlib
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import test_autopatch_followup as platform_stubs

auto_update = None
start = None

OLD_BUILD = "24G90"
NEW_BUILD = "25C56"


def setUpModule():
    global auto_update, start
    platform_stubs.setUpModule()
    auto_update = importlib.import_module("bridgepatcher.sys_patch.auto_patcher.auto_update")
    start = importlib.import_module("bridgepatcher.sys_patch.auto_patcher.start")


def tearDownModule():
    platform_stubs.tearDownModule()


class RepatchTestCase(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.settings = {auto_update.ROOT_PATCHED_OS_BUILD_KEY: OLD_BUILD}
        store = mock.MagicMock()
        store.read_property.side_effect = self.settings.get
        store.write_property.side_effect = lambda key, value: self.settings.update({key: value}) or True
        store.delete_property.side_effect = lambda key: self.settings.pop(key, None) is None or True

        self.constants = SimpleNamespace(
            computer=SimpleNamespace(real_model="iMac17,1", t2_chip=False, booted_patcher_version="2.0"),
            wxpython_variant=True, launcher_script=None, detected_os=25, detected_os_build=NEW_BUILD, patcher_version="2.0",
            patcher_support_pkg_version="1.0", patcher_name="BridgePatcher", app_icon_path=self.root / "icon.icns",
            root_patcher_succeeded=False, host_is_hackintosh=False, special_build=False, update_releases_api_url="", booted_oc_disk=None,
        )
        self.properties = {}
        self.patches = {"Legacy GPU": {}}
        self.seal, self.manifest, self.online, self.helper, self.lock = True, {}, True, True, True
        self.patch_result, self.restart_unsafe, self.restarted = True, False, False

        self.updater = auto_update.AutomaticUpdates(self.constants, ask=mock.MagicMock(return_value=False), notify=mock.MagicMock())
        self.updater._services = services = mock.MagicMock()
        services.install_root_owned_file.side_effect = lambda path, data: Path(path).write_bytes(data)
        services.install_auto_root_patch_update_daemon.side_effect = lambda path, *_args, **_kwargs: Path(path).write_bytes(b"")
        services.remove_root_owned_file.side_effect = lambda path: Path(path).unlink(missing_ok=True)

        def patch_system(_model, constants, _details):
            def start_patch():
                self.assertIn(auto_update.AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_TRIED_KEY, self.settings)
                constants.root_patcher_succeeded = self.patch_result
            return SimpleNamespace(start_patch=start_patch, failure_reason="" if self.patch_result else "kmutil failed", restart_unsafe=self.restart_unsafe)

        @contextlib.contextmanager
        def hold(_what):
            yield self.lock

        network = mock.MagicMock()
        network.return_value.verify_network_connection.side_effect = lambda: self.online
        sys_patch = importlib.import_module("bridgepatcher.sys_patch.sys_patch")
        self.patcher = mock.MagicMock(side_effect=patch_system)
        for target, name, value in (
            (auto_update, "STATE_FILE", str(self.root / "state.plist")),
            (auto_update, "DAEMON_PATH", str(self.root / "daemon.plist")),
            (auto_update, "DEADLINE_PATH", str(self.root / "deadline.plist")),
            (auto_update, "HardwarePatchsetDetection", lambda _c: SimpleNamespace(patches=self.patches, device_properties=self.properties)),
            (auto_update.global_settings, "GlobalEnviromentSettings", mock.MagicMock(return_value=store)),
            (auto_update.utilities, "check_seal", lambda: self.seal),
            (auto_update.utilities, "fetch_staged_update", mock.MagicMock(return_value=(None, None))),
            (auto_update.utilities, "get_free_space", mock.MagicMock(return_value=100 * 1024 ** 3)),
            (auto_update.utilities, "disable_sleep_while_running", mock.MagicMock()),
            (auto_update.utilities, "enable_sleep_after_running", mock.MagicMock()),
            (auto_update.detect, "read_root_volume_manifest", lambda: self.manifest),
            (auto_update.network_handler, "NetworkUtilities", network),
            (auto_update.system_lock, "hold", hold),
            (auto_update.system_lock, "path_is_root_only", lambda _path: True),
            (auto_update.time, "sleep", mock.MagicMock()),
            (sys_patch, "PatchSysVolume", self.patcher),
            (self.updater, "_helper_available", lambda: self.helper),
            (self.updater, "_installed_binary_is_running", lambda: True),
            (self.updater, "_needs_coretrust_anchor_opencore", lambda _detection=None: False),
            (self.updater, "_wait_for_payloads", lambda: True),
            (self.updater, "_progress", mock.MagicMock()),
            (self.updater, "_restarted_since", lambda _timestamp: self.restarted),
            (self.updater, "_restart_with_prompt", mock.MagicMock()),
        ):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _state(self):
        return plistlib.loads(Path(auto_update.STATE_FILE).read_bytes())


class TestRepatchAfterMacOSUpdate(RepatchTestCase):

    def test_patches_and_waits_for_one_restart(self):
        self.assertTrue(self.updater.repatch_after_macos_update())
        state = self._state()
        self.assertEqual((state["Stage"], state["Patched"], state["OS Build"]), (auto_update.Stage.COMPLETED, True, NEW_BUILD))
        self.assertFalse(Path(auto_update.DAEMON_PATH).exists())
        self.assertTrue(Path(auto_update.DEADLINE_PATH).exists())

        self.updater.offer_restart()
        self.assertIn("macOS was updated", self.updater._ask.call_args.args[0])
        # Logged in again without a restart
        self.assertTrue(self.updater.handle_previous_run())
        self.assertEqual(self.updater._ask.call_count, 2)

        self.restarted, self.seal, self.manifest = True, False, {auto_update.utilities.constants.ROOT_PATCH_MANIFEST_VERSION_KEY: "v2.0"}
        self.assertFalse(self.updater.handle_previous_run())
        self.assertEqual(self.updater._notify.call_args.args[0], "Root Patches Installed")
        self.assertFalse(Path(auto_update.STATE_FILE).exists())
        self.assertFalse(Path(auto_update.DEADLINE_PATH).exists())

    def test_not_without_a_macos_update(self):
        for remembered in (None, NEW_BUILD):
            self.settings[auto_update.ROOT_PATCHED_OS_BUILD_KEY] = remembered
            self.assertFalse(self.updater.repatch_after_macos_update())
            self.assertEqual(self.updater.repatch_error, "")
        self.patcher.assert_not_called()

    def test_turned_off(self):
        self.settings[auto_update.AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_KEY] = False
        self.assertFalse(self.updater.repatch_after_macos_update())
        self.assertEqual(self.updater.repatch_error, "")
        self.patcher.assert_not_called()

    def test_independent_of_app_update_setting(self):
        self.settings[auto_update.AUTO_ROOT_PATCH_UPDATES_KEY] = False
        self.assertTrue(self.updater.repatch_after_macos_update())

    def test_never_on_t2_macs(self):
        self.constants.computer = SimpleNamespace(real_model="Macmini8,1", t2_chip=True)
        self.assertFalse(self.updater.repatch_after_macos_update())
        self.patcher.assert_not_called()

    def test_blockers_change_nothing(self):
        for change, reason in (
            ({"online": False}, "internet"),
            ({"helper": False}, "helper"),
            ({"lock": False}, "Another"),
            ({"properties": {"Validation: FileVault is enabled": True}}, "FileVault"),
        ):
            with self.subTest(reason), mock.patch.multiple(self, **change):
                self.assertFalse(self.updater.repatch_after_macos_update())
                self.assertIn(reason, self.updater.repatch_error)
        self.patcher.assert_not_called()
        self.assertNotIn(auto_update.AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_TRIED_KEY, self.settings)

    def test_failure_is_not_repeated(self):
        self.patch_result = False
        self.assertFalse(self.updater.repatch_after_macos_update())
        self.assertEqual(self.updater.repatch_error, "kmutil failed")
        self.assertFalse(self.updater.repatch_unsafe)
        self.assertFalse(Path(auto_update.STATE_FILE).exists())
        self.assertFalse(self.updater.repatch_after_macos_update())
        self.assertEqual(self.patcher.call_count, 1)

    def test_unsafe_restart_warns(self):
        self.patch_result, self.restart_unsafe = False, True
        self.assertFalse(self.updater.repatch_after_macos_update())
        self.assertTrue(self.updater.repatch_unsafe)
        self.assertIn("Do NOT restart", self.updater._notify.call_args.args[1])

    def test_staged_update_only_blocks_if_newer(self):
        auto_update.utilities.fetch_staged_update.return_value = ("26.2", NEW_BUILD)
        self.assertEqual(self.updater._host_blocker(), "")
        auto_update.utilities.fetch_staged_update.return_value = ("26.3", "25D1")
        self.assertIn("waiting to be installed", self.updater._host_blocker())

    def test_remembers_patched_build_and_forgets_reverted_one(self):
        self.updater.remember_root_patched_os_build()
        self.assertEqual(self.settings[auto_update.ROOT_PATCHED_OS_BUILD_KEY], OLD_BUILD)
        self.seal, self.manifest = False, {"PatcherSupportPkg": "v1.0"}
        self.updater.remember_root_patched_os_build()
        self.assertEqual(self.settings[auto_update.ROOT_PATCHED_OS_BUILD_KEY], NEW_BUILD)
        self.seal, self.manifest = True, {}
        self.updater.remember_root_patched_os_build()
        self.assertNotIn(auto_update.ROOT_PATCHED_OS_BUILD_KEY, self.settings)

    def test_app_update_interrupted_by_macos_update(self):
        state = {"Format": auto_update.STATE_FORMAT, "Stage": auto_update.Stage.FAILED, "OS Build": OLD_BUILD, "Reason": "macOS changed in between"}
        Path(auto_update.STATE_FILE).write_bytes(plistlib.dumps(state))
        self.assertFalse(self.updater.handle_previous_run())
        self.updater._ask.assert_not_called()
        self.assertTrue(self.updater.repatch_after_macos_update())

    def test_deadline_restart(self):
        self.assertTrue(self.updater.repatch_after_macos_update())
        state = self._state()
        for age, restarted, enabled, restarts in ((1, False, True, 0), (15, True, True, 0), (15, False, False, 0), (15, False, True, 1)):
            state["Created"] = (datetime.now() - timedelta(days=age)).isoformat(timespec="seconds")
            Path(auto_update.STATE_FILE).write_bytes(plistlib.dumps(state))
            self.restarted = restarted
            self.settings[auto_update.AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_KEY] = enabled
            with self.subTest(age=age, restarted=restarted, enabled=enabled), \
                 mock.patch.object(auto_update.os, "geteuid", return_value=0), \
                 mock.patch.object(auto_update.os, "stat", return_value=SimpleNamespace(st_uid=0)), \
                 mock.patch.object(auto_update.Path, "exists", return_value=True), \
                 mock.patch.object(auto_update.subprocess, "run") as run:
                self.updater.run_deadline_restart()
                self.assertEqual(run.call_count, restarts)


class TestLoginFlow(RepatchTestCase):

    def _login(self, detected=None):
        detection = SimpleNamespace(device_properties=detected or {"Graphics: Legacy GPU": True, start.HardwarePatchsetValidation.PATCHING_NOT_POSSIBLE: False})
        patching = start.StartAutomaticPatching(self.constants)
        with mock.patch.object(start, "AutomaticUpdates", return_value=self.updater), \
             mock.patch.object(start, "HardwarePatchsetDetection", return_value=detection), \
             mock.patch.object(patching, "_check_for_updates", return_value=False), \
             mock.patch.object(patching, "_show_confirm_dialog", return_value=False) as self.prompt, \
             mock.patch.object(self.updater, "update_t2_wifi_firmware", return_value=False), \
             mock.patch.object(self.updater, "opencore_outdated", return_value=False):
            patching.start_auto_patch()

    def test_automatic(self):
        self._login()
        self.assertEqual(self.patcher.call_count, 1)
        self.assertEqual(self.updater._ask.call_count, 1)
        self.prompt.assert_not_called()

    def test_falls_back_to_the_prompt(self):
        self.online = False
        self._login()
        self.assertIn("No internet connection", self.prompt.call_args.args[0])

    def test_turned_off_asks_like_before(self):
        self.settings[auto_update.AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_KEY] = False
        self._login()
        self.prompt.assert_called_once()
        self.assertNotIn("automatically", self.prompt.call_args.args[0])
        self.patcher.assert_not_called()

    def test_blocked_tells_once(self):
        self.properties = {"Validation: FileVault is enabled": True}
        for _ in range(2):
            self._login({"Graphics: Legacy GPU": True, start.HardwarePatchsetValidation.PATCHING_NOT_POSSIBLE: True})
        self.assertEqual(self.updater._notify.call_count, 1)
        self.prompt.assert_not_called()


if __name__ == "__main__":
    unittest.main()
