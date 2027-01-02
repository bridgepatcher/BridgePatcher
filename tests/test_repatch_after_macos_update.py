"""Unit tests for installing the root patches again automatically after a macOS update."""

import contextlib
import copy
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
            wxpython_variant=True, launcher_script=None, detected_os=25, detected_os_build=NEW_BUILD, detected_os_version="26.2", patcher_version="2.0",
            patcher_support_pkg_version="1.0", patcher_name="BridgePatcher", app_icon_path=self.root / "icon.icns",
            root_patcher_succeeded=False, host_is_hackintosh=False, special_build=False, update_releases_api_url="", booted_oc_disk=None,
            bundle_identifier="com.bridgepatcher.bridgepatcher", mdm_enrolled=False,
        )
        self.properties = {}
        self.patches = {"Legacy GPU": {}}
        self.seal, self.manifest, self.online, self.helper, self.lock = True, {}, True, True, True
        self.patch_result, self.restart_unsafe, self.restarted = True, False, False
        self.needs_download = True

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
            (auto_update, "HardwarePatchsetDetection", lambda _c: SimpleNamespace(
                patches=self.patches, device_properties=self.properties, requires_network_connection=self.needs_download)),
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

    def test_offline_without_downloads(self):
        self.online = self.needs_download = False
        self.assertTrue(self.updater.repatch_after_macos_update())
        auto_update.time.sleep.assert_not_called()

    def test_offline_only_with_the_kits_of_this_macos_build(self):
        self.online = self.needs_download = False
        kdk_handler = importlib.import_module("bridgepatcher.support.kdk_handler")
        metallib_handler = importlib.import_module("bridgepatcher.support.metallib_handler")
        self.properties = {
            auto_update.HardwarePatchsetSettings.KERNEL_DEBUG_KIT_REQUIRED: True,
            auto_update.HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_REQUIRED: True,
        }
        for kdk, metallib, patches in (
            # Accepted by detection when offline, but from the previous macOS version
            ("KDK_26.1_25B78.kdk",       f"26.2-{NEW_BUILD}", False),
            (f"KDK_26.2_{NEW_BUILD}.kdk", "26.1-25B78",       False),
            ("",                         f"26.2-{NEW_BUILD}", False),
            (f"KDK_26.2_{NEW_BUILD}.kdk", f"26.2-{NEW_BUILD}", True),
        ):
            with self.subTest(kdk=kdk, metallib=metallib), \
                 mock.patch.object(kdk_handler, "KernelDebugKitObject", return_value=SimpleNamespace(kdk_installed_path=kdk and Path(kdk))), \
                 mock.patch.object(metallib_handler, "MetalLibraryObject", return_value=SimpleNamespace(metallib_installed_path=Path(metallib))):
                self.assertEqual(self.updater.repatch_after_macos_update(), patches)

    def test_passes_detection_to_the_patcher(self):
        self.assertTrue(self.updater.repatch_after_macos_update())
        self.assertIs(self.patcher.call_args.args[2], self.properties)

    def test_kdk_is_installed_once(self):
        kdk_handler = importlib.import_module("bridgepatcher.support.kdk_handler")
        self.constants.kdk_download_path = self.root / "KDK.dmg"
        for installed in (False, True):
            self.constants.kdk_download_path.write_bytes(b"")
            with self.subTest(installed=installed), \
                 mock.patch.object(kdk_handler, "KernelDebugKitObject"), \
                 mock.patch.object(kdk_handler, "KernelDebugKitUtilities") as utilities:
                utilities.return_value.install_kdk_dmg.return_value = installed
                self.assertEqual(self.updater._install_kdk() == "", installed)
                self.assertEqual(self.constants.kdk_download_path.exists(), not installed)

    def test_restart_message_without_state_file(self):
        self.updater._services.install_root_owned_file.side_effect = OSError("read-only")
        self.assertTrue(self.updater.repatch_after_macos_update())
        self.assertFalse(Path(auto_update.STATE_FILE).exists())
        self.updater.offer_restart()
        self.assertIn("macOS was updated", self.updater._ask.call_args.args[0])
        self.assertNotIn("restarts on its own", self.updater._ask.call_args.args[0])

    def test_passed_deadline_only_restarts_if_enabled(self):
        for after_macos_update, key in (
            (True,  auto_update.AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_KEY),
            (False, auto_update.AUTO_ROOT_PATCH_UPDATES_KEY),
        ):
            state = {"After macOS Update": after_macos_update, "Created": (datetime.now() - timedelta(days=15)).isoformat(timespec="seconds")}
            Path(auto_update.DEADLINE_PATH).write_bytes(b"")
            for enabled in (False, True):
                self.settings[key] = enabled
                self.updater._ask.reset_mock()
                self.updater._restart_with_prompt.reset_mock()
                with self.subTest(key=key, enabled=enabled):
                    self.updater._offer_restart(state)
                    self.assertEqual(self.updater._restart_with_prompt.called, enabled)
                    self.assertEqual(self.updater._ask.called, not enabled)
                    if not enabled:
                        self.assertNotIn("restarts on its own", self.updater._ask.call_args.args[0])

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

    def test_remembers_patched_build(self):
        self.updater.remember_root_patched_os_build()
        self.assertEqual(self.settings[auto_update.ROOT_PATCHED_OS_BUILD_KEY], OLD_BUILD)
        self.seal, self.manifest = False, {"PatcherSupportPkg": "v1.0"}
        self.updater.remember_root_patched_os_build()
        self.assertEqual(self.settings[auto_update.ROOT_PATCHED_OS_BUILD_KEY], NEW_BUILD)

    def test_failed_app_update_keeps_the_patched_build(self):
        # The boot daemon failed after the revert: the same macOS build, without root patches
        self.settings[auto_update.ROOT_PATCHED_OS_BUILD_KEY] = NEW_BUILD
        state = {"Format": auto_update.STATE_FORMAT, "Stage": auto_update.Stage.FAILED, "OS Build": NEW_BUILD, "Reason": "kmutil failed"}
        Path(auto_update.STATE_FILE).write_bytes(plistlib.dumps(state))
        for _ in range(2):
            self.updater.remember_root_patched_os_build()
            self.updater.handle_previous_run()
            self.assertFalse(self.updater.repatch_after_macos_update())
        self.constants.detected_os_build = "25D1"
        self.updater.remember_root_patched_os_build()
        self.assertTrue(self.updater.repatch_after_macos_update())

    def test_reverted_by_user_is_not_repatched(self):
        self.settings[auto_update.ROOT_PATCHED_OS_BUILD_KEY] = OLD_BUILD
        auto_update.forget_root_patched_os_build()
        # Another login before the restart: the booted system volume still looks patched
        self.constants.detected_os_build = OLD_BUILD
        self.seal, self.manifest = False, {"PatcherSupportPkg": "v1.0"}
        self.updater.remember_root_patched_os_build()
        self.assertNotIn(auto_update.ROOT_PATCHED_OS_BUILD_KEY, self.settings)
        # The restart installs a macOS update
        self.constants.detected_os_build, self.restarted, self.seal, self.manifest = NEW_BUILD, True, True, {}
        self.updater.remember_root_patched_os_build()
        self.assertFalse(self.updater.repatch_after_macos_update())
        self.patcher.assert_not_called()
        # Installed again by the user
        self.seal, self.manifest = False, {"PatcherSupportPkg": "v1.0"}
        self.updater.remember_root_patched_os_build()
        self.assertEqual(self.settings[auto_update.ROOT_PATCHED_OS_BUILD_KEY], NEW_BUILD)

    def test_only_reverts_by_the_user_are_remembered(self):
        arguments = importlib.import_module("bridgepatcher.support.arguments")
        handler = SimpleNamespace(constants=self.constants)
        self.constants.custom_model = None
        for succeeded, unsafe, forgotten in ((True, False, True), (False, True, True), (False, False, False)):
            self.settings[auto_update.ROOT_PATCHED_OS_BUILD_KEY] = OLD_BUILD
            self.constants.root_patcher_succeeded = succeeded
            with self.subTest(succeeded=succeeded, unsafe=unsafe), \
                 mock.patch.object(arguments.sys_patch, "PatchSysVolume", return_value=mock.MagicMock(restart_unsafe=unsafe)):
                arguments.arguments._sys_unpatch_handler(handler)
                self.assertEqual(auto_update.ROOT_PATCHED_OS_BUILD_KEY not in self.settings, forgotten)
        # The automatic update reverts through the same function, and installs new ones
        self.settings[auto_update.ROOT_PATCHED_OS_BUILD_KEY] = OLD_BUILD
        self.patcher.side_effect = lambda *_args: SimpleNamespace(start_unpatch=lambda: setattr(self.constants, "root_patcher_succeeded", True))
        self.assertTrue(self.updater._revert())
        self.assertEqual(self.settings[auto_update.ROOT_PATCHED_OS_BUILD_KEY], OLD_BUILD)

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


class TestManagedMac(RepatchTestCase):

    def test_opt_out_ignored_after_a_macos_update(self):
        self.constants.mdm_enrolled = True
        self.settings[auto_update.AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_KEY] = False
        self.assertTrue(self.updater.repatch_after_macos_update())
        self.assertIs(self.settings[auto_update.AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_KEY], False)

    def test_boot_daemon_finishes_what_the_organization_requires(self):
        detection = SimpleNamespace(patches=self.patches)
        for enrolled, user_choice, cancelled in ((True, False, False), (False, False, True), (False, True, False)):
            self.constants.mdm_enrolled = enrolled
            state = {**self.updater._new_state(detection), "Attempts": 1}
            # The enrollment can't be read while the Mac starts
            self.constants.mdm_enrolled = False
            self.settings[auto_update.AUTO_ROOT_PATCH_UPDATES_KEY] = user_choice
            with self.subTest(enrolled=enrolled, user_choice=user_choice), \
                 mock.patch.object(self.updater, "_check_state_still_valid", return_value="stop here"), \
                 mock.patch.object(self.updater, "_finish") as finish:
                self.updater._patch_from_boot_daemon(state)
                self.assertEqual(finish.call_args.args[1], auto_update.Stage.CANCELLED if cancelled else auto_update.Stage.FAILED)


class TestOptOutOnT2Macs(unittest.TestCase):

    def test_kept_where_root_patches_are_installed(self):
        constants    = importlib.import_module("bridgepatcher.constants")
        defaults     = importlib.import_module("bridgepatcher.support.defaults")
        example_data = importlib.import_module("bridgepatcher.datasets.example_data")
        device_probe = importlib.import_module("bridgepatcher.detections.device_probe")
        os_data      = importlib.import_module("bridgepatcher.datasets.os_data")

        kepler = device_probe.NVIDIA(0x10DE, 0x11C0, 0x030000)
        for model, gpus, t2_chip, kept in (
            ("Macmini8,1", [], True,  False),
            ("MacPro7,1",  [], True,  False),
            ("MacPro7,1",  [kepler], True,  True),
            ("iMac17,1",   [], False, True),
        ):
            c = constants.Constants()
            c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
            c.computer.real_model, c.computer.gpus, c.computer.t2_chip = model, gpus, t2_chip
            c.detected_os = os_data.os_data.tahoe
            stored = {auto_update.AUTO_ROOT_PATCH_UPDATES_KEY: False, auto_update.AUTO_ROOT_PATCH_AFTER_MACOS_UPDATE_KEY: False}
            store = mock.MagicMock(global_settings_plist="/nonexistent/settings.plist")
            store.read_property.side_effect = stored.get
            store.delete_property.side_effect = lambda key, stored=stored: stored.pop(key, None) is None or True
            with self.subTest(model=model, gpus=len(gpus)), \
                 mock.patch.object(defaults.global_settings, "GlobalEnviromentSettings", return_value=store), \
                 mock.patch.object(defaults.global_settings, "migrate_legacy_developer_marker"), \
                 mock.patch.object(defaults.utilities, "get_nvram", return_value=None), \
                 mock.patch.object(defaults.utilities, "get_rom", return_value=None), \
                 mock.patch.object(defaults.utilities, "check_recovery", return_value=False):
                defaults.GenerateDefaults(model, True, c)
                self.assertEqual(len(stored), 2 if kept else 0)


class TestLoginFlow(RepatchTestCase):

    def _login(self, detected=None, update_dialog=None):
        detection = SimpleNamespace(device_properties=detected or {"Graphics: Legacy GPU": True, start.HardwarePatchsetValidation.PATCHING_NOT_POSSIBLE: False})
        patching = start.StartAutomaticPatching(self.constants)
        with mock.patch.object(start, "AutomaticUpdates", return_value=self.updater), \
             mock.patch.object(start, "HardwarePatchsetDetection", return_value=detection), \
             mock.patch.object(start.updates, "CheckBinaryUpdates") as checker, \
             mock.patch.object(start.updates, "notify_new_version"), \
             mock.patch.object(patching, "_update_installed_in_background", return_value=False), \
             mock.patch.object(patching, "_show_update_dialog", return_value=update_dialog), \
             mock.patch.object(patching, "_show_confirm_dialog", return_value=False) as self.prompt, \
             mock.patch.object(self.updater, "update_t2_wifi_firmware", return_value=False), \
             mock.patch.object(self.updater, "opencore_outdated", return_value=False):
            checker.return_value = SimpleNamespace(
                check_binary_updates=lambda: None if update_dialog is None else {"Version": "3.0"}, unsupported_version=None, last_error="")
            patching.start_auto_patch()

    def test_automatic(self):
        self._login()
        self.assertEqual(self.patcher.call_count, 1)
        self.assertEqual(self.updater._ask.call_count, 1)
        self.prompt.assert_not_called()

    def test_app_update_available(self):
        # "Update Later" must not leave the Mac without root patches
        for installing, patched in ((True, 0), (False, 1)):
            with self.subTest(installing=installing):
                self._login(update_dialog=installing)
                self.assertEqual(self.patcher.call_count, patched)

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

    def test_offline_notice_does_not_hide_a_later_blocker(self):
        blocked = {"Graphics: Legacy GPU": True, start.HardwarePatchsetValidation.PATCHING_NOT_POSSIBLE: True}
        self.online = False
        self._login(blocked)
        self.assertIn("internet", self.updater._notify.call_args.args[1])
        self.online, self.properties = True, {"Validation: FileVault is enabled": True}
        self._login(blocked)
        self.assertIn("FileVault", self.updater._notify.call_args.args[1])
        # Neither comes up again
        for self.online in (False, True):
            self._login(blocked)
        self.assertEqual(self.updater._notify.call_count, 2)


if __name__ == "__main__":
    unittest.main()
