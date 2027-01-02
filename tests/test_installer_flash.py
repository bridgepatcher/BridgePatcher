import importlib.util
import logging
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parent.parent
FLASH_GUI_FILE = REPO_ROOT / "bridgepatcher" / "wx_gui" / "gui_macos_installer_flash.py"
INSTALLER_HANDLER_FILE = REPO_ROOT / "bridgepatcher" / "support" / "macos_installer_handler.py"
SPEC_FILE = REPO_ROOT / "BridgePatcher-GUI.spec"


def _load_flash_gui_standalone():
    """Load gui_macos_installer_flash.py with stubbed wx and support dependencies."""
    pkg_name = "_bp_test_flash_pkg"
    wx_gui_name = f"{pkg_name}.wx_gui"
    sup_name = f"{pkg_name}.support"
    ds_name = f"{pkg_name}.datasets"
    vol_name = f"{pkg_name}.volume"

    class _FakeFrame:
        pass

    wx_mod = types.ModuleType("wx")
    wx_mod.Frame = _FakeFrame
    wx_mod.Dialog = object
    wx_mod.Event = object
    wx_mod.OK = 1
    wx_mod.ICON_ERROR = 2
    wx_mod.ICON_INFORMATION = 4
    wx_mod.MessageDialog = mock.MagicMock(side_effect=AssertionError("wx.MessageDialog must not be called from worker thread"))
    wx_mod.MessageBox = mock.MagicMock(side_effect=AssertionError("wx.MessageBox must not be called from worker thread"))

    pkg_mod = types.ModuleType(pkg_name)
    pkg_mod.__path__ = [str(REPO_ROOT / "bridgepatcher")]
    constants_mod = types.ModuleType(f"{pkg_name}.constants")
    constants_mod.Constants = object
    pkg_mod.constants = constants_mod

    ds_mod = types.ModuleType(ds_name)
    ds_mod.os_data = types.ModuleType(f"{ds_name}.os_data")

    vol_mod = types.ModuleType(vol_name)
    vol_mod.generate_copy_arguments = lambda src, dst: ["/bin/cp", "-R", str(src), str(dst)]

    wx_gui_mod = types.ModuleType(wx_gui_name)
    wx_gui_mod.__path__ = [str(REPO_ROOT / "bridgepatcher" / "wx_gui")]
    wx_gui_mod.gui_main_menu = types.ModuleType(f"{wx_gui_name}.gui_main_menu")
    wx_gui_mod.gui_build = types.ModuleType(f"{wx_gui_name}.gui_build")
    gui_support_mod = types.ModuleType(f"{wx_gui_name}.gui_support")
    gui_support_mod.GaugePulseCallback = object
    gui_support_mod.Frame = _FakeFrame
    gui_support_mod.wait_for_thread = mock.MagicMock(side_effect=AssertionError("gui_support.wait_for_thread must not be called from worker thread"))
    wx_gui_mod.gui_support = gui_support_mod

    sup_mod = types.ModuleType(sup_name)
    sup_mod.__path__ = [str(REPO_ROOT / "bridgepatcher" / "support")]
    sup_mod.macos_installer_handler = types.ModuleType(f"{sup_name}.macos_installer_handler")
    sup_mod.macos_installer_handler.InstallerImageCreation = object
    sup_mod.utilities = types.ModuleType(f"{sup_name}.utilities")
    sup_mod.utilities.disable_sleep_while_running = mock.MagicMock()
    sup_mod.utilities.enable_sleep_after_running = mock.MagicMock()
    sup_mod.network_handler = types.ModuleType(f"{sup_name}.network_handler")
    sup_mod.kdk_handler = types.ModuleType(f"{sup_name}.kdk_handler")
    sup_mod.metallib_handler = types.ModuleType(f"{sup_name}.metallib_handler")
    sup_mod.subprocess_wrapper = types.ModuleType(f"{sup_name}.subprocess_wrapper")
    sup_mod.updates = types.ModuleType(f"{sup_name}.updates")

    def _is_canceled(result):
        if result is None or result.returncode != 1:
            return False
        stdout = result.stdout.decode("utf-8", errors="replace") if isinstance(result.stdout, bytes) else (result.stdout or "")
        stderr = result.stderr.decode("utf-8", errors="replace") if isinstance(result.stderr, bytes) else (result.stderr or "")
        return stdout.strip() == "User canceled the request" and not stderr.strip()

    sup_mod.subprocess_wrapper.is_authorization_canceled = _is_canceled
    sup_mod.subprocess_wrapper.run_as_root = mock.MagicMock(side_effect=AssertionError("run_as_root should not be used for createinstallmedia"))
    sup_mod.subprocess_wrapper.run_sequence_as_root_with_app_tcc = mock.MagicMock()

    injected = {
        "wx": wx_mod,
        pkg_name: pkg_mod,
        f"{pkg_name}.constants": constants_mod,
        ds_name: ds_mod,
        vol_name: vol_mod,
        wx_gui_name: wx_gui_mod,
        f"{wx_gui_name}.gui_main_menu": wx_gui_mod.gui_main_menu,
        f"{wx_gui_name}.gui_build": wx_gui_mod.gui_build,
        f"{wx_gui_name}.gui_support": gui_support_mod,
        sup_name: sup_mod,
        f"{sup_name}.macos_installer_handler": sup_mod.macos_installer_handler,
        f"{sup_name}.utilities": sup_mod.utilities,
        f"{sup_name}.network_handler": sup_mod.network_handler,
        f"{sup_name}.kdk_handler": sup_mod.kdk_handler,
        f"{sup_name}.metallib_handler": sup_mod.metallib_handler,
        f"{sup_name}.subprocess_wrapper": sup_mod.subprocess_wrapper,
        f"{sup_name}.updates": sup_mod.updates,
    }
    saved = {k: sys.modules.get(k) for k in injected}
    try:
        sys.modules.update(injected)
        mod_name = f"{wx_gui_name}.gui_macos_installer_flash"
        spec = importlib.util.spec_from_file_location(mod_name, FLASH_GUI_FILE)
        module = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        for k, prev in saved.items():
            if prev is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = prev


def _load_installer_handler_standalone():
    """Load macos_installer_handler.py without requiring macOS-only runtime packages."""
    pkg_name = "_bp_test_mih_pkg"
    sup_name = f"{pkg_name}.support"
    ds_name = f"{pkg_name}.datasets"
    vol_name = f"{pkg_name}.volume"

    pkg_mod = types.ModuleType(pkg_name)
    pkg_mod.__path__ = [str(REPO_ROOT / "bridgepatcher")]
    pkg_mod.constants = types.ModuleType(f"{pkg_name}.constants")
    ds_mod = types.ModuleType(ds_name)
    ds_mod.os_data = types.ModuleType(f"{ds_name}.os_data")
    ds_mod.os_data.os_data = types.SimpleNamespace(tahoe=25)
    vol_mod = types.ModuleType(vol_name)
    vol_mod.can_copy_on_write = lambda *_a, **_kw: True
    vol_mod.generate_copy_arguments = lambda src, dst: ["/bin/cp", "-R", str(src), str(dst)]

    sup_mod = types.ModuleType(sup_name)
    sup_mod.__path__ = [str(REPO_ROOT / "bridgepatcher" / "support")]
    sup_mod.utilities = types.ModuleType(f"{sup_name}.utilities")
    sup_mod.network_handler = types.ModuleType(f"{sup_name}.network_handler")
    sup_mod.subprocess_wrapper = types.ModuleType(f"{sup_name}.subprocess_wrapper")
    sup_mod.subprocess_wrapper.run_as_root = mock.MagicMock(side_effect=AssertionError("run_as_root should not be used for ISO createinstallmedia"))
    sup_mod.subprocess_wrapper.run_as_root_with_app_tcc = mock.MagicMock()

    def _is_canceled(result):
        if result is None or result.returncode != 1:
            return False
        stdout = result.stdout.decode("utf-8", errors="replace") if isinstance(result.stdout, bytes) else (result.stdout or "")
        stderr = result.stderr.decode("utf-8", errors="replace") if isinstance(result.stderr, bytes) else (result.stderr or "")
        return stdout.strip() == "User canceled the request" and not stderr.strip()

    sup_mod.subprocess_wrapper.is_authorization_canceled = _is_canceled

    injected = {
        pkg_name: pkg_mod,
        f"{pkg_name}.constants": pkg_mod.constants,
        ds_name: ds_mod,
        vol_name: vol_mod,
        sup_name: sup_mod,
        f"{sup_name}.utilities": sup_mod.utilities,
        f"{sup_name}.network_handler": sup_mod.network_handler,
        f"{sup_name}.subprocess_wrapper": sup_mod.subprocess_wrapper,
    }
    saved = {k: sys.modules.get(k) for k in injected}
    try:
        sys.modules.update(injected)
        mod_name = f"{sup_name}.macos_installer_handler"
        spec = importlib.util.spec_from_file_location(mod_name, INSTALLER_HANDLER_FILE)
        module = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        for k, prev in saved.items():
            if prev is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = prev


class TestTccDenialFilteringAndFormatting(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_flash_gui_standalone()

    def test_excludes_platform_binary_noise_and_unrelated_denials(self) -> None:
        log_text = "\n".join([
            "2026-12-23 19:50:19.041 Df tccd[209:1234] [com.apple.TCC:access] Platform binary prompting is 'Deny' because: is Platform Binary",
            "2026-12-23 19:50:19.042 Df tccd[209:1234] [com.apple.TCC:access] Platform binary prompting is 'Deny' because: is Platform Binary",
            "2026-12-23 19:50:19.100 Df tccd[209:2000] [com.apple.TCC:access] AUTHREQ_CTX: msgID=282.5, service=kTCCServiceDeveloperTool, preflight=yes",
            "2026-12-23 19:50:19.101 Df tccd[209:2000] [com.apple.TCC:access] AUTHREQ_ATTRIBUTION: msgID=282.5, attribution={responsible={TCCDProcess: identifier=com.example.other, pid=476}}",
            "2026-12-23 19:50:19.102 Df tccd[209:2000] [com.apple.TCC:access] AUTHREQ_RESULT: msgID=282.5, authValue=0, authReason=5",
            "2026-12-23 19:50:19.200 Df tccd[209:3000] [com.apple.TCC:access] AUTHREQ_CTX: msgID=300.1, service=kTCCServiceSystemPolicyRemovableVolumes, preflight=no",
            "2026-12-23 19:50:19.201 Df tccd[209:3000] [com.apple.TCC:access] AUTHREQ_ATTRIBUTION: msgID=300.1, attribution={responsible={TCCDProcess: identifier=com.bridgepatcher.bridgepatcher, pid=900}}",
            "2026-12-23 19:50:19.202 Df tccd[209:3000] [com.apple.TCC:access] AUTHREQ_RESULT: msgID=300.1, authValue=2, authReason=4",
        ])
        summaries, raw = self.mod.extract_relevant_tcc_denials(log_text)
        self.assertEqual(summaries, [])
        self.assertEqual(raw, [])

    def test_correlates_real_removable_volume_denial_by_msg_id(self) -> None:
        log_text = "\n".join([
            "2026-12-23 19:50:19.041 Df tccd[209:1234] [com.apple.TCC:access] Platform binary prompting is 'Deny' because: is Platform Binary",
            "2026-12-23 19:50:20.100 Df tccd[209:5678] [com.apple.TCC:access] AUTHREQ_CTX: msgID=101.4, function=<private>, service=kTCCServiceSystemPolicyRemovableVolumes, preflight=no, query=1",
            "2026-12-23 19:50:20.101 Df tccd[209:5678] [com.apple.TCC:access] AUTHREQ_ATTRIBUTION: msgID=101.4, attribution={responsible={TCCDProcess: identifier=com.bridgepatcher.bridgepatcher, pid=900}, accessing={TCCDProcess: identifier=com.apple.createinstallmedia, pid=950}}",
            "2026-12-23 19:50:20.102 Df tccd[209:5678] [com.apple.TCC:access] AUTHREQ_SUBJECT: msgID=101.4, subject=com.bridgepatcher.bridgepatcher,",
            "2026-12-23 19:50:20.103 Df tccd[209:5678] [com.apple.TCC:access] AUTHREQ_RESULT: msgID=101.4, authValue=0, authReason=2, authVersion=1",
        ])
        summaries, raw = self.mod.extract_relevant_tcc_denials(log_text)
        self.assertEqual(
            summaries,
            [
                "kTCCServiceSystemPolicyRemovableVolumes denied "
                "(subject=com.bridgepatcher.bridgepatcher, accessing=com.apple.createinstallmedia, reason=2)"
            ],
        )
        self.assertEqual(len(raw), 4)
        self.assertTrue(all("msgID=101.4" in line for line in raw))

    def test_format_flash_error_message_bounds_output_and_adds_permission_hint(self) -> None:
        huge_output = "\n".join(f"line {i}: copying files..." for i in range(100)) + "\nFailed to write .IAPhysicalMedia: Operation not permitted"
        tcc_list = [f"kTCCServiceSystemPolicyRemovableVolumes denied (attempt {i})" for i in range(10)]
        msg = self.mod.format_flash_error_message(huge_output, "The bless of the installer disk failed.", tcc_list)

        self.assertIn("... (truncated; see BridgePatcher log for full output)", msg)
        self.assertIn("Operation not permitted", msg)
        self.assertIn("(+6 more in BridgePatcher log)", msg)
        self.assertIn("System Settings > Privacy & Security", msg)
        self.assertLess(len(msg), 2000)

        non_tcc_msg = self.mod.format_flash_error_message("Erasing disk: 0%...", "Disk disappeared", [])
        self.assertNotIn("System Settings > Privacy & Security", non_tcc_msg)


class TestFlashInstallerWorkerBehavior(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_flash_gui_standalone()
        logging.disable(logging.CRITICAL)

    def tearDown(self) -> None:
        logging.disable(logging.NOTSET)

    def _make_frame(self):
        frame = object.__new__(self.mod.macOSInstallerFlashFrame)
        frame.installer_commands = (
            ["/usr/sbin/diskutil", "eraseDisk", "HFS+", "BridgePatcher-Installer", "/dev/disk4"],
            ["/tmp/Install macOS Tahoe.app/Contents/Resources/createinstallmedia", "--volume", "/Volumes/BridgePatcher-Installer", "--nointeraction"],
        )
        frame.flash_error_message = ""
        frame.flash_canceled = False
        frame._flash_stop_event = threading.Event()
        frame._autopkg_download = None
        frame._auto_package_handler = mock.MagicMock()
        frame._install_installer_pkg = mock.MagicMock()
        return frame

    def test_failure_avoids_worker_thread_wx_dialog_and_restores_sleep(self) -> None:
        frame = self._make_frame()
        fail_res = subprocess.CompletedProcess(
            args=frame.installer_commands[1],
            returncode=1,
            stdout="Erasing disk: 100%\nMaking disk bootable...\nFailed to write .IAPhysicalMedia: Operation not permitted\n",
            stderr="The bless of the installer disk failed.\n",
        )
        self.mod.subprocess_wrapper.run_sequence_as_root_with_app_tcc.return_value = fail_res

        with mock.patch.object(self.mod, "_collect_relevant_tcc_denials", return_value=["kTCCServiceSystemPolicyRemovableVolumes denied"]) as m_tcc:
            ok = frame._flash_installer("disk4s2")

        self.assertFalse(ok)
        self.assertFalse(frame.flash_canceled)
        self.assertIn("Operation not permitted", frame.flash_error_message)
        self.assertIn("System Settings > Privacy & Security", frame.flash_error_message)
        self.mod.subprocess_wrapper.run_as_root.assert_not_called()
        self.mod.subprocess_wrapper.run_sequence_as_root_with_app_tcc.assert_called_once()
        m_tcc.assert_called_once()
        self.mod.utilities.disable_sleep_while_running.assert_called_once()
        self.mod.utilities.enable_sleep_after_running.assert_called_once()
        self.mod.wx.MessageDialog.assert_not_called()
        self.mod.wx.MessageBox.assert_not_called()
        frame._install_installer_pkg.assert_not_called()

    def test_cancel_sets_flag_skips_tcc_query_and_restores_sleep(self) -> None:
        frame = self._make_frame()
        cancel_res = subprocess.CompletedProcess(
            args=frame.installer_commands[0],
            returncode=1,
            stdout="User canceled the request",
            stderr=None,
        )
        self.mod.subprocess_wrapper.run_sequence_as_root_with_app_tcc.return_value = cancel_res

        with mock.patch.object(self.mod, "_collect_relevant_tcc_denials") as m_tcc:
            ok = frame._flash_installer("disk4s2")

        self.assertFalse(ok)
        self.assertTrue(frame.flash_canceled)
        self.assertEqual(frame.flash_error_message, "")
        m_tcc.assert_not_called()
        self.mod.utilities.enable_sleep_after_running.assert_called_once()

    def test_success_joins_download_without_wx_yield_and_installs_pkg(self) -> None:
        frame = self._make_frame()
        ok_res = subprocess.CompletedProcess(
            args=frame.installer_commands[1],
            returncode=0,
            stdout="Erasing disk: 100%\nInstall media now available at \"/Volumes/Install macOS Tahoe\"\n",
            stderr="",
        )
        self.mod.subprocess_wrapper.run_sequence_as_root_with_app_tcc.return_value = ok_res

        ok = frame._flash_installer("disk4s2")

        self.assertTrue(ok)
        self.assertFalse(frame.flash_canceled)
        self.assertEqual(frame.flash_error_message, "")
        self.mod.gui_support.wait_for_thread.assert_not_called()
        frame._install_installer_pkg.assert_called_once_with("disk4s2")
        self.mod.utilities.enable_sleep_after_running.assert_called_once()

    def test_unexpected_exception_stops_download_and_restores_sleep(self) -> None:
        frame = self._make_frame()
        fake_download = mock.MagicMock()
        frame._autopkg_download = fake_download
        self.mod.subprocess_wrapper.run_sequence_as_root_with_app_tcc.side_effect = OSError("disk removed")

        ok = frame._flash_installer("disk4s2")

        self.assertFalse(ok)
        self.assertIn("disk removed", frame.flash_error_message)
        self.assertTrue(frame._flash_stop_event.is_set())
        fake_download.stop.assert_called_once()
        self.mod.utilities.enable_sleep_after_running.assert_called_once()

    def test_auto_package_handler_skips_when_stop_event_already_set(self) -> None:
        frame = object.__new__(self.mod.macOSInstallerFlashFrame)
        frame._flash_stop_event = threading.Event()
        frame._flash_stop_event.set()
        frame._autopkg_download = None
        frame.constants = types.SimpleNamespace(
            installer_pkg_url="https://example.invalid/AutoPkg.pkg",
            installer_pkg_path="/tmp/AutoPkg.pkg",
            installer_pkg_zip_path="/tmp/AutoPkg.pkg.zip",
        )
        self.mod.network_handler.DownloadObject = mock.MagicMock()

        frame._auto_package_handler()

        self.mod.network_handler.DownloadObject.assert_not_called()
        self.mod.utilities.disable_sleep_while_running.assert_not_called()


class TestIsoCreateinstallmediaUsesAppTcc(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_installer_handler_standalone()
        logging.disable(logging.CRITICAL)

    def tearDown(self) -> None:
        logging.disable(logging.NOTSET)

    def test_run_createinstallmedia_uses_app_tcc_and_handles_cancel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            image = self.mod.InstallerImageCreation(
                {"Path": "/Applications/Install macOS Tahoe.app", "OS": 25},
                str(Path(tmp) / "Tahoe.iso"),
            )
            image.mount_point = "/Volumes/BridgePatcher-Installer"

            fake_cim = "/tmp/Install macOS Tahoe.app/Contents/Resources/createinstallmedia"
            ok_res = subprocess.CompletedProcess(
                args=[fake_cim],
                returncode=0,
                stdout='Install media now available at "/Volumes/Install macOS Tahoe"\n',
                stderr=None,
            )
            self.mod.subprocess_wrapper.run_as_root_with_app_tcc.return_value = ok_res

            with mock.patch.object(self.mod.InstallerCreation, "_prepare_createinstallmedia", return_value=(fake_cim, [])):
                success, out = image.run_createinstallmedia()

            self.assertTrue(success)
            self.assertIn("Install media now available at", out)
            self.mod.subprocess_wrapper.run_as_root.assert_not_called()
            self.mod.subprocess_wrapper.run_as_root_with_app_tcc.assert_called_once()

            cancel_res = subprocess.CompletedProcess(
                args=[fake_cim],
                returncode=1,
                stdout="User canceled the request",
                stderr=None,
            )
            self.mod.subprocess_wrapper.run_as_root_with_app_tcc.return_value = cancel_res
            with mock.patch.object(self.mod.InstallerCreation, "_prepare_createinstallmedia", return_value=(fake_cim, [])):
                success, out = image.run_createinstallmedia()

            self.assertFalse(success)
            self.assertEqual(out, "")
            self.assertIn("canceled", image.error_msg.lower())


class TestAppBundleSpecUsageDescription(unittest.TestCase):
    def test_spec_declares_removable_volumes_usage_description(self) -> None:
        spec_text = SPEC_FILE.read_text(encoding="utf-8")
        self.assertIn('"NSRemovableVolumesUsageDescription":', spec_text)


if __name__ == "__main__":
    unittest.main()
