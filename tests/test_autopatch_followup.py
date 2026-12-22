import importlib
import importlib.util
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


class _StubModule(types.ModuleType):
    def __getattr__(self, name):
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        value = _StubModule(f"{self.__name__}.{name}")
        setattr(self, name, value)
        return value

    def __call__(self, *args, **kwargs):
        return mock.MagicMock()


def _module_available(mod_name: str) -> bool:
    try:
        return importlib.util.find_spec(mod_name) is not None
    except ModuleNotFoundError:
        return False


def _install_platform_stubs():
    stubs = {}
    for mod_name in (
        "applescript",
        "Cocoa",
        "CoreFoundation",
        "Foundation",
        "objc",
        "PyObjCTools",
        "PyObjCTools.Conversion",
        "Quartz",
        "AppKit",
        "markdown",
        "markdown2",
        "py_sip_xnu",
        "requests",
        "requests.adapters",
    ):
        if mod_name not in sys.modules and not _module_available(mod_name):
            stubs[mod_name] = _StubModule(mod_name)
    if "requests" in stubs:
        stubs["requests"].adapters = stubs["requests.adapters"]
        stubs["requests.adapters"].HTTPAdapter = object
    # Always stub wx when wx or wx.html2 is absent (e.g. headless Linux CI)
    if "wx" not in sys.modules and (not _module_available("wx") or not _module_available("wx.html2")):
        for mod_name in ("wx", "wx.html2", "wx.adv", "wx.lib", "wx.lib.agw", "wx.lib.agw.hyperlink"):
            stubs[mod_name] = _StubModule(mod_name)
        wx_mod = stubs["wx"]
        wx_mod.App = type("App", (), {"__init__": lambda self, *a, **kw: None, "MainLoop": lambda self: None})
        wx_mod.Frame = type("Frame", (), {
            "__init__": lambda self, *a, **kw: None,
            "Centre": lambda self, *a, **kw: None,
            "Bind": lambda self, *a, **kw: None,
            "Destroy": lambda self: None,
        })
        wx_mod.Dialog = mock.MagicMock
        wx_mod.Window = object
        wx_mod.Event = object
        wx_mod.StaticText = object
        wx_mod.Button = object
        wx_mod.DEFAULT_FRAME_STYLE = 0xFFFF
        wx_mod.RESIZE_BORDER = 0x1
        wx_mod.MAXIMIZE_BOX = 0x2
        wx_mod.EVT_CLOSE = "EVT_CLOSE"
        wx_mod.html2 = stubs["wx.html2"]
        wx_mod.adv = stubs["wx.adv"]
        wx_mod.lib = stubs["wx.lib"]
        wx_mod.lib.agw = stubs["wx.lib.agw"]
        wx_mod.lib.agw.hyperlink = stubs["wx.lib.agw.hyperlink"]
    return stubs


_SAVED_MODULES = {}


def setUpModule():
    stubs = _install_platform_stubs()
    for name, mod in stubs.items():
        _SAVED_MODULES[name] = sys.modules.get(name)
        sys.modules[name] = mod


def tearDownModule():
    for name in list(sys.modules):
        if name == "bridgepatcher" or name.startswith("bridgepatcher."):
            sys.modules.pop(name, None)
    for name, old in _SAVED_MODULES.items():
        if old is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = old
    _SAVED_MODULES.clear()


class TestLoggingHandlerConcurrentCleanup(unittest.TestCase):
    def _make_handler(self, log_dir: Path, filename: str):
        logging_handler = importlib.import_module("bridgepatcher.support.logging_handler")
        handler = logging_handler.InitializeLoggingSupport.__new__(logging_handler.InitializeLoggingSupport)
        handler.log_filename = filename
        handler.log_filepath = log_dir / filename
        handler.PRE_RENAME_LOG_DIRECTORY = log_dir / "nonexistent-pre"
        handler.LEGACY_LOG_DIRECTORY = log_dir / "nonexistent-legacy"
        return handler

    def test_clean_prior_version_logs_ignores_vanishing_file_during_stat(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp)
            current = "BridgePatcher_4.0.0.2017000_2026-12-21_12-00-00-000000.log"
            (log_dir / current).write_text("active\n")

            created = []
            for idx in range(12):
                p = log_dir / f"BridgePatcher_4.0.0.2014000_2026-12-21_11-00-{idx:02d}-000000.log"
                p.write_text(f"log {idx}\n")
                os.utime(p, (1_700_000_000 + idx, 1_700_000_000 + idx))
                created.append(p)

            vanished = created[0]
            real_lstat = Path.lstat

            def racing_lstat(path_self, *args, **kwargs):
                if path_self == vanished:
                    raise FileNotFoundError(2, "No such file or directory", str(path_self))
                return real_lstat(path_self, *args, **kwargs)

            handler = self._make_handler(log_dir, current)
            with mock.patch.object(Path, "expanduser", lambda p: log_dir / "empty-home"), \
                 mock.patch.object(Path, "lstat", racing_lstat):
                handler._clean_prior_version_logs()

            # 11 surviving prior logs -> keep newest 9 (indices 3..11), prune oldest 2 (indices 1..2)
            self.assertTrue((log_dir / current).exists())
            self.assertFalse(created[1].exists())
            self.assertFalse(created[2].exists())
            for p in created[3:]:
                self.assertTrue(p.exists())

    def test_clean_prior_version_logs_skips_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_dir = root / "logs"
            log_dir.mkdir()
            current = "BridgePatcher_4.0.0.2017000_2026-12-21_12-00-00-000000.log"
            (log_dir / current).write_text("active\n")

            for idx in range(10):
                p = log_dir / f"BridgePatcher_4.0.0.2014000_2026-12-21_11-00-{idx:02d}-000000.log"
                p.write_text(f"log {idx}\n")
                os.utime(p, (1_700_000_100 + idx, 1_700_000_100 + idx))

            target = root / "outside.log"
            target.write_text("keep\n")
            os.utime(target, (1_600_000_000, 1_600_000_000))
            symlink = log_dir / "BridgePatcher_4.0.0.2010000_2026-12-21_00-00-00-000000.log"
            symlink.symlink_to(target)

            handler = self._make_handler(log_dir, current)
            with mock.patch.object(Path, "expanduser", lambda p: log_dir / "empty-home"):
                handler._clean_prior_version_logs()

            self.assertTrue(symlink.is_symlink())
            self.assertTrue(target.exists())

    def test_clean_prior_version_logs_ignores_missing_on_unlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp)
            current = "BridgePatcher_4.0.0.2017000_2026-12-21_12-00-00-000000.log"
            (log_dir / current).write_text("active\n")
            for idx in range(11):
                p = log_dir / f"BridgePatcher_4.0.0.2014000_2026-12-21_11-00-{idx:02d}-000000.log"
                p.write_text(f"log {idx}\n")
                os.utime(p, (1_700_000_000 + idx, 1_700_000_000 + idx))

            real_unlink = Path.unlink

            def racing_unlink(path_self, missing_ok=False):
                # Remove beforehand to simulate the sibling LaunchAgent deleting it first
                real_unlink(path_self, missing_ok=True)
                return real_unlink(path_self, missing_ok=missing_ok)

            handler = self._make_handler(log_dir, current)
            with mock.patch.object(Path, "expanduser", lambda p: log_dir / "empty-home"), \
                 mock.patch.object(Path, "unlink", racing_unlink), \
                 mock.patch("logging.error") as mock_err:
                handler._clean_prior_version_logs()

            mock_err.assert_not_called()

    def test_migrate_legacy_logs_ignores_file_not_found_race(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "dest"
            legacy = root / "legacy"
            dest.mkdir()
            legacy.mkdir()
            raced = legacy / "BridgePatcher_4.0.0.2014000_old.log"
            raced.write_text("old\n")

            handler = self._make_handler(dest, "BridgePatcher_4.0.0.2017000_new.log")
            handler.PRE_RENAME_LOG_DIRECTORY = legacy
            handler.LEGACY_LOG_DIRECTORY = root / "missing"

            with mock.patch.object(Path, "rename", side_effect=FileNotFoundError(2, "gone")), \
                 mock.patch("builtins.print") as mock_print:
                handler._migrate_legacy_logs(dest)

            mock_print.assert_not_called()


class TestMountDmgRootGuard(unittest.TestCase):
    def test_root_process_does_not_escalate_to_authorization_services(self):
        sw = importlib.import_module("bridgepatcher.support.subprocess_wrapper")

        with tempfile.NamedTemporaryFile(suffix=".dmg") as dmg, \
             tempfile.TemporaryDirectory() as mount_root:
            fake_proc = mock.MagicMock()
            fake_proc.returncode = 1
            fake_proc.communicate.return_value = (b"hdiutil: attach failed - Resource busy\n", None)

            with mock.patch.object(sw.os, "geteuid", return_value=0), \
                 mock.patch.object(sw, "_clear_quarantine_unprivileged"), \
                 mock.patch.object(sw.subprocess, "Popen", return_value=fake_proc), \
                 mock.patch.object(sw, "_mount_dmg_via_privileged_helper") as mock_helper, \
                 mock.patch.object(sw, "_run_via_authorization_services") as mock_auth:
                res = sw.mount_dmg(
                    Path(dmg.name),
                    Path(mount_root) / "mnt",
                    password="password",
                    admin_password_prompt="Needs admin",
                    retry_on_auth_error=True,
                )

            self.assertEqual(res.returncode, 1)
            self.assertIn(b"Resource busy", res.stdout)
            mock_helper.assert_not_called()
            mock_auth.assert_not_called()

    def test_unprivileged_process_still_escalates_on_permission_denied(self):
        sw = importlib.import_module("bridgepatcher.support.subprocess_wrapper")

        with tempfile.NamedTemporaryFile(suffix=".dmg") as dmg, \
             tempfile.TemporaryDirectory() as mount_root:
            fake_proc = mock.MagicMock()
            fake_proc.returncode = 1
            fake_proc.communicate.return_value = (b"hdiutil: attach failed - Permission denied\n", None)
            helper_ok = subprocess.CompletedProcess(args=["hdiutil"], returncode=0, stdout=b"/dev/disk5\n", stderr=b"")

            with mock.patch.object(sw.os, "geteuid", return_value=501), \
                 mock.patch.object(sw, "_clear_quarantine_unprivileged"), \
                 mock.patch.object(sw.subprocess, "Popen", return_value=fake_proc), \
                 mock.patch.object(sw, "_mount_dmg_via_privileged_helper", return_value=helper_ok) as mock_helper, \
                 mock.patch.object(sw, "_wait_until_mounted", return_value=True), \
                 mock.patch.object(sw, "_run_via_authorization_services") as mock_auth:
                res = sw.mount_dmg(
                    Path(dmg.name),
                    Path(mount_root) / "mnt",
                    password="password",
                    admin_password_prompt="Needs admin",
                    retry_on_auth_error=True,
                )

            self.assertEqual(res.returncode, 0)
            mock_helper.assert_called_once()
            mock_auth.assert_not_called()


class TestOpenRootPatcherEntryPoint(unittest.TestCase):
    def _import_gui_and_start(self):
        gui_entry = importlib.import_module("bridgepatcher.wx_gui.gui_entry")
        gui_sys_patch_display = importlib.import_module("bridgepatcher.wx_gui.gui_sys_patch_display")
        gui_sys_patch_start = importlib.import_module("bridgepatcher.wx_gui.gui_sys_patch_start")
        start_mod = importlib.import_module("bridgepatcher.sys_patch.auto_patcher.start")
        return gui_entry, gui_sys_patch_display, gui_sys_patch_start, start_mod

    def test_open_root_patcher_uses_sys_patch_menu_entry(self):
        gui_entry, _, _, start_mod = self._import_gui_and_start()
        constants = mock.MagicMock()
        auto_patch = start_mod.StartAutomaticPatching(constants)

        with mock.patch.object(start_mod.gui_entry, "EntryPoint") as mock_ep:
            auto_patch._open_root_patcher()

        mock_ep.assert_called_once_with(constants)
        mock_ep.return_value.start.assert_called_once_with(
            entry=gui_entry.SupportedEntryPoints.SYS_PATCH_MENU
        )

    def test_entry_point_redirects_passive_sys_patch_to_menu(self):
        gui_entry, gui_display, gui_start, _ = self._import_gui_and_start()
        constants = mock.MagicMock()
        constants.patcher_name = "BridgePatcher"
        constants.patcher_version = "4.0.0.2017000"
        ep = gui_entry.EntryPoint(constants)
        ep.app = mock.MagicMock()

        created_menu = mock.MagicMock()
        with mock.patch.object(sys, "argv", ["BridgePatcher", "--auto_patch"]), \
             mock.patch.object(gui_entry.reroute_payloads, "ensure_payloads_mounted"), \
             mock.patch.object(ep, "_generate_base_data"), \
             mock.patch.object(gui_display.SysPatchDisplayFrame, "__new__", return_value=created_menu) as mock_menu, \
             mock.patch.object(gui_start.SysPatchStartFrame, "__new__") as mock_start:
            ep.start(entry=gui_entry.SupportedEntryPoints.SYS_PATCH, start_patching=False)

        mock_menu.assert_called_once()
        mock_start.assert_not_called()
        self.assertIs(ep.frame, created_menu)
        ep.app.MainLoop.assert_called_once()

    def test_entry_point_start_patching_true_launches_sys_patch_start(self):
        gui_entry, gui_display, gui_start, _ = self._import_gui_and_start()
        constants = mock.MagicMock()
        constants.patcher_name = "BridgePatcher"
        constants.patcher_version = "4.0.0.2017000"
        ep = gui_entry.EntryPoint(constants)
        ep.app = mock.MagicMock()

        created_start = mock.MagicMock()
        fake_detect = mock.MagicMock(device_properties={"Graphics: Intel Sandy Bridge": True})
        with mock.patch.object(sys, "argv", ["BridgePatcher", "--auto_patch"]), \
             mock.patch.object(gui_entry.reroute_payloads, "ensure_payloads_mounted"), \
             mock.patch.object(ep, "_generate_base_data"), \
             mock.patch.object(gui_entry, "HardwarePatchsetDetection", return_value=fake_detect), \
             mock.patch.object(gui_start.SysPatchStartFrame, "__new__", return_value=created_start) as mock_start, \
             mock.patch.object(gui_display.SysPatchDisplayFrame, "__new__") as mock_menu:
            ep.start(entry=gui_entry.SupportedEntryPoints.SYS_PATCH, start_patching=True)

        mock_start.assert_called_once()
        mock_menu.assert_not_called()
        created_start.start_root_patching.assert_called_once()
        ep.app.MainLoop.assert_called_once()

    def test_sys_patch_display_on_close_ends_modal_sheet_and_skips(self):
        _, gui_display, _, _ = self._import_gui_and_start()
        frame = gui_display.SysPatchDisplayFrame.__new__(gui_display.SysPatchDisplayFrame)
        modal = mock.MagicMock()
        frame.frame_modal = modal
        event = mock.MagicMock()

        with mock.patch.object(gui_display.gui_support, "end_window_modal") as mock_end:
            frame._on_close(event)

        mock_end.assert_called_once_with(modal)
        self.assertIsNone(frame.frame_modal)
        event.Skip.assert_called_once()


class TestLauncherNonInteractiveCrashExit(unittest.TestCase):
    def test_launcher_exits_3_without_eof_error_when_stdin_closed(self):
        # Execute the entry script with a stubbed bridgepatcher.main that raises
        code = (
            "import runpy, sys, types\n"
            "m = types.ModuleType('bridgepatcher')\n"
            "def boom(): raise RuntimeError('simulated crash')\n"
            "m.main = boom\n"
            "sys.modules['bridgepatcher'] = m\n"
            "runpy.run_path(sys.argv[1], run_name='__main__')\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code, str(REPO_ROOT / "BridgePatcher-GUI.command")],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(proc.returncode, 3)
        self.assertIn("simulated crash", proc.stdout + proc.stderr)
        self.assertNotIn("EOFError", proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
