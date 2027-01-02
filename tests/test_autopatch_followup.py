import importlib
import importlib.util
import os
import plistlib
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
        "urllib3",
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
        wx_mod.Choice = object
        wx_mod.Notebook = object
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
            shadow = Path(mount_root) / "payloads_overlay"
            fake_proc = mock.MagicMock()
            fake_proc.returncode = 1
            fake_proc.communicate.return_value = (b"hdiutil: attach failed - Resource busy\n", None)

            with mock.patch.object(sw.os, "geteuid", return_value=0), \
                 mock.patch.object(sw, "_clear_quarantine_unprivileged"), \
                 mock.patch.object(sw.subprocess, "Popen", return_value=fake_proc) as mock_popen, \
                 mock.patch.object(sw, "_cleanup_failed_attach") as mock_cleanup, \
                 mock.patch.object(sw, "_log_attached_images") as mock_log_imgs, \
                 mock.patch.object(sw.time, "sleep") as mock_sleep, \
                 mock.patch.object(sw, "_mount_dmg_via_privileged_helper") as mock_helper, \
                 mock.patch.object(sw, "_run_via_authorization_services") as mock_auth:
                res = sw.mount_dmg(
                    Path(dmg.name),
                    Path(mount_root) / "mnt",
                    shadow_path=shadow,
                    password="password",
                    admin_password_prompt="Needs admin",
                    retry_on_auth_error=True,
                )

            self.assertEqual(res.returncode, 1)
            self.assertIn(b"Resource busy", res.stdout)
            self.assertEqual(mock_popen.call_count, 1 + len(sw.HDIUTIL_ROOT_RETRY_DELAYS))
            self.assertEqual(
                [c.args[0] for c in mock_sleep.call_args_list],
                list(sw.HDIUTIL_ROOT_RETRY_DELAYS),
            )
            self.assertEqual(mock_cleanup.call_count, 1 + len(sw.HDIUTIL_ROOT_RETRY_DELAYS))
            mock_log_imgs.assert_called_once()
            mock_helper.assert_not_called()
            mock_auth.assert_not_called()

    def test_root_process_retries_localized_ebusy_and_succeeds(self):
        sw = importlib.import_module("bridgepatcher.support.subprocess_wrapper")

        with tempfile.NamedTemporaryFile(suffix=".dmg") as dmg, \
             tempfile.TemporaryDirectory() as mount_root:
            shadow = Path(mount_root) / "payloads_overlay"
            shadow.write_bytes(b"partial")

            fail_proc = mock.MagicMock()
            fail_proc.returncode = 1
            fail_proc.communicate.return_value = ("hdiutil: attach failed - Ressource occupée\n".encode("utf-8"), None)
            ok_proc = mock.MagicMock()
            ok_proc.returncode = 0
            ok_proc.communicate.return_value = (b"/dev/disk5\t/tmp/mnt\n", None)

            with mock.patch.object(sw.os, "geteuid", return_value=0), \
                 mock.patch.object(sw, "_clear_quarantine_unprivileged"), \
                 mock.patch.object(sw.subprocess, "Popen", side_effect=[fail_proc, fail_proc, ok_proc]) as mock_popen, \
                 mock.patch.object(sw.subprocess, "run", return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout=b"")), \
                 mock.patch.object(sw, "_log_attached_images") as mock_log_imgs, \
                 mock.patch.object(sw.time, "sleep") as mock_sleep, \
                 mock.patch.object(sw, "_mount_dmg_via_privileged_helper") as mock_helper, \
                 mock.patch.object(sw, "_run_via_authorization_services") as mock_auth:
                res = sw.mount_dmg(
                    Path(dmg.name),
                    Path(mount_root) / "mnt",
                    shadow_path=shadow,
                    password="password",
                    admin_password_prompt="Needs admin",
                    retry_on_auth_error=True,
                )

            self.assertEqual(res.returncode, 0)
            self.assertEqual(mock_popen.call_count, 3)
            self.assertEqual(
                [c.args[0] for c in mock_sleep.call_args_list],
                list(sw.HDIUTIL_ROOT_RETRY_DELAYS[:2]),
            )
            self.assertFalse(shadow.exists())
            mock_log_imgs.assert_not_called()
            mock_helper.assert_not_called()
            mock_auth.assert_not_called()

    def test_root_process_does_not_retry_user_supplied_password_or_timeout(self):
        sw = importlib.import_module("bridgepatcher.support.subprocess_wrapper")

        with tempfile.NamedTemporaryFile(suffix=".dmg") as dmg, \
             tempfile.TemporaryDirectory() as mount_root:
            auth_fail = mock.MagicMock()
            auth_fail.returncode = 1
            auth_fail.communicate.return_value = (b"hdiutil: attach failed - Authentication error\n", None)

            with mock.patch.object(sw.os, "geteuid", return_value=0), \
                 mock.patch.object(sw, "_clear_quarantine_unprivileged"), \
                 mock.patch.object(sw.subprocess, "Popen", return_value=auth_fail) as mock_popen, \
                 mock.patch.object(sw.time, "sleep") as mock_sleep:
                res = sw.mount_dmg(
                    Path(dmg.name),
                    Path(mount_root) / "mnt",
                    password="user-entered-key",
                    retry_on_auth_error=False,
                )

            self.assertEqual(res.returncode, 1)
            mock_popen.assert_called_once()
            mock_sleep.assert_not_called()

            hung_proc = mock.MagicMock()
            hung_proc.communicate.side_effect = [
                subprocess.TimeoutExpired(cmd="hdiutil", timeout=sw.HDIUTIL_ATTACH_TIMEOUT),
                (b"", None),
            ]
            with mock.patch.object(sw.os, "geteuid", return_value=0), \
                 mock.patch.object(sw, "_clear_quarantine_unprivileged"), \
                 mock.patch.object(sw, "_log_attached_images"), \
                 mock.patch.object(sw.subprocess, "Popen", return_value=hung_proc) as mock_popen_to, \
                 mock.patch.object(sw.time, "sleep") as mock_sleep_to:
                res_to = sw.mount_dmg(
                    Path(dmg.name),
                    Path(mount_root) / "mnt",
                    password="password",
                    retry_on_auth_error=True,
                )

            self.assertEqual(res_to.returncode, 1)
            self.assertIn(b"timed out", res_to.stderr)
            mock_popen_to.assert_called_once()
            mock_sleep_to.assert_not_called()

    def test_cleanup_failed_attach_detaches_matching_shadow_and_unlinks(self):
        sw = importlib.import_module("bridgepatcher.support.subprocess_wrapper")

        with tempfile.TemporaryDirectory() as tmp:
            shadow = Path(tmp) / "payloads_overlay"
            mount_pt = Path(tmp) / "payloads"
            shadow.write_bytes(b"stale")
            info_plist = plistlib.dumps({
                "images": [
                    {
                        "image-path": "/app/payloads.dmg",
                        "shadow-path": str(shadow.resolve()),
                        "system-entities": [{"dev-entry": "/dev/disk9"}],
                    },
                    {
                        "image-path": "/other/unrelated.dmg",
                        "shadow-path": "/tmp/other_overlay",
                        "system-entities": [{"dev-entry": "/dev/disk4"}],
                    },
                ]
            })
            run_results = [
                subprocess.CompletedProcess(args=["hdiutil"], returncode=0, stdout=info_plist),
                subprocess.CompletedProcess(args=["hdiutil"], returncode=0, stdout=b""),
            ]
            with mock.patch.object(sw.subprocess, "run", side_effect=run_results) as mock_run:
                sw._cleanup_failed_attach(shadow, mount_pt)

            self.assertFalse(shadow.exists())
            self.assertEqual(mock_run.call_count, 2)
            self.assertEqual(mock_run.call_args_list[1].args[0], ["/usr/bin/hdiutil", "detach", "/dev/disk9", "-force"])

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


class TestPayloadMountGuards(unittest.TestCase):
    def _make_constants(self, tmp: Path, *, compiled: bool = True, mounted: bool = False):
        bundle_frameworks = tmp / "BridgePatcher.app" / "Contents" / "Frameworks"
        bundle_frameworks.mkdir(parents=True, exist_ok=True)
        c = types.SimpleNamespace(
            wxpython_variant=True,
            launcher_script=None if compiled else str(tmp / "BridgePatcher-GUI.command"),
            original_path=bundle_frameworks,
            current_path=bundle_frameworks,
            payload_path=bundle_frameworks / "payloads",
            payload_path_dmg=bundle_frameworks / "payloads.dmg",
            payload_local_binaries_root_path_dmg=bundle_frameworks / "Universal-Binaries.dmg",
            app_icon_path=tmp / "icon.icns",
            patcher_support_pkg_version="2.0.10",
            unpack_thread=None,
            computer=types.SimpleNamespace(real_model="MacBookPro8,1", booted_patcher_version="4.0.0.2016000"),
            booted_oc_disk="disk0s1",
            patcher_version="4.0.0.2018000",
            custom_model=None,
            host_is_hackintosh=False,
            detected_os=25,
            root_patcher_succeeded=False,
        )
        if mounted:
            tmp_mount = tmp / "mounted"
            (tmp_mount / "payloads" / "Kexts").mkdir(parents=True, exist_ok=True)
            c.current_path = tmp_mount
            c.payload_path = tmp_mount / "payloads"
        c.payload_kexts_path = c.payload_path / "Kexts"
        c.payload_local_binaries_root_path = c.payload_path / "Universal-Binaries"
        return c

    def test_payloads_ready_distinguishes_source_mounted_and_failed_bundle(self):
        rp = importlib.import_module("bridgepatcher.support.reroute_payloads")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_c = self._make_constants(root / "src", compiled=False, mounted=False)
            self.assertFalse(rp.payloads_in_app_bundle(src_c))
            self.assertTrue(rp.payloads_ready(src_c))

            failed_c = self._make_constants(root / "failed", compiled=True, mounted=False)
            self.assertTrue(rp.payloads_in_app_bundle(failed_c))
            self.assertFalse(rp.payloads_ready(failed_c))

            ok_c = self._make_constants(root / "ok", compiled=True, mounted=True)
            self.assertFalse(rp.payloads_in_app_bundle(ok_c))
            self.assertTrue(rp.payloads_ready(ok_c))

    def test_route_payload_disk_image_cleans_up_temp_dir_on_mount_failure(self):
        rp = importlib.import_module("bridgepatcher.support.reroute_payloads")
        with tempfile.TemporaryDirectory() as tmp:
            c = self._make_constants(Path(tmp), compiled=True, mounted=False)
            fail_res = subprocess.CompletedProcess(args=["hdiutil"], returncode=1, stdout=b"Resource busy\n")
            with mock.patch.object(rp.subprocess_wrapper, "mount_dmg", return_value=fail_res), \
                 mock.patch.object(rp.subprocess_wrapper, "log"), \
                 mock.patch.object(rp.subprocess, "run", return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout=b"")), \
                 mock.patch.object(rp.atexit, "register") as mock_atexit:
                router = rp.RoutePayloadDiskImage(c)

            mock_atexit.assert_not_called()
            self.assertFalse(Path(router.temp_dir.name).exists())
            self.assertTrue(rp.payloads_in_app_bundle(c))
            self.assertFalse(rp.payloads_ready(c))

    def test_dmg_mount_refuses_to_mount_inside_signed_app_bundle(self):
        dmg_mod = importlib.import_module("bridgepatcher.sys_patch.utilities.dmg_mount")
        with tempfile.TemporaryDirectory() as tmp:
            c = self._make_constants(Path(tmp), compiled=True, mounted=False)
            mounter = dmg_mod.PatcherSupportPkgMount(c)
            with mock.patch.object(mounter, "_mount_universal_binaries_dmg") as mock_mount_ub:
                self.assertFalse(mounter.mount())

            mock_mount_ub.assert_not_called()
            self.assertFalse(c.payload_path.exists())

    def test_boot_daemon_aborts_cleanly_when_payloads_failed_to_mount(self):
        au = importlib.import_module("bridgepatcher.sys_patch.auto_patcher.auto_update")
        with tempfile.TemporaryDirectory() as tmp:
            c = self._make_constants(Path(tmp), compiled=True, mounted=False)
            updater = au.AutomaticUpdates.__new__(au.AutomaticUpdates)
            updater.constants = c
            updater._finish = mock.MagicMock()
            updater._check_state_still_valid = mock.MagicMock(return_value="")

            done_thread = mock.MagicMock()
            done_thread.is_alive.return_value = False
            state = {"Attempts": 1, "Patchsets": ["Non-Metal Common"]}

            with mock.patch.object(au, "auto_root_patch_updates_enabled", return_value=True), \
                 mock.patch.object(au.utilities, "check_seal", return_value=True), \
                 mock.patch.object(au.reroute_payloads, "ensure_payloads_mounted", return_value=done_thread), \
                 mock.patch.object(au, "HardwarePatchsetDetection") as mock_detect:
                updater._patch_from_boot_daemon(state)

            mock_detect.assert_not_called()
            updater._finish.assert_called_once()
            self.assertEqual(updater._finish.call_args.args[1], au.Stage.FAILED)
            self.assertIn("internal payloads", updater._finish.call_args.args[2])

    def test_update_opencore_and_dependency_download_abort_without_payloads(self):
        au = importlib.import_module("bridgepatcher.sys_patch.auto_patcher.auto_update")
        with tempfile.TemporaryDirectory() as tmp:
            c = self._make_constants(Path(tmp), compiled=True, mounted=False)
            updater = au.AutomaticUpdates.__new__(au.AutomaticUpdates)
            updater.constants = c
            updater._opencore_not_updated = mock.MagicMock(return_value=False)
            updater._progress = mock.MagicMock()
            updater._install_kdk = mock.MagicMock()

            done_thread = mock.MagicMock()
            done_thread.is_alive.return_value = False

            with mock.patch.object(au, "auto_opencore_updates_enabled", return_value=True), \
                 mock.patch.object(au.global_settings, "GlobalEnviromentSettings") as mock_settings, \
                 mock.patch("bridgepatcher.wx_gui.gui_support.CheckProperties") as mock_props, \
                 mock.patch.object(au.reroute_payloads, "ensure_payloads_mounted", return_value=done_thread), \
                 mock.patch("bridgepatcher.efi_builder.build.BuildOpenCore") as mock_build:
                mock_settings.return_value.read_property.return_value = None
                mock_props.return_value.host_can_build.return_value = True
                self.assertFalse(updater.update_opencore())

            mock_build.assert_not_called()
            updater._opencore_not_updated.assert_called_once()
            self.assertIn("internal payloads", updater._opencore_not_updated.call_args.args[0])

            detection = types.SimpleNamespace(
                device_properties={au.HardwarePatchsetSettings.KERNEL_DEBUG_KIT_MISSING: True}
            )
            with mock.patch.object(au.reroute_payloads, "ensure_payloads_mounted", return_value=done_thread):
                err = updater.prepare_offline_resources(detection)

            self.assertIn("internal payloads", err)
            updater._install_kdk.assert_not_called()

    def test_sys_patch_aborts_before_dmg_mount_when_payloads_not_ready(self):
        sp = importlib.import_module("bridgepatcher.sys_patch.sys_patch")
        with tempfile.TemporaryDirectory() as tmp:
            c = self._make_constants(Path(tmp), compiled=True, mounted=False)
            patcher = sp.PatchSysVolume.__new__(sp.PatchSysVolume)
            patcher.constants = c
            patcher.model = "MacBookPro8,1"

            fake_detect = mock.MagicMock()
            fake_detect.device_properties = {}
            fake_detect.patches = {"Non-Metal Common": {}}
            fake_detect.can_patch = True

            with mock.patch.object(sp, "HardwarePatchsetDetection", return_value=fake_detect), \
                 mock.patch.object(sp, "PatcherSupportPkgMount") as mock_mount:
                patcher._start_patch()

            mock_mount.assert_not_called()


class TestAutoOpenCoreOnDiskGuard(unittest.TestCase):
    def _make_constants(self, tmp: Path, *, booted="4.0.0.2018000", running="4.0.0.2021000"):
        mount_root = tmp / "mounted"
        (mount_root / "payloads" / "Kexts").mkdir(parents=True, exist_ok=True)
        return types.SimpleNamespace(
            wxpython_variant=True,
            launcher_script=None,
            original_path=tmp / "BridgePatcher.app" / "Contents" / "Frameworks",
            current_path=mount_root,
            payload_path=mount_root / "payloads",
            payload_kexts_path=mount_root / "payloads" / "Kexts",
            opencore_release_folder=tmp / "oc_release",
            app_icon_path=tmp / "icon.icns",
            computer=types.SimpleNamespace(real_model="MacBookPro11,3", booted_patcher_version=booted),
            validate=False,
            serial_settings="None",
            custom_serial_number="",
            custom_board_serial_number="",
            booted_oc_disk="disk0s1",
            patcher_version=running,
            special_build=False,
            custom_model=None,
            host_is_hackintosh=False,
            detected_os=25,
        )

    def test_installed_opencore_version_parses_config_and_unmounts_only_when_mounted_here(self):
        au = importlib.import_module("bridgepatcher.sys_patch.auto_patcher.auto_update")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            efi_mnt = root / "efi"
            (efi_mnt / "EFI" / "OC").mkdir(parents=True)
            (efi_mnt / "EFI" / "OC" / "config.plist").write_bytes(
                plistlib.dumps({"#Revision": {"Build-Version": "4.0.0.2021000 - 2026-12-25"}})
            )
            updater = au.AutomaticUpdates.__new__(au.AutomaticUpdates)
            updater.constants = self._make_constants(root)

            # Case 1: unmounted initially -> mounts and unmounts cleanly
            ok = subprocess.CompletedProcess(args=["diskutil"], returncode=0, stdout=b"", stderr=b"")
            with mock.patch.object(updater, "_diskutil_info", side_effect=[{}, {"MountPoint": str(efi_mnt)}]), \
                 mock.patch.object(au.subprocess_wrapper, "run_as_root", return_value=ok) as mock_root:
                ver = updater._installed_opencore_version("disk0s1")
            self.assertEqual(ver, "4.0.0.2021000")
            self.assertEqual(mock_root.call_count, 2)
            self.assertEqual(mock_root.call_args_list[0].args[0], ["/usr/sbin/diskutil", "mount", "disk0s1"])
            self.assertEqual(mock_root.call_args_list[1].args[0], ["/usr/sbin/diskutil", "umount", "disk0s1"])

            # Case 2: already mounted -> does not mount or unmount
            with mock.patch.object(updater, "_diskutil_info", return_value={"MountPoint": str(efi_mnt)}), \
                 mock.patch.object(au.subprocess_wrapper, "run_as_root") as mock_root_already:
                ver_already = updater._installed_opencore_version("disk0s1")
            self.assertEqual(ver_already, "4.0.0.2021000")
            mock_root_already.assert_not_called()

    def test_update_opencore_skips_when_same_or_newer_version_already_on_disk(self):
        au = importlib.import_module("bridgepatcher.sys_patch.auto_patcher.auto_update")
        for on_disk in ("4.0.0.2021000", "4.0.0.2022000"):
            with tempfile.TemporaryDirectory() as tmp:
                c = self._make_constants(Path(tmp), booted="4.0.0.2018000", running="4.0.0.2021000")
                updater = au.AutomaticUpdates.__new__(au.AutomaticUpdates)
                updater.constants = c
                updater.opencore_error = ""
                updater.opencore_failed = False
                updater._opencore_already_on_disk = False

                done_thread = mock.MagicMock()
                done_thread.is_alive.return_value = False

                with mock.patch.object(au, "auto_opencore_updates_enabled", return_value=True), \
                     mock.patch.object(au.global_settings, "GlobalEnviromentSettings") as mock_settings, \
                     mock.patch("bridgepatcher.wx_gui.gui_support.CheckProperties") as mock_props, \
                     mock.patch.object(au.reroute_payloads, "ensure_payloads_mounted", return_value=done_thread), \
                     mock.patch.object(updater, "_installed_opencore_version", return_value=on_disk), \
                     mock.patch("bridgepatcher.efi_builder.build.BuildOpenCore") as mock_build, \
                     mock.patch("bridgepatcher.support.install.tui_disk_installation") as mock_install:
                    mock_settings.return_value.read_property.return_value = None
                    mock_props.return_value.host_can_build.return_value = True
                    result = updater.update_opencore()

                self.assertFalse(result)
                self.assertFalse(updater.opencore_failed)
                self.assertEqual(updater.opencore_error, "")
                self.assertTrue(updater.opencore_ready())
                mock_build.assert_not_called()
                mock_install.assert_not_called()

    def test_update_opencore_proceeds_when_on_disk_version_is_older(self):
        au = importlib.import_module("bridgepatcher.sys_patch.auto_patcher.auto_update")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            c = self._make_constants(root, booted="4.0.0.2018000", running="4.0.0.2021000")
            (c.opencore_release_folder / "EFI" / "OC").mkdir(parents=True)
            updater = au.AutomaticUpdates.__new__(au.AutomaticUpdates)
            updater.constants = c
            updater.opencore_error = ""
            updater.opencore_failed = False
            updater._opencore_already_on_disk = False

            done_thread = mock.MagicMock()
            done_thread.is_alive.return_value = False

            with mock.patch.object(au, "auto_opencore_updates_enabled", return_value=True), \
                 mock.patch.object(au.global_settings, "GlobalEnviromentSettings") as mock_settings, \
                 mock.patch("bridgepatcher.wx_gui.gui_support.CheckProperties") as mock_props, \
                 mock.patch.object(au.reroute_payloads, "ensure_payloads_mounted", return_value=done_thread), \
                 mock.patch.object(updater, "_installed_opencore_version", return_value="4.0.0.2018000"), \
                 mock.patch("bridgepatcher.efi_builder.build.BuildOpenCore") as mock_build, \
                 mock.patch("bridgepatcher.support.install.tui_disk_installation") as mock_install, \
                 mock.patch.object(au.threading, "Thread") as mock_thread:
                mock_settings.return_value.read_property.return_value = None
                mock_props.return_value.host_can_build.return_value = True
                mock_install.return_value.install_opencore.return_value = True
                result = updater.update_opencore()

            self.assertTrue(result)
            mock_build.assert_called_once_with("MacBookPro11,3", c)
            mock_install.return_value.install_opencore.assert_called_once_with("disk0s1")
            mock_thread.return_value.start.assert_called_once()

    def test_start_auto_patch_suppresses_outdated_prompt_when_opencore_already_on_disk(self):
        start_mod = importlib.import_module("bridgepatcher.sys_patch.auto_patcher.start")
        with tempfile.TemporaryDirectory() as tmp:
            c = self._make_constants(Path(tmp), booted="4.0.0.2018000", running="4.0.0.2021000")
            auto_patch = start_mod.StartAutomaticPatching(c)
            auto_patch._opencore_ready = True

            with mock.patch.object(start_mod.global_settings, "GlobalEnviromentSettings") as mock_settings, \
                 mock.patch.object(auto_patch, "_show_confirm_dialog") as mock_dialog:
                mock_settings.return_value.read_property.return_value = None
                self.assertTrue(auto_patch._determine_if_versions_match())

            mock_dialog.assert_not_called()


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
