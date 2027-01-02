import importlib.util
import logging
import sys
import types
import unittest
from pathlib import Path
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parent.parent
OS_DATA_FILE = REPO_ROOT / "bridgepatcher" / "datasets" / "os_data.py"
APPLEDB_FILE = REPO_ROOT / "bridgepatcher" / "sucatalog" / "products_appledb.py"
GUI_DOWNLOAD_FILE = REPO_ROOT / "bridgepatcher" / "wx_gui" / "gui_macos_installer_download.py"


class _FakeWidget:
    def __init__(self, *args, **kwargs) -> None:
        self.shown = False
        self.destroyed = False

    def Centre(self, *_a, **_kw) -> None:
        pass

    def SetFont(self, *_a, **_kw) -> None:
        pass

    def GetPosition(self) -> tuple:
        return (0, 0)

    def GetSize(self) -> tuple:
        return (100, 20)

    def SetSize(self, *_a, **_kw) -> None:
        pass

    def Bind(self, *_a, **_kw) -> None:
        pass

    def Show(self) -> None:
        self.shown = True

    def Hide(self) -> None:
        self.shown = False

    def ShowWindowModal(self) -> None:
        pass

    def Destroy(self) -> None:
        self.destroyed = True


class _FakePulse:
    def __init__(self, *_a, **_kw) -> None:
        self.pulsing = False

    def start_pulse(self) -> None:
        self.pulsing = True

    def stop_pulse(self) -> None:
        self.pulsing = False


def _load_appledb_and_gui_download():
    """Load products_appledb.py and gui_macos_installer_download.py with stubbed wx."""
    fake_wx = types.ModuleType("wx")
    fake_wx.Frame = _FakeWidget
    fake_wx.Dialog = _FakeWidget
    fake_wx.StaticText = _FakeWidget
    fake_wx.Gauge = _FakeWidget
    fake_wx.Bitmap = object
    fake_wx.Event = object
    fake_wx.DEFAULT_FRAME_STYLE = 0
    fake_wx.RESIZE_BORDER = 0
    fake_wx.MAXIMIZE_BOX = 0
    fake_wx.FONTWEIGHT_BOLD = 0
    fake_wx.HORIZONTAL = 0
    fake_wx.EVT_BUTTON = 0
    fake_wx.OK = 0
    fake_wx.ICON_ERROR = 0
    fake_wx.GetApp = lambda: True
    fake_wx.CallAfter = lambda fn, *a, **kw: fn(*a, **kw)
    fake_wx.MessageBox = lambda *_a, **_kw: None

    pkg_name = "_bp_test_id_pkg"
    pkg_mod = types.ModuleType(pkg_name)
    pkg_mod.__path__ = [str(REPO_ROOT / "bridgepatcher")]

    constants_mod = types.ModuleType(f"{pkg_name}.constants")

    class _FakeConstants:
        icons_path = []
        True_Developer_Mode = False

    constants_mod.Constants = _FakeConstants
    pkg_mod.constants = constants_mod

    datasets_mod = types.ModuleType(f"{pkg_name}.datasets")
    datasets_mod.__path__ = [str(REPO_ROOT / "bridgepatcher" / "datasets")]
    os_spec = importlib.util.spec_from_file_location(f"{pkg_name}.datasets.os_data", OS_DATA_FILE)
    os_mod = importlib.util.module_from_spec(os_spec)
    os_spec.loader.exec_module(os_mod)
    datasets_mod.os_data = os_mod
    datasets_mod.smbios_data = types.SimpleNamespace(smbios_dictionary={})
    datasets_mod.cpu_data = types.ModuleType(f"{pkg_name}.datasets.cpu_data")

    support_mod = types.ModuleType(f"{pkg_name}.support")
    support_mod.__path__ = [str(REPO_ROOT / "bridgepatcher" / "support")]
    net_mod = types.ModuleType(f"{pkg_name}.support.network_handler")

    class _FakeNetUtils:
        def __init__(self, url: str = "") -> None:
            self.url = url

        def get(self, *_a, **_kw):
            return None

        def validate_link(self) -> bool:
            return True

    net_mod.SAFARI_USER_AGENT = "TestAgent"
    net_mod.NetworkUtilities = _FakeNetUtils
    support_mod.network_handler = net_mod
    support_mod.image_handler = types.SimpleNamespace(get_bitmap=lambda *_a, **_kw: None)
    support_mod.macos_installer_handler = types.ModuleType(f"{pkg_name}.support.macos_installer_handler")
    support_mod.utilities = types.ModuleType(f"{pkg_name}.support.utilities")

    efi_mod = types.ModuleType(f"{pkg_name}.efi_builder")
    efi_mod.__path__ = [str(REPO_ROOT / "bridgepatcher" / "efi_builder")]
    efi_mod.security = types.SimpleNamespace(is_unsupported_t2_mac=lambda _m: False)

    sucatalog_mod = types.ModuleType(f"{pkg_name}.sucatalog")
    sucatalog_mod.__path__ = [str(REPO_ROOT / "bridgepatcher" / "sucatalog")]
    sucatalog_mod.SeedType = types.SimpleNamespace(DeveloperSeed="DeveloperSeed")

    wx_gui_mod = types.ModuleType(f"{pkg_name}.wx_gui")
    wx_gui_mod.__path__ = [str(REPO_ROOT / "bridgepatcher" / "wx_gui")]
    gui_support_mod = types.ModuleType(f"{pkg_name}.wx_gui.gui_support")
    gui_support_mod.GenerateMenubar = lambda *_a, **_kw: types.SimpleNamespace(generate=lambda: None)
    gui_support_mod.font_factory = lambda *_a, **_kw: None
    gui_support_mod.GaugePulseCallback = _FakePulse
    gui_support_mod.Button = _FakeWidget
    gui_support_mod.Frame = _FakeWidget
    wx_gui_mod.gui_support = gui_support_mod
    wx_gui_mod.gui_main_menu = types.ModuleType(f"{pkg_name}.wx_gui.gui_main_menu")
    wx_gui_mod.gui_download = types.ModuleType(f"{pkg_name}.wx_gui.gui_download")
    wx_gui_mod.gui_macos_installer_flash = types.ModuleType(f"{pkg_name}.wx_gui.gui_macos_installer_flash")

    injected = {
        "wx": fake_wx,
        "bridgepatcher": pkg_mod,
        "bridgepatcher.constants": constants_mod,
        "bridgepatcher.datasets": datasets_mod,
        "bridgepatcher.datasets.os_data": os_mod,
        pkg_name: pkg_mod,
        f"{pkg_name}.constants": constants_mod,
        f"{pkg_name}.datasets": datasets_mod,
        f"{pkg_name}.datasets.os_data": os_mod,
        f"{pkg_name}.datasets.smbios_data": datasets_mod.smbios_data,
        f"{pkg_name}.datasets.cpu_data": datasets_mod.cpu_data,
        f"{pkg_name}.support": support_mod,
        f"{pkg_name}.support.network_handler": net_mod,
        f"{pkg_name}.support.image_handler": support_mod.image_handler,
        f"{pkg_name}.support.macos_installer_handler": support_mod.macos_installer_handler,
        f"{pkg_name}.support.utilities": support_mod.utilities,
        f"{pkg_name}.efi_builder": efi_mod,
        f"{pkg_name}.efi_builder.security": efi_mod.security,
        f"{pkg_name}.sucatalog": sucatalog_mod,
        f"{pkg_name}.wx_gui": wx_gui_mod,
        f"{pkg_name}.wx_gui.gui_support": gui_support_mod,
        f"{pkg_name}.wx_gui.gui_main_menu": wx_gui_mod.gui_main_menu,
        f"{pkg_name}.wx_gui.gui_download": wx_gui_mod.gui_download,
        f"{pkg_name}.wx_gui.gui_macos_installer_flash": wx_gui_mod.gui_macos_installer_flash,
    }

    with mock.patch.dict(sys.modules, injected):
        adb_spec = importlib.util.spec_from_file_location(f"{pkg_name}.sucatalog.products_appledb", APPLEDB_FILE)
        adb_mod = importlib.util.module_from_spec(adb_spec)
        sys.modules[f"{pkg_name}.sucatalog.products_appledb"] = adb_mod
        adb_spec.loader.exec_module(adb_mod)
        sucatalog_mod.AppleDBProducts = adb_mod.AppleDBProducts
        pkg_mod.sucatalog = sucatalog_mod

        gui_spec = importlib.util.spec_from_file_location(
            f"{pkg_name}.wx_gui.gui_macos_installer_download",
            GUI_DOWNLOAD_FILE,
        )
        gui_mod = importlib.util.module_from_spec(gui_spec)
        sys.modules[f"{pkg_name}.wx_gui.gui_macos_installer_download"] = gui_mod
        gui_spec.loader.exec_module(gui_mod)

    return adb_mod, gui_mod, constants_mod.Constants


class _FakeResponse:
    def __init__(self, payload) -> None:
        self._payload = payload

    def json(self):
        return self._payload


class TestAppleDbCatalogFetchHandling(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.adb_mod, cls.gui_mod, cls.consts_cls = _load_appledb_and_gui_download()

    def setUp(self) -> None:
        logging.disable(logging.CRITICAL)

    def tearDown(self) -> None:
        logging.disable(logging.NOTSET)

    def _run_catalog_fetch_with_payload(self, payload) -> list:
        callbacks = []
        spawned = []
        orig_thread = self.gui_mod.threading.Thread

        def _capture_thread(*args, **kwargs):
            t = orig_thread(*args, **kwargs)
            spawned.append(t)
            return t

        with (
            mock.patch.object(
                self.adb_mod.network_handler.NetworkUtilities,
                "get",
                return_value=_FakeResponse(payload),
            ),
            mock.patch.object(self.gui_mod.threading, "Thread", side_effect=_capture_thread),
        ):
            frame = self.gui_mod.macOSInstallerDownloadFrame(None, "Download", self.consts_cls())
            frame._safe_call_after = lambda fn, *_a, **_kw: callbacks.append(fn.__name__)
            frame._generate_catalog_frame()
            self.assertEqual(len(spawned), 1)
            spawned[0].join(timeout=2.0)
            self.assertFalse(spawned[0].is_alive())
        return callbacks

    def test_malformed_null_device_map_calls_on_fetch_failed_once(self) -> None:
        callbacks = self._run_catalog_fetch_with_payload([{"deviceMap": None}])
        self.assertEqual(callbacks, ["_on_fetch_failed"])

    def test_malformed_numeric_version_calls_on_fetch_failed_once(self) -> None:
        callbacks = self._run_catalog_fetch_with_payload(
            [{"deviceMap": ["MacPro7,1"], "build": "25A123", "version": 26}]
        )
        self.assertEqual(callbacks, ["_on_fetch_failed"])

    def test_empty_catalog_calls_on_fetch_failed_once(self) -> None:
        callbacks = self._run_catalog_fetch_with_payload([])
        self.assertEqual(callbacks, ["_on_fetch_failed"])

    def test_latest_products_exception_calls_on_fetch_failed_once(self) -> None:
        class _BrokenLatestCatalog:
            data = [{"ok": True}]
            products = [{"Title": "macOS Tahoe"}]

            @property
            def latest_products(self):
                raise RuntimeError("latest_products parse failure")

        callbacks = []
        spawned = []
        orig_thread = self.gui_mod.threading.Thread

        def _capture_thread(*args, **kwargs):
            t = orig_thread(*args, **kwargs)
            spawned.append(t)
            return t

        with (
            mock.patch.object(self.gui_mod.sucatalog, "AppleDBProducts", return_value=_BrokenLatestCatalog()),
            mock.patch.object(self.gui_mod.threading, "Thread", side_effect=_capture_thread),
        ):
            frame = self.gui_mod.macOSInstallerDownloadFrame(None, "Download", self.consts_cls())
            frame._safe_call_after = lambda fn, *_a, **_kw: callbacks.append(fn.__name__)
            frame._generate_catalog_frame()
            spawned[0].join(timeout=2.0)
            self.assertFalse(spawned[0].is_alive())

        self.assertEqual(callbacks, ["_on_fetch_failed"])

    def test_valid_catalog_calls_on_fetch_success_only(self) -> None:
        valid_payload = [
            {
                "build": "25A354",
                "version": "26.0",
                "released": "2025-09-15",
                "deviceMap": ["MacPro7,1"],
                "sources": [
                    {
                        "type": "installassistant",
                        "deviceMap": ["MacPro7,1"],
                        "size": 15200000000,
                        "links": [
                            {
                                "url": "https://swcdn.apple.com/content/downloads/01/02/InstallAssistant.pkg",
                                "active": True,
                            }
                        ],
                    }
                ],
            }
        ]
        callbacks = self._run_catalog_fetch_with_payload(valid_payload)
        self.assertEqual(callbacks, ["_on_fetch_success"])

    def test_older_and_beta_versions_are_filtered_separately(self) -> None:
        def _firmware(build: str, version: str, **flags) -> dict:
            url = f"https://swcdn.apple.com/content/downloads/{build}/InstallAssistant.pkg"
            source = {"type": "installassistant", "deviceMap": ["MacPro7,1"], "links": [{"url": url, "active": True}]}
            return {"build": build, "version": version, "deviceMap": ["MacPro7,1"], "sources": [source], **flags}

        payload = [
            _firmware("24G80", "15.6"),
            _firmware("24G90", "15.6.1"),
            _firmware("25A100", "26.0 beta", beta=True),
            _firmware("25A354", "26.0"),
            _firmware("25B77", "26.1"),
            _firmware("25C50", "26.2 RC", rc=True),
        ]
        with mock.patch.object(
            self.adb_mod.network_handler.NetworkUtilities, "get", return_value=_FakeResponse(payload)
        ):
            catalog = self.adb_mod.AppleDBProducts(self.consts_cls())

        frame = self.gui_mod.macOSInstallerDownloadFrame(None, "Download", self.consts_cls())
        frame.available_installers = catalog.products
        frame.available_installers_latest = catalog.latest_products

        for show_older, show_betas, expected in (
            (False, False, ["24G90", "25B77"]),
            (True, False, ["24G80", "24G90", "25A354", "25B77"]),
            (False, True, ["24G90", "25A100", "25B77", "25C50"]),
            (True, True, ["24G80", "24G90", "25A100", "25A354", "25B77", "25C50"]),
        ):
            with self.subTest(show_older=show_older, show_betas=show_betas):
                builds = [item["Build"] for item in frame._filter_installers(show_older, show_betas)]
                self.assertEqual(builds, expected)


if __name__ == "__main__":
    unittest.main()
