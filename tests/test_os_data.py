import importlib.util
import plistlib
import sys
import tempfile
import types
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
OS_DATA_FILE = REPO_ROOT / "bridgepatcher" / "datasets" / "os_data.py"
INSTALLER_HANDLER_FILE = REPO_ROOT / "bridgepatcher" / "support" / "macos_installer_handler.py"


def _load_os_data_and_installer_handler():
    """Load os_data.py and macos_installer_handler.py without GUI or macOS-only deps."""
    pkg_name = "_bp_test_os_pkg"
    datasets_name = f"{pkg_name}.datasets"
    os_data_name = f"{datasets_name}.os_data"
    support_name = f"{pkg_name}.support"
    volume_name = f"{pkg_name}.volume"
    handler_name = f"{support_name}.macos_installer_handler"

    pkg_mod = types.ModuleType(pkg_name)
    pkg_mod.__path__ = [str(REPO_ROOT / "bridgepatcher")]

    datasets_mod = types.ModuleType(datasets_name)
    datasets_mod.__path__ = [str(REPO_ROOT / "bridgepatcher" / "datasets")]

    support_mod = types.ModuleType(support_name)
    support_mod.__path__ = [str(REPO_ROOT / "bridgepatcher" / "support")]
    support_mod.utilities = types.ModuleType(f"{support_name}.utilities")
    support_mod.subprocess_wrapper = types.ModuleType(f"{support_name}.subprocess_wrapper")

    volume_mod = types.ModuleType(volume_name)
    volume_mod.can_copy_on_write = lambda *_a, **_kw: False
    volume_mod.generate_copy_arguments = lambda *_a, **_kw: []

    sys.modules[pkg_name] = pkg_mod
    sys.modules[datasets_name] = datasets_mod
    sys.modules[support_name] = support_mod
    sys.modules[f"{support_name}.utilities"] = support_mod.utilities
    sys.modules[f"{support_name}.subprocess_wrapper"] = support_mod.subprocess_wrapper
    sys.modules[volume_name] = volume_mod

    os_spec = importlib.util.spec_from_file_location(os_data_name, OS_DATA_FILE)
    os_mod = importlib.util.module_from_spec(os_spec)
    sys.modules[os_data_name] = os_mod
    os_spec.loader.exec_module(os_mod)
    datasets_mod.os_data = os_mod

    ih_spec = importlib.util.spec_from_file_location(handler_name, INSTALLER_HANDLER_FILE)
    ih_mod = importlib.util.module_from_spec(ih_spec)
    sys.modules[handler_name] = ih_mod
    ih_spec.loader.exec_module(ih_mod)

    return os_mod, ih_mod


class TestOsConversion(unittest.TestCase):
    def setUp(self) -> None:
        self.os_mod, self.ih_mod = _load_os_data_and_installer_handler()
        self.conv = self.os_mod.os_conversion

    def test_os_to_kernel_legacy_and_modern(self) -> None:
        self.assertEqual(self.conv.os_to_kernel("10.4"), 8)
        self.assertEqual(self.conv.os_to_kernel("10.13.6"), 17)
        self.assertEqual(self.conv.os_to_kernel("10.15"), 19)
        self.assertEqual(self.conv.os_to_kernel("10.15.7"), 19)
        self.assertEqual(self.conv.os_to_kernel("11"), 20)
        self.assertEqual(self.conv.os_to_kernel("11.7.10"), 20)
        self.assertEqual(self.conv.os_to_kernel("15"), 24)
        self.assertEqual(self.conv.os_to_kernel("15.7.1"), 24)
        self.assertEqual(self.conv.os_to_kernel("26"), 25)
        self.assertEqual(self.conv.os_to_kernel("26.0"), 25)
        self.assertEqual(self.conv.os_to_kernel("26.7.5"), 25)
        self.assertEqual(self.conv.os_to_kernel("27.0"), 26)
        self.assertEqual(self.conv.os_to_kernel("28.1"), 27)

    def test_kernel_to_os_legacy_and_modern(self) -> None:
        self.assertEqual(self.conv.kernel_to_os(8), "10.4")
        self.assertEqual(self.conv.kernel_to_os(17), "10.13")
        self.assertEqual(self.conv.kernel_to_os(19), "10.15")
        self.assertEqual(self.conv.kernel_to_os(20), "11")
        self.assertEqual(self.conv.kernel_to_os(24), "15")
        self.assertEqual(self.conv.kernel_to_os(25), "26")
        self.assertEqual(self.conv.kernel_to_os(26), "27")
        self.assertEqual(self.conv.kernel_to_os(27), "28")

    def test_marketing_name_fallback_for_future_darwin(self) -> None:
        self.assertEqual(self.conv.convert_kernel_to_marketing_name(25), "Tahoe")
        self.assertEqual(self.conv.convert_kernel_to_marketing_name(26), "Golden Gate")
        self.assertEqual(self.conv.convert_kernel_to_marketing_name(27), "28")

    def test_local_installer_catalog_tahoe_minimum_host_and_gm_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / "Install macOS Tahoe.app"
            (app_dir / "Contents" / "Resources").mkdir(parents=True)
            (app_dir / "Contents" / "Resources" / "createinstallmedia").write_text("", encoding="utf-8")
            with (app_dir / "Contents" / "Info.plist").open("wb") as fp:
                plistlib.dump(
                    {
                        "CFBundleDisplayName": "Install macOS Tahoe",
                        "LSMinimumSystemVersion": "26.0",
                        "DTSDKBuild": "25A123",
                        "DTPlatformVersion": "GM",
                    },
                    fp,
                )

            orig_search = self.ih_mod.APPLICATION_SEARCH_PATH
            try:
                self.ih_mod.APPLICATION_SEARCH_PATH = tmp
                apps = self.ih_mod.LocalInstallerCatalog().available_apps
            finally:
                self.ih_mod.APPLICATION_SEARCH_PATH = orig_search

            self.assertEqual(len(apps), 1)
            entry = next(iter(apps.values()))
            self.assertEqual(entry["Minimum Host OS"], 25)
            self.assertEqual(entry["Version"], "26")
            self.assertEqual(entry["OS"], 25)


if __name__ == "__main__":
    unittest.main()
