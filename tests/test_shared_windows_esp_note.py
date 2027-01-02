import importlib.util
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL_FILE = REPO_ROOT / "bridgepatcher" / "support" / "install.py"
GUI_INSTALL_FILE = REPO_ROOT / "bridgepatcher" / "wx_gui" / "gui_install_oc.py"
README_FILE = REPO_ROOT / "README.md"


def _load_install_and_gui_modules():
    pkg = "_shared_windows_esp_test_pkg"
    for key in list(sys.modules):
        if key == pkg or key.startswith(f"{pkg}."):
            del sys.modules[key]

    def _pkg_mod(name: str, rel: str) -> types.ModuleType:
        mod = types.ModuleType(name)
        mod.__path__ = [str(REPO_ROOT / rel)]
        sys.modules[name] = mod
        return mod

    _pkg_mod(pkg, "bridgepatcher")
    support_mod = _pkg_mod(f"{pkg}.support", "bridgepatcher/support")
    datasets_mod = _pkg_mod(f"{pkg}.datasets", "bridgepatcher/datasets")
    wx_gui_mod = _pkg_mod(f"{pkg}.wx_gui", "bridgepatcher/wx_gui")

    constants_mod = types.ModuleType(f"{pkg}.constants")
    constants_mod.Constants = object
    sys.modules[f"{pkg}.constants"] = constants_mod

    utilities_mod = types.ModuleType(f"{pkg}.support.utilities")
    sys.modules[f"{pkg}.support.utilities"] = utilities_mod
    support_mod.utilities = utilities_mod

    sw_mod = types.ModuleType(f"{pkg}.support.subprocess_wrapper")
    sw_mod.run_as_root = mock.MagicMock()
    sw_mod.run_as_root_and_verify = mock.MagicMock()
    sw_mod.log = mock.MagicMock()
    sys.modules[f"{pkg}.support.subprocess_wrapper"] = sw_mod
    support_mod.subprocess_wrapper = sw_mod

    lock_mod = types.ModuleType(f"{pkg}.support.system_lock")
    sys.modules[f"{pkg}.support.system_lock"] = lock_mod
    support_mod.system_lock = lock_mod

    model_array_mod = types.ModuleType(f"{pkg}.datasets.model_array")
    model_array_mod.T2Macs = []
    sys.modules[f"{pkg}.datasets.model_array"] = model_array_mod
    datasets_mod.model_array = model_array_mod

    os_data_mod = types.ModuleType(f"{pkg}.datasets.os_data")
    sys.modules[f"{pkg}.datasets.os_data"] = os_data_mod
    datasets_mod.os_data = os_data_mod

    install_spec = importlib.util.spec_from_file_location(f"{pkg}.support.install", INSTALL_FILE)
    install_mod = importlib.util.module_from_spec(install_spec)
    sys.modules[f"{pkg}.support.install"] = install_mod
    install_spec.loader.exec_module(install_mod)
    support_mod.install = install_mod

    for name in ("gui_main_menu", "gui_support", "gui_sys_patch_display", "gui_t2_wifi"):
        stub = types.ModuleType(f"{pkg}.wx_gui.{name}")
        stub.GaugePulseCallback = object
        stub.Frame = type("Frame", (), {})
        sys.modules[f"{pkg}.wx_gui.{name}"] = stub
        setattr(wx_gui_mod, name, stub)

    injected_wx = False
    if "wx" not in sys.modules:
        fake_wx = types.ModuleType("wx")
        fake_wx.Frame = type("Frame", (), {})
        fake_wx.Dialog = type("Dialog", (), {})
        sys.modules["wx"] = fake_wx
        injected_wx = True

    try:
        gui_spec = importlib.util.spec_from_file_location(f"{pkg}.wx_gui.gui_install_oc", GUI_INSTALL_FILE)
        gui_mod = importlib.util.module_from_spec(gui_spec)
        sys.modules[f"{pkg}.wx_gui.gui_install_oc"] = gui_mod
        gui_spec.loader.exec_module(gui_mod)
    finally:
        if injected_wx:
            sys.modules.pop("wx", None)

    return install_mod, gui_mod, sw_mod


class TestSharedWindowsEspNote(unittest.TestCase):
    def setUp(self):
        self.install_mod, self.gui_mod, self.sw_mod = _load_install_and_gui_modules()

    def test_detects_windows_boot_manager_case_insensitively(self):
        for rel in (
            Path("EFI/Microsoft/Boot/bootmgfw.efi"),
            Path("efi/MICROSOFT/BOOT/BOOTMGFW.EFI"),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"MZ")
                self.assertTrue(self.install_mod._esp_has_windows_boot_manager(Path(tmp)))

    def test_returns_false_when_windows_boot_manager_absent_or_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Only OpenCore on the ESP
            (root / "EFI" / "OC").mkdir(parents=True)
            self.assertFalse(self.install_mod._esp_has_windows_boot_manager(root))

            # Empty EFI/Microsoft/Boot without bootmgfw.efi
            (root / "EFI" / "Microsoft" / "Boot").mkdir(parents=True)
            self.assertFalse(self.install_mod._esp_has_windows_boot_manager(root))

            # bootmgfw.efi as a directory instead of a file must not match
            (root / "EFI" / "Microsoft" / "Boot" / "bootmgfw.efi").mkdir()
            self.assertFalse(self.install_mod._esp_has_windows_boot_manager(root))

        self.assertFalse(self.install_mod._esp_has_windows_boot_manager(Path("/nonexistent-bridgepatcher-esp")))

    def test_root_listing_fallback_when_iterdir_raises_permission_error(self):
        listings = {
            "/fake/esp": b"EFI/\nSystem/\n",
            "/fake/esp/EFI": b"BOOT/\nMicrosoft/\nOC/\n",
            "/fake/esp/EFI/Microsoft": b"Boot/\n",
            "/fake/esp/EFI/Microsoft/Boot": b"BCD\nbootmgfw.efi\n",
        }

        def fake_run_as_root(cmd, **kwargs):
            target = cmd[-1]
            if target in listings:
                return subprocess.CompletedProcess(cmd, 0, stdout=listings[target], stderr=b"")
            return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"not found")

        self.sw_mod.run_as_root.side_effect = fake_run_as_root
        with mock.patch.object(Path, "iterdir", side_effect=PermissionError("Operation not permitted")):
            self.assertTrue(self.install_mod._esp_has_windows_boot_manager(Path("/fake/esp")))

            listings["/fake/esp/EFI/Microsoft/Boot"] = b"BCD\n"
            self.assertFalse(self.install_mod._esp_has_windows_boot_manager(Path("/fake/esp")))

    def test_format_install_complete_message(self):
        fmt = self.gui_mod.InstallOCFrame._format_install_complete_message
        base = "OpenCore has finished installing to disk.\n\nYou will need to restart."
        prompt = "Would you like to restart?"

        self.assertEqual(fmt(base, False, prompt), f"{base}\n\n{prompt}")
        self.assertEqual(fmt(base, False), base)

        with_note = fmt(base, True, prompt)
        self.assertEqual(with_note, f"{base}\n\n{self.install_mod.WINDOWS_SHARED_ESP_NOTE}\n\n{prompt}")
        self.assertIn("Windows", with_note)
        self.assertIn("separate FAT32 partition", with_note)

        without_prompt = fmt(base, True)
        self.assertEqual(without_prompt, f"{base}\n\n{self.install_mod.WINDOWS_SHARED_ESP_NOTE}")

    def test_readme_documents_windows_shared_esp_label(self):
        readme = README_FILE.read_text(encoding="utf-8")
        self.assertIn("EFI/Microsoft/Boot/bootmgfw.efi", readme)
        self.assertIn("separate FAT32 partition", readme)


if __name__ == "__main__":
    unittest.main()
