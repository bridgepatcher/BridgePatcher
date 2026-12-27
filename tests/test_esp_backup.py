import importlib.util
import os
import plistlib
import sys
import tempfile
import time
import types
import unittest
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL_FILE = REPO_ROOT / "bridgepatcher" / "support" / "install.py"
GUI_INSTALL_FILE = REPO_ROOT / "bridgepatcher" / "wx_gui" / "gui_install_oc.py"


def _load_modules():
    pkg = "_esp_backup_test_pkg"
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
    constants_mod.APP_NAME = "BridgePatcher"
    constants_mod.NVRAM_GUID = "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102"
    constants_mod.NVRAM_PREFIX = "BridgePatcher-"
    constants_mod.LEGACY_NVRAM_PREFIX = "OCLP-"  # branding: legacy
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

    return install_mod, gui_mod


def _make_constants(recovery: bool = False):
    return types.SimpleNamespace(recovery_status=recovery)


def _populate_esp(mount_path: Path, *, model: str = "MacBookPro15,1", version: str = "4.0.0.2024000") -> None:
    (mount_path / "EFI" / "OC" / "Kexts").mkdir(parents=True)
    (mount_path / "System" / "Library" / "CoreServices").mkdir(parents=True)
    cfg = {
        "#Revision": {"Original-Model": model, "Build-Version": f"{version} - 2026-12-27"},
        "NVRAM": {
            "Add": {
                "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102": {
                    "BridgePatcher-Model": model,
                    "BridgePatcher-Version": version,
                }
            }
        },
    }
    (mount_path / "EFI" / "OC" / "config.plist").write_bytes(plistlib.dumps(cfg))
    (mount_path / "EFI" / "OC" / "OpenCore.efi").write_bytes(b"OC")
    (mount_path / "EFI" / "OC" / "BridgeVersion.bin").write_bytes(b"\x01" * 32)
    (mount_path / "System" / "Library" / "CoreServices" / "boot.efi").write_bytes(b"BOOT")
    (mount_path / "boot.efi").write_bytes(b"DIAGS")
    (mount_path / "BridgeVersion.bin").write_bytes(b"\x02" * 32)
    # Unrelated boot loader folder must not be archived into OpenCore backup.
    (mount_path / "EFI" / "Microsoft" / "Boot").mkdir(parents=True)
    (mount_path / "EFI" / "Microsoft" / "Boot" / "bootmgfw.efi").write_bytes(b"WIN")


class TestAutomaticEspBackup(unittest.TestCase):
    def setUp(self):
        self.install_mod, self.gui_mod = _load_modules()

    def test_backs_up_existing_opencore_esp_with_metadata_and_skips_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            esp = root / "esp"
            backup_dir = root / "backups"
            backup_dir.mkdir()
            secret = root / "secret.txt"
            secret.write_text("do-not-copy", encoding="utf-8")

            _populate_esp(esp, model="MacBookPro15,1", version="4.0.0.2024000")
            (esp / "EFI" / "OC" / "evil-link").symlink_to(secret)

            installer = self.install_mod.tui_disk_installation(_make_constants())
            with mock.patch.object(installer, "_resolve_efi_backup_directory", return_value=backup_dir):
                backup_path = installer._backup_existing_esp(esp, "disk0s1")

            self.assertIsNotNone(backup_path)
            self.assertTrue(backup_path.is_file())
            self.assertIn("disk0s1_MacBookPro15.1_v4.0.0.2024000_", backup_path.name)
            self.assertEqual(backup_path.stat().st_mode & 0o777, 0o600)

            with zipfile.ZipFile(backup_path) as zf:
                names = set(zf.namelist())
                self.assertIn("BACKUP-INFO.txt", names)
                self.assertIn("EFI/OC/config.plist", names)
                self.assertIn("EFI/OC/OpenCore.efi", names)
                self.assertIn("System/Library/CoreServices/boot.efi", names)
                self.assertIn("boot.efi", names)
                self.assertIn("BridgeVersion.bin", names)
                self.assertNotIn("EFI/OC/evil-link", names)
                self.assertNotIn("EFI/Microsoft/Boot/bootmgfw.efi", names)
                info = zf.read("BACKUP-INFO.txt").decode("utf-8")
                self.assertIn("MacBookPro15.1", info)
                self.assertIn("4.0.0.2024000", info)

    def test_returns_none_when_no_existing_oc_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            esp = root / "empty_esp"
            (esp / "EFI" / "APPLE").mkdir(parents=True)
            backup_dir = root / "backups"
            backup_dir.mkdir()

            installer = self.install_mod.tui_disk_installation(_make_constants())
            with mock.patch.object(installer, "_resolve_efi_backup_directory", return_value=backup_dir):
                self.assertIsNone(installer._backup_existing_esp(esp, "disk0s1"))
            self.assertEqual(list(backup_dir.iterdir()), [])

    def test_prunes_old_backups_keeping_newest_five(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup_dir = Path(tmp)
            created = []
            for idx in range(7):
                p = backup_dir / f"EFI-Backup_disk0s1_Macmini8.1_v4.0.0_{idx:02d}.zip"
                p.write_bytes(b"PK")
                mtime = 1700000000 + idx * 10
                os.utime(p, (mtime, mtime))
                created.append(p)
            unrelated = backup_dir / "keep-me.txt"
            unrelated.write_text("stay", encoding="utf-8")

            self.install_mod._prune_old_efi_backups(backup_dir, keep=5)
            remaining = sorted(p.name for p in backup_dir.glob("EFI-Backup_*.zip"))
            self.assertEqual(len(remaining), 5)
            self.assertNotIn(created[0].name, remaining)
            self.assertNotIn(created[1].name, remaining)
            self.assertIn(created[-1].name, remaining)
            self.assertTrue(unrelated.exists())

    def test_skips_backup_when_size_exceeds_safety_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            esp = root / "esp"
            backup_dir = root / "backups"
            backup_dir.mkdir()
            _populate_esp(esp)
            (esp / "EFI" / "OC" / "huge.bin").write_bytes(b"x" * 2048)

            installer = self.install_mod.tui_disk_installation(_make_constants())
            with (
                mock.patch.object(installer, "_resolve_efi_backup_directory", return_value=backup_dir),
                mock.patch.object(self.install_mod, "EFI_BACKUP_MAX_BYTES", 1024),
            ):
                self.assertIsNone(installer._backup_existing_esp(esp, "disk0s1"))
            self.assertEqual(list(backup_dir.iterdir()), [])

    def test_skips_in_recovery_or_when_backup_dir_has_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            app_support = fake_home / "Library" / "Application Support"
            app_support.mkdir(parents=True)
            (app_support / "albert-mueller").symlink_to(fake_home)

            installer_rec = self.install_mod.tui_disk_installation(_make_constants(recovery=True))
            self.assertIsNone(installer_rec._resolve_efi_backup_directory())

            installer = self.install_mod.tui_disk_installation(_make_constants(recovery=False))
            with (
                mock.patch.object(os, "geteuid", return_value=501),
                mock.patch.dict(os.environ, {"HOME": str(fake_home)}),
            ):
                self.assertIsNone(installer._resolve_efi_backup_directory())

    def test_gui_install_complete_message_includes_backup_path(self):
        fmt = self.gui_mod.InstallOCFrame._format_install_complete_message
        base = "OpenCore has finished installing to disk."
        backup = Path.home() / "Library" / "Application Support" / "albert-mueller" / "BridgePatcher" / "EFI-Backups" / "EFI-Backup_test.zip"
        msg = fmt(base, False, "Would you like to restart?", backup_path=backup)
        self.assertIn("~/Library/Application Support/albert-mueller/BridgePatcher/EFI-Backups/EFI-Backup_test.zip", msg)
        self.assertIn("Would you like to restart?", msg)


if __name__ == "__main__":
    unittest.main()
