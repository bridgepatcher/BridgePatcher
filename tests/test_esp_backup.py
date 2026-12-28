import importlib.util
import os
import plistlib
import sys
import tempfile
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
        fake_wx.Event = type("Event", (), {})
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


def _populate_esp(
    mount_path: Path,
    *,
    model: str = "MacBookPro15,1",
    version: str = "4.0.0.2024000",
    launcher_option: str = "Full",
    write_flash: bool = True,
) -> None:
    (mount_path / "EFI" / "OC" / "Kexts").mkdir(parents=True)
    (mount_path / "System" / "Library" / "CoreServices").mkdir(parents=True)
    cfg = {
        "#Revision": {"Original-Model": model, "Build-Version": f"{version} - 2026-12-27"},
        "Misc": {"Boot": {"LauncherOption": launcher_option}},
        "NVRAM": {
            "WriteFlash": write_flash,
            "Add": {
                "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102": {
                    "BridgePatcher-Model": model,
                    "BridgePatcher-Version": version,
                }
            },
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
                self.assertIn("EFI/OC/config.original.plist", names)
                self.assertIn("EFI/OC/OpenCore.efi", names)
                self.assertIn("System/Library/CoreServices/boot.efi", names)
                self.assertIn("boot.efi", names)
                self.assertIn("BridgeVersion.bin", names)
                self.assertNotIn("EFI/OC/evil-link", names)
                self.assertNotIn("EFI/Microsoft/Boot/bootmgfw.efi", names)
                info = zf.read("BACKUP-INFO.txt").decode("utf-8")
                self.assertIn("MacBookPro15.1", info)
                self.assertIn("4.0.0.2024000", info)
                self.assertIn("LauncherOption = Disabled", info)
                self.assertIn("NVRAM -> Delete", info)

                usb_cfg = plistlib.loads(zf.read("EFI/OC/config.plist"))
                self.assertEqual(usb_cfg["Misc"]["Boot"]["LauncherOption"], "Disabled")
                self.assertIs(usb_cfg["NVRAM"]["WriteFlash"], False)

                orig_cfg = plistlib.loads(zf.read("EFI/OC/config.original.plist"))
                self.assertEqual(orig_cfg["Misc"]["Boot"]["LauncherOption"], "Full")
                self.assertIs(orig_cfg["NVRAM"]["WriteFlash"], True)
                self.assertEqual(zf.read("EFI/OC/config.original.plist"), (esp / "EFI" / "OC" / "config.plist").read_bytes())

    def test_unparseable_config_archived_verbatim_with_manual_usb_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            esp = root / "esp"
            backup_dir = root / "backups"
            backup_dir.mkdir()
            _populate_esp(esp)
            corrupt = b"<plist><not-valid-xml"
            (esp / "EFI" / "OC" / "config.plist").write_bytes(corrupt)

            installer = self.install_mod.tui_disk_installation(_make_constants())
            with mock.patch.object(installer, "_resolve_efi_backup_directory", return_value=backup_dir):
                backup_path = installer._backup_existing_esp(esp, "disk0s1")

            self.assertIsNotNone(backup_path)
            with zipfile.ZipFile(backup_path) as zf:
                names = set(zf.namelist())
                self.assertIn("EFI/OC/config.plist", names)
                self.assertNotIn("EFI/OC/config.original.plist", names)
                self.assertEqual(zf.read("EFI/OC/config.plist"), corrupt)
                info = zf.read("BACKUP-INFO.txt").decode("utf-8")
                self.assertIn("Manual adjustment required before booting from USB", info)

    def test_re_backing_up_esp_with_existing_config_original_avoids_duplicate_zip_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            esp = root / "esp"
            backup_dir = root / "backups"
            backup_dir.mkdir()
            _populate_esp(esp, launcher_option="Full", write_flash=True)
            (esp / "EFI" / "OC" / "config.original.plist").write_bytes(b"stale-original")

            installer = self.install_mod.tui_disk_installation(_make_constants())
            with mock.patch.object(installer, "_resolve_efi_backup_directory", return_value=backup_dir):
                backup_path = installer._backup_existing_esp(esp, "disk0s1")

            self.assertIsNotNone(backup_path)
            with zipfile.ZipFile(backup_path) as zf:
                namelist = zf.namelist()
                self.assertEqual(len(namelist), len(set(namelist)))
                self.assertEqual(zf.read("EFI/OC/config.original.plist"), (esp / "EFI" / "OC" / "config.plist").read_bytes())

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

    def test_pruning_preserves_older_working_version_across_repeated_broken_reinstalls_and_other_disks(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup_dir = Path(tmp)
            # Older working beta 21 on disk0s1
            working = backup_dir / "EFI-Backup_disk0s1_MacBookPro15.1_v4.0.0.2021000_2026-12-25_10-00-00.zip"
            working.write_bytes(b"PK")
            os.utime(working, (1700000000, 1700000000))

            # 6 repeated reinstalls of broken beta 23 on disk0s1
            broken = []
            for idx in range(6):
                p = backup_dir / f"EFI-Backup_disk0s1_MacBookPro15.1_v4.0.0.2023000_2026-12-27_10-00-0{idx}.zip"
                p.write_bytes(b"PK")
                mtime = 1700001000 + idx * 10
                os.utime(p, (mtime, mtime))
                broken.append(p)

            # Separate USB disk backups should not evict internal disk0s1 backups
            usb_backups = []
            for idx in range(4):
                p = backup_dir / f"EFI-Backup_disk4s1_MacBookPro15.1_v4.0.0.2024000_2026-12-27_11-00-0{idx}.zip"
                p.write_bytes(b"PK")
                mtime = 1700002000 + idx * 10
                os.utime(p, (mtime, mtime))
                usb_backups.append(p)

            self.install_mod._prune_old_efi_backups(backup_dir, keep=5, max_total=15)
            disk0_remaining = sorted(p.name for p in backup_dir.glob("EFI-Backup_disk0s1_*.zip"))
            disk4_remaining = sorted(p.name for p in backup_dir.glob("EFI-Backup_disk4s1_*.zip"))

            self.assertEqual(len(disk0_remaining), 5)
            self.assertIn(working.name, disk0_remaining)
            self.assertNotIn(broken[0].name, disk0_remaining)
            self.assertNotIn(broken[1].name, disk0_remaining)
            self.assertIn(broken[-1].name, disk0_remaining)
            self.assertEqual(len(disk4_remaining), 4)

    def test_pruning_enforces_max_total_across_multiple_disks(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup_dir = Path(tmp)
            for disk_idx in range(4):
                for copy_idx in range(3):
                    p = backup_dir / f"EFI-Backup_disk{disk_idx}s1_Macmini8.1_v4.0.0.2024000_2026-12-27_10-0{disk_idx}-0{copy_idx}.zip"
                    p.write_bytes(b"PK")
                    mtime = 1700000000 + disk_idx * 100 + copy_idx * 10
                    os.utime(p, (mtime, mtime))

            self.install_mod._prune_old_efi_backups(backup_dir, keep=5, max_total=6)
            remaining = sorted(p.name for p in backup_dir.glob("EFI-Backup_*.zip"))
            self.assertEqual(len(remaining), 6)
            # Every disk keeps at least its newest representative before duplicates fill the remaining 2 slots.
            for disk_idx in range(4):
                self.assertTrue(any(name.startswith(f"EFI-Backup_disk{disk_idx}s1_") for name in remaining))

    def test_aborts_backup_when_subdirectory_is_unreadable(self):
        if os.geteuid() == 0:
            self.skipTest("root bypasses chmod 0o000 directory permissions")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            esp = root / "esp"
            backup_dir = root / "backups"
            backup_dir.mkdir()
            _populate_esp(esp)
            locked_dir = esp / "EFI" / "OC" / "Kexts" / "Unreadable.kext"
            locked_dir.mkdir()
            (locked_dir / "Info.plist").write_bytes(b"plist")
            locked_dir.chmod(0o000)
            try:
                installer = self.install_mod.tui_disk_installation(_make_constants())
                with mock.patch.object(installer, "_resolve_efi_backup_directory", return_value=backup_dir):
                    result = installer._backup_existing_esp(esp, "disk0s1")
                self.assertIsNone(result)
                self.assertEqual(list(backup_dir.iterdir()), [])
            finally:
                locked_dir.chmod(0o700)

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
