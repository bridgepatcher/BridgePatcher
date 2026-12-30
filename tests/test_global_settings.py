"""Unit tests for bridgepatcher.support.global_settings: legacy files stay untouched."""

from __future__ import annotations

import ast
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bridgepatcher.support import global_settings


class TestLegacyFiles(unittest.TestCase):
    """Dortania's app uses the legacy files too, so they may only be read"""

    def setUp(self) -> None:
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        folder = Path(temp_dir.name)
        self.settings_plist  = folder / "settings.plist"
        self.legacy_settings = folder / "legacy-settings.plist"
        self.legacy_defaults = folder / "legacy-defaults.plist"
        self.marker          = folder / "marker"
        self.legacy_marker   = folder / "legacy-marker"
        for patcher in (
            mock.patch.multiple(
                global_settings,
                SETTINGS_FOLDER=str(folder),
                SETTINGS_PLIST_PATH=str(self.settings_plist),
                LEGACY_SETTINGS_PLIST_PATH=str(self.legacy_settings),
                LEGACY_DEFAULTS_PATH=str(self.legacy_defaults),
                DEVELOPER_MARKER_PATH=str(self.marker),
                LEGACY_DEVELOPER_MARKER_PATH=str(self.legacy_marker),
            ),
            mock.patch("os.geteuid", return_value=501),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_legacy_settings_are_imported_but_never_changed(self) -> None:
        self.legacy_defaults.write_bytes(plistlib.dumps({"GUI:a": "old", "GUI:b": 1}))
        self.legacy_settings.write_bytes(plistlib.dumps({"GUI:a": "new"}))
        before = self.legacy_defaults.read_bytes(), self.legacy_settings.read_bytes()

        settings = global_settings.GlobalEnviromentSettings()
        self.assertEqual(settings.read_property("GUI:a"), "new")
        self.assertEqual(settings.read_property("GUI:b"), 1)

        self.assertTrue(settings.write_property("GUI:a", "changed"))
        self.assertTrue(settings.delete_property("GUI:b"))
        # Every access creates a new instance, which must not import them again
        settings = global_settings.GlobalEnviromentSettings()
        self.assertEqual(settings.read_property("GUI:a"), "changed")
        self.assertIsNone(settings.read_property("GUI:b"))
        self.assertEqual((self.legacy_defaults.read_bytes(), self.legacy_settings.read_bytes()), before)

    def test_new_settings_without_legacy_install(self) -> None:
        settings = global_settings.GlobalEnviromentSettings()
        self.assertTrue(settings.write_property("GUI:a", True))
        self.assertIs(settings.read_property("GUI:a"), True)
        self.assertFalse(self.legacy_settings.exists())

    def test_developer_marker_is_migrated_once(self) -> None:
        self.legacy_marker.touch()
        global_settings.migrate_legacy_developer_marker()
        self.assertTrue(global_settings.developer_marker().exists())

        global_settings.developer_marker().unlink()
        global_settings.migrate_legacy_developer_marker()
        self.assertFalse(global_settings.developer_marker().exists())
        self.assertTrue(self.legacy_marker.exists())

    def test_developer_marker_enabled_later_in_dortanias_app_is_ignored(self) -> None:
        global_settings.migrate_legacy_developer_marker()
        self.legacy_marker.touch()
        global_settings.migrate_legacy_developer_marker()
        self.assertFalse(self.marker.exists())

    def test_root_leaves_the_migration_to_the_user(self) -> None:
        self.legacy_marker.touch()
        settings = global_settings.GlobalEnviromentSettings()
        with mock.patch("os.geteuid", return_value=0):
            global_settings.migrate_legacy_developer_marker()
        self.assertFalse(self.marker.exists())
        self.assertIsNone(settings.read_property(global_settings.DEVELOPER_MARKER_MIGRATED_KEY))

    def test_legacy_migration_skips_feature_unlock_keys(self) -> None:
        self.legacy_defaults.write_bytes(plistlib.dumps({
            "GUI:fu_status": True,
            "GUI:fu_arguments": " -disable_sidecar_mac",
            "GUI:keep_me": "ok",
        }))
        self.legacy_settings.write_bytes(plistlib.dumps({
            "GUI:fu_status": True,
            "GUI:other": 42,
        }))
        before = self.legacy_defaults.read_bytes(), self.legacy_settings.read_bytes()

        settings = global_settings.GlobalEnviromentSettings()
        self.assertIsNone(settings.read_property("GUI:fu_status"))
        self.assertIsNone(settings.read_property("GUI:fu_arguments"))
        self.assertEqual(settings.read_property("GUI:keep_me"), "ok")
        self.assertEqual(settings.read_property("GUI:other"), 42)
        self.assertEqual((self.legacy_defaults.read_bytes(), self.legacy_settings.read_bytes()), before)

        # Explicit choices made inside BridgePatcher itself still persist
        self.assertTrue(settings.write_property("GUI:fu_status", True))
        self.assertTrue(settings.write_property("GUI:fu_arguments", " -disable_sidecar_mac"))
        reloaded = global_settings.GlobalEnviromentSettings()
        self.assertIs(reloaded.read_property("GUI:fu_status"), True)
        self.assertEqual(reloaded.read_property("GUI:fu_arguments"), " -disable_sidecar_mac")

    def test_legacy_migration_only_skipped_keys_still_creates_valid_plist(self) -> None:
        self.legacy_settings.write_bytes(plistlib.dumps({"GUI:fu_status": True}))

        settings = global_settings.GlobalEnviromentSettings()
        self.assertIsNone(settings.read_property("GUI:fu_status"))
        self.assertTrue(self.settings_plist.exists())

    def test_gui_feature_unlock_default_and_warning_copy(self) -> None:
        gui_path = Path(__file__).resolve().parents[1] / "bridgepatcher" / "wx_gui" / "gui_oc_settings.py"
        tree = ast.parse(gui_path.read_text(encoding="utf-8"), filename=str(gui_path))
        fu_dict = None
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if isinstance(k, ast.Constant) and k.value == "FeatureUnlock" and isinstance(v, ast.Dict):
                        fu_dict = v
                        break
        self.assertIsNotNone(fu_dict)
        entries = {
            k.value: v
            for k, v in zip(fu_dict.keys, fu_dict.values)
            if isinstance(k, ast.Constant)
        }
        self.assertIsInstance(entries["value"], ast.Constant)
        self.assertEqual(entries["value"].value, "Disabled")
        self.assertIsInstance(entries["description"], ast.List)
        desc = " ".join(elt.value for elt in entries["description"].elts if isinstance(elt, ast.Constant))
        self.assertIn("Control Center", desc)
        self.assertIn("menu bar", desc.lower())
        self.assertIn("off by default", desc.lower())


if __name__ == "__main__":
    unittest.main()
