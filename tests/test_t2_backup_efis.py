import importlib.util
import plistlib
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILDER_FILE = REPO_ROOT / "ci_tooling" / "build_t2_backup_efis.py"


def _load_builder():
    spec = importlib.util.spec_from_file_location("_build_t2_backup_efis_test", BUILDER_FILE)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_build_t2_backup_efis_test"] = mod
    spec.loader.exec_module(mod)
    return mod


class TestT2BackupEfis(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.builder = _load_builder()

    def test_dropped_t2_models_exact_ten_and_excludes_native_and_non_t2(self):
        models = self.builder.dropped_t2_models()
        self.assertEqual(len(models), 10)
        self.assertEqual(tuple(models), self.builder.EXPECTED_DROPPED_T2_MODELS)
        for excluded in ("MacBookPro16,1", "MacPro7,1", "iMac20,1", "iMac19,1", "MacPro6,1"):
            self.assertNotIn(excluded, models)
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    self.builder.build_model_recovery_efi(excluded, Path(tmp), ocvalidate_bin=None)

    def test_builds_representative_profiles_with_ocvalidate(self):
        ocvalidate = self.builder.resolve_ocvalidate(REPO_ROOT / "payloads")
        # Exercise all 4 distinct T2 hardware profiles:
        #   - Macmini8,1: standard T2
        #   - MacBookPro15,4: dropped Wi-Fi T2
        #   - MacBookAir8,1: dropped Wi-Fi + ProvideCurrentCpuInfo
        #   - iMacPro1,1: 5K Dual-DisplayPort diags.efi chainloader
        representative = ("Macmini8,1", "MacBookPro15,4", "MacBookAir8,1", "iMacPro1,1")
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            for model in representative:
                zip_path = self.builder.build_model_recovery_efi(model, out_dir, ocvalidate_bin=ocvalidate)
                self.assertTrue(zip_path.is_file())
                self.assertNotIn(",", zip_path.name)
                prefix = f"BridgePatcher-T2-Recovery-EFI-{self.builder.model_slug(model)}/"
                with zipfile.ZipFile(zip_path) as zf:
                    readme = zf.read(f"{prefix}README.txt").decode("utf-8")
                    self.assertIn("EXISTING macOS Tahoe", readme)
                    self.assertIn("T2 pre-flight gate", readme)
                    cfg = plistlib.loads(zf.read(f"{prefix}EFI/OC/config.plist"))
                    self.assertIs(cfg["NVRAM"]["WriteFlash"], False)
                    self.assertEqual(cfg["Misc"]["Boot"]["LauncherOption"], "Disabled")
                    self.assertIs(cfg["PlatformInfo"]["UpdateSMBIOS"], False)
                    self.assertEqual(cfg["PlatformInfo"]["Generic"]["SystemSerialNumber"], "")
                    self.assertEqual(cfg["Misc"]["Security"]["SecureBootModel"], "Disabled")
                    self.assertEqual(
                        cfg["Kernel"]["Quirks"]["ProvideCurrentCpuInfo"],
                        model == "MacBookAir8,1",
                    )


if __name__ == "__main__":
    unittest.main()
