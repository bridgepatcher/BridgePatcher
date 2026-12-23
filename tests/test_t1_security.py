import importlib.util
import sys
import types
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
OS_DATA_FILE = REPO_ROOT / "bridgepatcher" / "datasets" / "os_data.py"
PATCHSETS_BASE_FILE = REPO_ROOT / "bridgepatcher" / "sys_patch" / "patchsets" / "base.py"
HARDWARE_BASE_FILE = REPO_ROOT / "bridgepatcher" / "sys_patch" / "patchsets" / "hardware" / "base.py"
T1_SECURITY_FILE = REPO_ROOT / "bridgepatcher" / "sys_patch" / "patchsets" / "hardware" / "misc" / "t1_security.py"

EXPECTED_KYBER_COMMANDS = {
    "/usr/bin/defaults write /Library/Preferences/FeatureFlags/Domain/MessageProtection.plist KyberInTheSEPRegisteredKeys -dict Enabled -bool false": True,
    "/usr/bin/defaults write /Library/Preferences/FeatureFlags/Domain/MessageProtection.plist KyberInTheSEPRatchetingKeys -dict Enabled -bool false": True,
}


def _load_t1_security():
    """Load t1_security.py without macOS-only PyObjC or GUI dependencies."""
    pkg = "_bp_test_t1_pkg"
    names = [
        pkg,
        f"{pkg}.constants",
        f"{pkg}.datasets",
        f"{pkg}.datasets.os_data",
        f"{pkg}.datasets.sip_data",
        f"{pkg}.detections",
        f"{pkg}.detections.amfi_detect",
        f"{pkg}.detections.device_probe",
        f"{pkg}.support",
        f"{pkg}.support.utilities",
        f"{pkg}.sys_patch",
        f"{pkg}.sys_patch.patchsets",
        f"{pkg}.sys_patch.patchsets.base",
        f"{pkg}.sys_patch.patchsets.hardware",
        f"{pkg}.sys_patch.patchsets.hardware.base",
        f"{pkg}.sys_patch.patchsets.hardware.misc",
        f"{pkg}.sys_patch.patchsets.hardware.misc.t1_security",
    ]
    for name in names:
        sys.modules.pop(name, None)

    def _pkg_mod(name: str, rel: Path) -> types.ModuleType:
        mod = types.ModuleType(name)
        mod.__path__ = [str(REPO_ROOT / rel)]
        sys.modules[name] = mod
        return mod

    _pkg_mod(pkg, Path("bridgepatcher"))
    _pkg_mod(f"{pkg}.datasets", Path("bridgepatcher/datasets"))
    _pkg_mod(f"{pkg}.detections", Path("bridgepatcher/detections"))
    support_mod = _pkg_mod(f"{pkg}.support", Path("bridgepatcher/support"))
    _pkg_mod(f"{pkg}.sys_patch", Path("bridgepatcher/sys_patch"))
    _pkg_mod(f"{pkg}.sys_patch.patchsets", Path("bridgepatcher/sys_patch/patchsets"))
    _pkg_mod(f"{pkg}.sys_patch.patchsets.hardware", Path("bridgepatcher/sys_patch/patchsets/hardware"))
    _pkg_mod(f"{pkg}.sys_patch.patchsets.hardware.misc", Path("bridgepatcher/sys_patch/patchsets/hardware/misc"))

    constants_mod = types.ModuleType(f"{pkg}.constants")
    constants_mod.Constants = object
    sys.modules[f"{pkg}.constants"] = constants_mod

    sip_mod = types.ModuleType(f"{pkg}.datasets.sip_data")
    sip_mod.system_integrity_protection = types.SimpleNamespace()
    sys.modules[f"{pkg}.datasets.sip_data"] = sip_mod

    amfi_mod = types.ModuleType(f"{pkg}.detections.amfi_detect")
    amfi_mod.AmfiConfigDetectLevel = object
    sys.modules[f"{pkg}.detections.amfi_detect"] = amfi_mod

    probe_mod = types.ModuleType(f"{pkg}.detections.device_probe")
    probe_mod.GPU = object
    sys.modules[f"{pkg}.detections.device_probe"] = probe_mod

    utilities_mod = types.ModuleType(f"{pkg}.support.utilities")
    utilities_mod.t1_tahoe_kexts_loaded = lambda: True
    support_mod.utilities = utilities_mod
    sys.modules[f"{pkg}.support.utilities"] = utilities_mod

    def _exec(mod_name: str, path: Path) -> types.ModuleType:
        spec = importlib.util.spec_from_file_location(mod_name, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        return mod

    os_mod = _exec(f"{pkg}.datasets.os_data", OS_DATA_FILE)
    base_mod = _exec(f"{pkg}.sys_patch.patchsets.base", PATCHSETS_BASE_FILE)
    _exec(f"{pkg}.sys_patch.patchsets.hardware.base", HARDWARE_BASE_FILE)
    t1_mod = _exec(f"{pkg}.sys_patch.patchsets.hardware.misc.t1_security", T1_SECURITY_FILE)
    return os_mod, base_mod, t1_mod, utilities_mod


class TestT1SecurityChip(unittest.TestCase):
    def setUp(self) -> None:
        self.os_mod, self.base_mod, self.t1_mod, self.utilities_mod = _load_t1_security()
        self.os_data = self.os_mod.os_data
        self.PatchType = self.base_mod.PatchType
        self.T1SecurityChip = self.t1_mod.T1SecurityChip

    def _make_constants(self, t1_chip: bool = True):
        return types.SimpleNamespace(computer=types.SimpleNamespace(t1_chip=t1_chip))

    def test_tahoe_t1_kexts_loaded_disables_both_kyber_sep_flags(self) -> None:
        self.utilities_mod.t1_tahoe_kexts_loaded = lambda: True
        patchset = self.T1SecurityChip(self.os_data.tahoe.value, 7, "25G429", self._make_constants())
        t1_patch = patchset.patches()["T1 Security Chip"]
        self.assertEqual(t1_patch[self.PatchType.EXECUTE], EXPECTED_KYBER_COMMANDS)
        self.assertIn(self.PatchType.OVERWRITE_SYSTEM_VOLUME, t1_patch)

    def test_tahoe_native_keystore_disables_both_kyber_sep_flags(self) -> None:
        self.utilities_mod.t1_tahoe_kexts_loaded = lambda: False
        patchset = self.T1SecurityChip(self.os_data.tahoe.value, 7, "25G429", self._make_constants())
        t1_patch = patchset.patches()["T1 Security Chip"]
        self.assertEqual(t1_patch, {self.PatchType.EXECUTE: EXPECTED_KYBER_COMMANDS})

    def test_sequoia_does_not_emit_tahoe_kyber_flags(self) -> None:
        patchset = self.T1SecurityChip(self.os_data.sequoia.value, 5, "24F74", self._make_constants())
        t1_patch = patchset.patches()["T1 Security Chip"]
        self.assertNotIn(self.PatchType.EXECUTE, t1_patch)

    def test_native_os_returns_empty_patches(self) -> None:
        patchset = self.T1SecurityChip(self.os_data.ventura.value, 6, "22G120", self._make_constants())
        self.assertEqual(patchset.patches(), {})


if __name__ == "__main__":
    unittest.main()
