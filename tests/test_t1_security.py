import importlib.util
import sys
import types
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
OS_DATA_FILE = REPO_ROOT / "bridgepatcher" / "datasets" / "os_data.py"
PATCHSETS_BASE_FILE = REPO_ROOT / "bridgepatcher" / "sys_patch" / "patchsets" / "base.py"
T1_SECURITY_FILE = REPO_ROOT / "bridgepatcher" / "sys_patch" / "patchsets" / "hardware" / "misc" / "t1_security.py"

REGISTERED_KEYS_CMD = (
    "/usr/bin/defaults write /Library/Preferences/FeatureFlags/Domain/MessageProtection.plist "
    "KyberInTheSEPRegisteredKeys -dict Enabled -bool false"
)
RATCHETING_KEYS_CMD = (
    "/usr/bin/defaults write /Library/Preferences/FeatureFlags/Domain/MessageProtection.plist "
    "KyberInTheSEPRatchetingKeys -dict Enabled -bool false"
)


def _load_t1_security_module():
    """Load t1_security.py without macOS-only or GUI dependencies."""
    pkg = "_bp_test_t1_pkg"
    names = [
        pkg,
        f"{pkg}.constants",
        f"{pkg}.datasets",
        f"{pkg}.datasets.os_data",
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

    def _pkg_mod(name: str, rel: str):
        mod = types.ModuleType(name)
        mod.__path__ = [str(REPO_ROOT / rel)]
        sys.modules[name] = mod
        return mod

    _pkg_mod(pkg, "bridgepatcher")
    datasets_mod = _pkg_mod(f"{pkg}.datasets", "bridgepatcher/datasets")
    support_mod = _pkg_mod(f"{pkg}.support", "bridgepatcher/support")
    _pkg_mod(f"{pkg}.sys_patch", "bridgepatcher/sys_patch")
    _pkg_mod(f"{pkg}.sys_patch.patchsets", "bridgepatcher/sys_patch/patchsets")
    _pkg_mod(f"{pkg}.sys_patch.patchsets.hardware", "bridgepatcher/sys_patch/patchsets/hardware")
    _pkg_mod(f"{pkg}.sys_patch.patchsets.hardware.misc", "bridgepatcher/sys_patch/patchsets/hardware/misc")

    constants_mod = types.ModuleType(f"{pkg}.constants")
    constants_mod.Constants = object
    sys.modules[f"{pkg}.constants"] = constants_mod

    utilities_mod = types.ModuleType(f"{pkg}.support.utilities")
    utilities_mod.t1_tahoe_kexts_loaded = lambda: True
    sys.modules[f"{pkg}.support.utilities"] = utilities_mod
    support_mod.utilities = utilities_mod

    os_spec = importlib.util.spec_from_file_location(f"{pkg}.datasets.os_data", OS_DATA_FILE)
    os_mod = importlib.util.module_from_spec(os_spec)
    sys.modules[f"{pkg}.datasets.os_data"] = os_mod
    os_spec.loader.exec_module(os_mod)
    datasets_mod.os_data = os_mod

    base_spec = importlib.util.spec_from_file_location(f"{pkg}.sys_patch.patchsets.base", PATCHSETS_BASE_FILE)
    base_mod = importlib.util.module_from_spec(base_spec)
    sys.modules[f"{pkg}.sys_patch.patchsets.base"] = base_mod
    base_spec.loader.exec_module(base_mod)

    hw_base_mod = types.ModuleType(f"{pkg}.sys_patch.patchsets.hardware.base")

    class _BaseHardware(base_mod.BasePatchset):
        def __init__(self, xnu_major, xnu_minor, os_build, global_constants) -> None:
            super().__init__()
            self._xnu_major = xnu_major
            self._xnu_minor = xnu_minor
            self._os_build = os_build
            self._constants = global_constants
            self._computer = global_constants.computer
            self._xnu_float = float(f"{self._xnu_major}.{self._xnu_minor}")

    class _HardwareVariant:
        MISCELLANEOUS = "Miscellaneous"

    hw_base_mod.BaseHardware = _BaseHardware
    hw_base_mod.HardwareVariant = _HardwareVariant
    sys.modules[f"{pkg}.sys_patch.patchsets.hardware.base"] = hw_base_mod

    t1_spec = importlib.util.spec_from_file_location(
        f"{pkg}.sys_patch.patchsets.hardware.misc.t1_security",
        T1_SECURITY_FILE,
    )
    t1_mod = importlib.util.module_from_spec(t1_spec)
    sys.modules[f"{pkg}.sys_patch.patchsets.hardware.misc.t1_security"] = t1_mod
    t1_spec.loader.exec_module(t1_mod)

    return t1_mod, base_mod.PatchType, os_mod.os_data, utilities_mod


class TestT1SecurityPatchset(unittest.TestCase):
    def setUp(self):
        self.t1_mod, self.PatchType, self.os_data, self.utilities_mod = _load_t1_security_module()
        self.fake_constants = types.SimpleNamespace(computer=types.SimpleNamespace(t1_chip=True))

    def test_tahoe_t1_kexts_loaded_disables_both_kyber_sep_flags(self):
        self.utilities_mod.t1_tahoe_kexts_loaded = lambda: True
        patchset = self.t1_mod.T1SecurityChip(self.os_data.tahoe.value, 7, "25G429", self.fake_constants)
        patches = patchset.patches()["T1 Security Chip"]

        self.assertIn(self.PatchType.OVERWRITE_SYSTEM_VOLUME, patches)
        self.assertIn(self.PatchType.MERGE_SYSTEM_VOLUME, patches)
        execute = patches[self.PatchType.EXECUTE]
        self.assertEqual(execute, {REGISTERED_KEYS_CMD: True, RATCHETING_KEYS_CMD: True})

    def test_tahoe_native_keystore_fallback_disables_both_kyber_sep_flags(self):
        self.utilities_mod.t1_tahoe_kexts_loaded = lambda: False
        patchset = self.t1_mod.T1SecurityChip(self.os_data.tahoe.value, 7, "25G429", self.fake_constants)
        patches = patchset.patches()["T1 Security Chip"]

        self.assertNotIn(self.PatchType.OVERWRITE_SYSTEM_VOLUME, patches)
        self.assertNotIn(self.PatchType.MERGE_SYSTEM_VOLUME, patches)
        self.assertEqual(patches[self.PatchType.EXECUTE], {REGISTERED_KEYS_CMD: True, RATCHETING_KEYS_CMD: True})

    def test_sequoia_does_not_emit_tahoe_kyber_feature_flags(self):
        patchset = self.t1_mod.T1SecurityChip(self.os_data.sequoia.value, 8, "24H326", self.fake_constants)
        patches = patchset.patches()["T1 Security Chip"]

        self.assertIn(self.PatchType.OVERWRITE_SYSTEM_VOLUME, patches)
        self.assertNotIn(self.PatchType.EXECUTE, patches)

    def test_ventura_native_os_returns_empty_patches(self):
        patchset = self.t1_mod.T1SecurityChip(self.os_data.ventura.value, 6, "22G120", self.fake_constants)
        self.assertEqual(patchset.patches(), {})


if __name__ == "__main__":
    unittest.main()
