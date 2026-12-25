import copy
import importlib.util
import plistlib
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


def _install_stubs():
    saved = {}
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
        "py_sip_xnu",
        "requests",
        "requests.adapters",
        "urllib3",
        "wx",
        "wx.html2",
    ):
        if mod_name not in sys.modules and importlib.util.find_spec(mod_name) is None:
            saved[mod_name] = None
            sys.modules[mod_name] = _StubModule(mod_name)
    return saved


_SAVED = _install_stubs()

from bridgepatcher import constants
from bridgepatcher.datasets import example_data, os_data
from bridgepatcher.efi_builder import graphics_audio, support
from bridgepatcher.sys_patch.auto_patcher import auto_update
from bridgepatcher.sys_patch.kernelcache.kernel_collection import support as kc_support
from bridgepatcher.sys_patch.patchsets import detect
from bridgepatcher.sys_patch.patchsets.hardware.misc.modern_audio import ModernAudio


def tearDownModule():
    for name in _SAVED:
        sys.modules.pop(name, None)


TAHOE_AUDIO_BUNDLES = (
    "AppleHDAResourceProvider.kext",
    "IOAudioFamily.kext",
    "AppleAudioClockLibs.kext",
    "AppleUSBAudio.kext",
    "AOGraphicsFamily.kext",
    "AONDRVSupport.kext",
    "AecLib.kext",
    "AppleHDA.kext/Contents/PlugIns/IOHDAFamily.kext",
    "AppleHDA.kext/Contents/PlugIns/AppleHDAController.kext",
    "AppleHDA.kext/Contents/PlugIns/DspFuncLib.kext",
    "AppleHDA.kext/Contents/PlugIns/AppleHDAHardwareConfigDriver.kext",
    "AppleHDA.kext",
    "AudioAUUC.kext",
    "AppleGFXHDA.kext",
)


def _run_audio_handling(model: str, *, set_alc_usage: bool = True, simplehda_enabled: bool = False) -> dict:
    c = constants.Constants()
    c.custom_model = model
    c.set_alc_usage = set_alc_usage
    c.simplehda_audio = simplehda_enabled
    c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
    c.computer.real_model = model

    with (REPO_ROOT / "payloads" / "Config" / "config.plist").open("rb") as f:
        config = plistlib.load(f)

    def fake_enable_kext(self, kext_name, kext_version, kext_path, check=False):
        entry = self.get_kext_by_bundle_path(kext_name)
        entry["Enabled"] = True

    def fake_enable_simplehda(self):
        if not simplehda_enabled:
            return False
        self.get_kext_by_bundle_path("SimpleHDA.kext")["Enabled"] = True
        return True

    with mock.patch.object(support.BuildSupport, "enable_kext", fake_enable_kext), \
         mock.patch.object(support.BuildSupport, "enable_simplehda", fake_enable_simplehda):
        builder = graphics_audio.BuildGraphicsAudio.__new__(graphics_audio.BuildGraphicsAudio)
        builder.model = model
        builder.config = config
        builder.constants = c
        builder.computer = c.computer
        builder.gfx0_path = None
        builder._audio_handling()

    return {k["BundlePath"]: k for k in config["Kernel"]["Add"]}


class TahoeAudioTests(unittest.TestCase):

    def test_t2_mac_skips_tahoe_audio_kext_stack(self):
        kexts = _run_audio_handling("MacPro7,1", set_alc_usage=True)
        for bundle in TAHOE_AUDIO_BUNDLES:
            self.assertFalse(kexts[bundle]["Enabled"], f"T2 Mac must not enable {bundle}")

    def test_imac71_imac81_skip_tahoe_audio_kext_stack(self):
        for model in ("iMac7,1", "iMac8,1"):
            kexts = _run_audio_handling(model, set_alc_usage=True)
            for bundle in TAHOE_AUDIO_BUNDLES:
                self.assertFalse(kexts[bundle]["Enabled"], f"{model} must not enable {bundle}")

    def test_simplehda_enabled_skips_tahoe_audio_kext_stack(self):
        kexts = _run_audio_handling("iMac19,1", set_alc_usage=True, simplehda_enabled=True)
        self.assertTrue(kexts["SimpleHDA.kext"]["Enabled"])
        for bundle in TAHOE_AUDIO_BUNDLES:
            self.assertFalse(kexts[bundle]["Enabled"], f"SimpleHDA build must not enable {bundle}")

    def test_simplehda_disabled_falls_back_to_tahoe_audio_kext_stack(self):
        kexts = _run_audio_handling("iMac19,1", set_alc_usage=True, simplehda_enabled=False)
        self.assertFalse(kexts["SimpleHDA.kext"]["Enabled"])
        for bundle in TAHOE_AUDIO_BUNDLES:
            self.assertTrue(kexts[bundle]["Enabled"], f"Fallback iMac19,1 must enable {bundle}")

    def test_legacy_non_gop_with_alc_off_skips_tahoe_audio_kext_stack(self):
        kexts = _run_audio_handling("MacBookPro8,1", set_alc_usage=False)
        self.assertFalse(kexts["AppleALC.kext"]["Enabled"])
        for bundle in TAHOE_AUDIO_BUNDLES:
            self.assertFalse(kexts[bundle]["Enabled"], f"Legacy Non-GOP with ALC off must not enable {bundle}")

    def test_legacy_non_gop_with_alc_on_enables_tahoe_audio_kext_stack(self):
        kexts = _run_audio_handling("MacBookPro8,1", set_alc_usage=True)
        self.assertTrue(kexts["AppleALC.kext"]["Enabled"])
        for bundle in TAHOE_AUDIO_BUNDLES:
            self.assertTrue(kexts[bundle]["Enabled"], f"Legacy Non-GOP with ALC on must enable {bundle}")

    def test_modern_non_t2_with_alc_off_enables_tahoe_audio_without_applealc(self):
        kexts = _run_audio_handling("MacBookPro14,1", set_alc_usage=False)
        self.assertFalse(kexts["AppleALC.kext"]["Enabled"])
        for bundle in TAHOE_AUDIO_BUNDLES:
            self.assertTrue(kexts[bundle]["Enabled"], f"Modern non-T2 with ALC off must enable {bundle}")

    def test_modern_audio_uses_stub_without_kdk(self):
        c = constants.Constants()
        c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
        c.computer.real_model = "MacBookPro14,1"
        ma = ModernAudio(os_data.os_data.tahoe.value, 6, "25G342", c)
        self.assertFalse(ma.requires_kernel_debug_kit())
        patches = ma.patches()
        self.assertEqual(
            patches["Modern Audio"][list(patches["Modern Audio"].keys())[0]]["/System/Library/Extensions"]["AppleHDA.kext"],
            "26.0 Beta 1-Stub",
        )

    def test_auxkc_keeps_tahoe_stub_applehda_in_sle(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            plist_path = src / "AppleHDA.kext" / "Contents" / "Info.plist"
            plist_path.parent.mkdir(parents=True)
            plist_path.write_bytes(plistlib.dumps({
                "CFBundleIdentifier": "com.apple.driver.AppleHDA",
                "CFBundleVersion": "600.2",
            }))

            helper = kc_support.KernelCacheSupport(
                mount_location_data=str(Path(tmp) / "data"),
                detected_os=os_data.os_data.tahoe.value,
                skip_root_kmutil_requirement=True,
            )
            dest = helper.add_auxkc_support(
                "AppleHDA.kext",
                str(src),
                "/System/Library/Extensions",
                str(Path(tmp) / "mnt/System/Library/Extensions"),
            )
            self.assertEqual(dest, str(Path(tmp) / "mnt/System/Library/Extensions"))

    def test_auto_update_requires_new_opencore_only_for_full_applehda(self):
        c = constants.Constants()
        c.detected_os = os_data.os_data.tahoe.value
        updater = auto_update.AutomaticUpdates(c)

        with mock.patch.object(detect, "read_root_volume_manifest", return_value={"Modern Audio": True}), \
             mock.patch.object(updater, "opencore_ready", return_value=False):
            with mock.patch.object(updater, "_legacy_modern_audio_installed", return_value=True):
                self.assertTrue(updater.restart_needs_new_opencore())
                self.assertEqual(updater._opencore_required_summary(), "audio")

            with mock.patch.object(updater, "_legacy_modern_audio_installed", return_value=False):
                self.assertFalse(updater.restart_needs_new_opencore())


if __name__ == "__main__":
    unittest.main()
