"""Unit tests for PatchCraft PatcherSupportPkg + CoreTrustAnchor integration."""

import copy
import plistlib
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from bridgepatcher import constants
from bridgepatcher.datasets import example_data, os_data, patcher_support_pkg_data
from bridgepatcher.detections import amfi_detect, device_probe
from bridgepatcher.efi_builder import security
from bridgepatcher.support import defaults, global_settings, utilities
from bridgepatcher.sys_patch import sys_patch_helpers
from bridgepatcher.sys_patch.auto_patcher import auto_update
from bridgepatcher.sys_patch.patchsets import detect

PATCHCRAFT_URL = "https://github.com/cook0001/PatcherSupportPkg/releases/download/"
DORTANIA_URL = "https://github.com/dortania/PatcherSupportPkg/releases/download/"
BRIDGEPATCHER_URL = "https://github.com/bridgepatcher/PatcherSupportPkg/releases/download/"


class _FakeSettings:
    def __init__(self):
        self.global_settings_plist = str(Path(tempfile.mkdtemp()) / "settings.plist")

    def read_property(self, name):
        return None

    def write_property(self, name, value):
        return True

    def delete_property(self, name):
        return True


class TestPatcherSupportPkgData(unittest.TestCase):
    def test_url_classifiers(self) -> None:
        self.assertTrue(patcher_support_pkg_data.is_patchcraft_patcher_support_pkg(PATCHCRAFT_URL))
        self.assertTrue(patcher_support_pkg_data.is_patchcraft_patcher_support_pkg(PATCHCRAFT_URL.rstrip("/")))
        self.assertFalse(patcher_support_pkg_data.is_patchcraft_patcher_support_pkg(DORTANIA_URL))
        self.assertFalse(patcher_support_pkg_data.is_patchcraft_patcher_support_pkg(BRIDGEPATCHER_URL))

        self.assertTrue(patcher_support_pkg_data.is_dortania_patcher_support_pkg(DORTANIA_URL))
        self.assertFalse(patcher_support_pkg_data.is_dortania_patcher_support_pkg(PATCHCRAFT_URL))

    def test_manifest_version_and_source_classifiers(self) -> None:
        self.assertTrue(patcher_support_pkg_data.is_dortania_psp_version("v2.0.14"))
        self.assertTrue(patcher_support_pkg_data.is_dortania_psp_version("2.0.10"))
        self.assertFalse(patcher_support_pkg_data.is_dortania_psp_version("v0.0.3"))
        self.assertFalse(patcher_support_pkg_data.is_dortania_psp_version("v2.6"))
        self.assertFalse(patcher_support_pkg_data.is_dortania_psp_version("v2.0.14", PATCHCRAFT_URL))
        self.assertTrue(patcher_support_pkg_data.is_dortania_psp_version("v0.0.3", DORTANIA_URL))

        self.assertTrue(patcher_support_pkg_data.is_patchcraft_psp_manifest("v0.0.3"))
        self.assertTrue(patcher_support_pkg_data.is_patchcraft_psp_manifest("0.0.4"))
        self.assertTrue(patcher_support_pkg_data.is_patchcraft_psp_manifest("0.0.5"))
        self.assertFalse(patcher_support_pkg_data.is_patchcraft_psp_manifest("v0.0.0"))
        self.assertFalse(patcher_support_pkg_data.is_patchcraft_psp_manifest("v2.0.14"))
        self.assertFalse(patcher_support_pkg_data.is_patchcraft_psp_manifest("v2.6"))
        self.assertTrue(patcher_support_pkg_data.is_patchcraft_psp_manifest("v2.0.14", PATCHCRAFT_URL))
        self.assertFalse(patcher_support_pkg_data.is_patchcraft_psp_manifest("v0.0.3", DORTANIA_URL))

    def test_pinned_checksum_resolves_offline(self) -> None:
        c = constants.Constants()
        self.assertTrue(patcher_support_pkg_data.is_patchcraft_patcher_support_pkg(c.url_patcher_support_pkg))
        digest = patcher_support_pkg_data.expected_universal_binaries_sha256(
            c.patcher_support_pkg_version,
            c.url_patcher_support_pkg,
        )
        self.assertEqual(len(digest), 64)


class TestCheckCoreTrustAnchorLoaded(unittest.TestCase):
    def test_anchor_present(self) -> None:
        payload = plistlib.dumps([{"CoreTrustHooked": True, "LoadedAnchors": ["dev.patchcraft.root-ca"]}])
        proc = types.SimpleNamespace(returncode=0, stdout=payload)
        with mock.patch.object(utilities.subprocess, "run", return_value=proc):
            self.assertTrue(utilities.check_coretrust_anchor_loaded("dev.patchcraft.root-ca"))
            self.assertFalse(utilities.check_coretrust_anchor_loaded("other.anchor"))

    def test_anchor_requires_coretrust_hooked(self) -> None:
        for entry in (
            {"CoreTrustHooked": False, "LoadedAnchors": ["dev.patchcraft.root-ca"]},
            {"LoadedAnchors": ["dev.patchcraft.root-ca"]},
            {"CoreTrustHooked": 1, "LoadedAnchors": ["dev.patchcraft.root-ca"]},
            {"CoreTrustHooked": "true", "LoadedAnchors": ["dev.patchcraft.root-ca"]},
        ):
            proc = types.SimpleNamespace(returncode=0, stdout=plistlib.dumps([entry]))
            with mock.patch.object(utilities.subprocess, "run", return_value=proc):
                self.assertFalse(utilities.check_coretrust_anchor_loaded("dev.patchcraft.root-ca"))

    def test_anchor_missing_or_errors(self) -> None:
        self.assertFalse(utilities.check_coretrust_anchor_loaded(""))
        for proc in (
            types.SimpleNamespace(returncode=1, stdout=b""),
            types.SimpleNamespace(returncode=0, stdout=b""),
            types.SimpleNamespace(returncode=0, stdout=b"not-a-plist"),
            types.SimpleNamespace(
                returncode=0,
                stdout=plistlib.dumps([{"CoreTrustHooked": True, "LoadedAnchors": []}]),
            ),
        ):
            with mock.patch.object(utilities.subprocess, "run", return_value=proc):
                self.assertFalse(utilities.check_coretrust_anchor_loaded("dev.patchcraft.root-ca"))


class TestDefaultsAndEFIBuilder(unittest.TestCase):
    def _make_constants(
        self,
        model: str,
        host_is_target: bool = True,
        sys_patch_version=None,
        sys_patch_signed: bool = True,
        sys_patch_psp_version=None,
        sys_patch_psp_source=None,
        psp_url: str = PATCHCRAFT_URL,
    ) -> constants.Constants:
        c = constants.Constants()
        c.url_patcher_support_pkg = psp_url
        c.computer = copy.deepcopy(example_data.MacBookPro.MacBookPro111_Stock)
        c.computer.real_model = model
        c.computer.sys_patch_version = sys_patch_version
        c.computer.sys_patch_signed = sys_patch_signed
        c.computer.sys_patch_psp_version = sys_patch_psp_version
        c.computer.sys_patch_psp_source = sys_patch_psp_source
        c.detected_os = os_data.os_data.tahoe
        c.validate = True
        c.custom_model = "" if host_is_target else model
        return c

    def test_amfipass_and_coretrust_defaults_matrix(self) -> None:
        with mock.patch.object(global_settings, "GlobalEnviromentSettings", _FakeSettings), \
             mock.patch.object(utilities, "get_nvram", return_value=None), \
             mock.patch.object(utilities, "get_rom", return_value=None), \
             mock.patch.object(utilities, "check_recovery", return_value=False):
            # Never patched on PatchCraft PSP -> omit amfi=0x80
            c = self._make_constants("MacBookPro11,1")
            defaults.GenerateDefaults("MacBookPro11,1", True, c)
            self.assertFalse(c.disable_amfi)
            self.assertFalse(c.disable_cs_lv)

            # Dortania v2.0.14 root volume on PatchCraft PSP (dual-CA migration) -> omit amfi=0x80
            c = self._make_constants("MacBookPro11,1", sys_patch_version="v4.0.0.2021000", sys_patch_psp_version="v2.0.14")
            defaults.GenerateDefaults("MacBookPro11,1", True, c)
            self.assertFalse(c.disable_amfi)
            self.assertFalse(c.disable_cs_lv)

            # PatchCraft v0.0.3 root volume on PatchCraft PSP -> omit amfi=0x80
            c = self._make_constants(
                "MacBookPro11,1",
                sys_patch_version="v4.0.0.2021000",
                sys_patch_psp_version="v0.0.3",
                sys_patch_psp_source=PATCHCRAFT_URL,
            )
            defaults.GenerateDefaults("MacBookPro11,1", True, c)
            self.assertFalse(c.disable_amfi)
            self.assertFalse(c.disable_cs_lv)

            # Legacy BridgePatcher v2.6 -> must keep amfi=0x80
            c = self._make_constants("MacBookPro11,1", sys_patch_version="v4.0.0.2000003", sys_patch_psp_version="v2.6")
            defaults.GenerateDefaults("MacBookPro11,1", True, c)
            self.assertTrue(c.disable_amfi)
            self.assertTrue(c.disable_cs_lv)

            # Ad-hoc root volume -> must keep amfi=0x80
            c = self._make_constants("MacBookPro11,1", sys_patch_version="v4.0.0.2021000", sys_patch_signed=False, sys_patch_psp_version="v0.0.3")
            defaults.GenerateDefaults("MacBookPro11,1", True, c)
            self.assertTrue(c.disable_amfi)
            self.assertTrue(c.disable_cs_lv)

            # PatchCraft root volume under Dortania-only PSP -> must keep amfi=0x80
            c = self._make_constants(
                "MacBookPro11,1",
                sys_patch_version="v4.0.0.2021000",
                sys_patch_psp_version="v0.0.3",
                sys_patch_psp_source=PATCHCRAFT_URL,
                psp_url=DORTANIA_URL,
            )
            defaults.GenerateDefaults("MacBookPro11,1", True, c)
            self.assertTrue(c.disable_amfi)
            self.assertTrue(c.disable_cs_lv)

            # Unknown PSP source -> must keep amfi=0x80
            c = self._make_constants("MacBookPro11,1", psp_url=BRIDGEPATCHER_URL)
            defaults.GenerateDefaults("MacBookPro11,1", True, c)
            self.assertTrue(c.disable_amfi)
            self.assertTrue(c.disable_cs_lv)

    def test_efi_builder_injects_coretrust_before_patchcraft_and_skips_t2(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch.object(global_settings, "GlobalEnviromentSettings", _FakeSettings), \
             mock.patch.object(utilities, "get_nvram", return_value=None), \
             mock.patch.object(utilities, "get_rom", return_value=None), \
             mock.patch.object(utilities, "check_recovery", return_value=False):
            # Non-T2 Mac on PatchCraft PSP
            c = self._make_constants("MacBookPro11,1")
            c.oc_build_path = Path(tmpdir) / "build" / "OpenCore-Build"
            Path(c.kexts_path).mkdir(parents=True, exist_ok=True)
            defaults.GenerateDefaults("MacBookPro11,1", True, c)
            config = plistlib.loads(Path(c.plist_template).read_bytes())
            # Lilu is enabled by BuildBase; verify Kernel -> Add order alongside CoreTrustAnchor + PatchCraftAnchor + AMFIPass
            lilu = next(k for k in config["Kernel"]["Add"] if k["BundlePath"] == "Lilu.kext")
            lilu["Enabled"] = True
            security.BuildSecurity("MacBookPro11,1", c, config)
            enabled = [k["BundlePath"] for k in config["Kernel"]["Add"] if k.get("Enabled")]
            self.assertIn("CoreTrustAnchor.kext", enabled)
            self.assertIn("PatchCraftAnchor.kext", enabled)
            self.assertIn("AMFIPass.kext", enabled)
            self.assertLess(enabled.index("Lilu.kext"), enabled.index("CoreTrustAnchor.kext"))
            self.assertLess(enabled.index("CoreTrustAnchor.kext"), enabled.index("PatchCraftAnchor.kext"))
            self.assertLess(enabled.index("PatchCraftAnchor.kext"), enabled.index("AMFIPass.kext"))
            self.assertTrue((Path(c.kexts_path) / "CoreTrustAnchor.kext/Contents/MacOS/CoreTrustAnchor").is_file())
            self.assertTrue((Path(c.kexts_path) / "PatchCraftAnchor.kext/Contents/Info.plist").is_file())
            self.assertTrue((Path(c.kexts_path) / "AMFIPass.kext/Contents/MacOS/AMFIPass").is_file())

            # Non-T2 Mac switched back to Dortania PSP injects AMFIPass only
            c_dort = self._make_constants("MacBookPro11,1", psp_url=DORTANIA_URL)
            c_dort.oc_build_path = Path(tmpdir) / "build-dort" / "OpenCore-Build"
            Path(c_dort.kexts_path).mkdir(parents=True, exist_ok=True)
            defaults.GenerateDefaults("MacBookPro11,1", True, c_dort)
            config_dort = plistlib.loads(Path(c_dort.plist_template).read_bytes())
            security.BuildSecurity("MacBookPro11,1", c_dort, config_dort)
            enabled_dort = [k["BundlePath"] for k in config_dort["Kernel"]["Add"] if k.get("Enabled")]
            self.assertNotIn("CoreTrustAnchor.kext", enabled_dort)
            self.assertNotIn("PatchCraftAnchor.kext", enabled_dort)
            self.assertIn("AMFIPass.kext", enabled_dort)

            # T2 Mac must never inject CoreTrustAnchor, PatchCraftAnchor, or AMFIPass
            c_t2 = self._make_constants("Macmini8,1")
            c_t2.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
            c_t2.computer.real_model = "Macmini8,1"
            c_t2.oc_build_path = Path(tmpdir) / "build-t2" / "OpenCore-Build"
            Path(c_t2.kexts_path).mkdir(parents=True, exist_ok=True)
            defaults.GenerateDefaults("Macmini8,1", True, c_t2)
            config_t2 = plistlib.loads(Path(c_t2.plist_template).read_bytes())
            security.BuildSecurity("Macmini8,1", c_t2, config_t2)
            enabled_t2 = [k["BundlePath"] for k in config_t2["Kernel"]["Add"] if k.get("Enabled")]
            self.assertNotIn("CoreTrustAnchor.kext", enabled_t2)
            self.assertNotIn("PatchCraftAnchor.kext", enabled_t2)
            self.assertNotIn("AMFIPass.kext", enabled_t2)


class TestDetectAndManifest(unittest.TestCase):
    def test_override_amfi_level_requires_coretrust_and_anchor_on_patchcraft(self) -> None:
        level = amfi_detect.AmfiConfigDetectLevel.ALLOW_ALL

        def eval_gate(psp_url: str, kexts: dict, anchors: set) -> amfi_detect.AmfiConfigDetectLevel:
            gate = object.__new__(detect.HardwarePatchsetDetection)
            gate._constants = constants.Constants()
            gate._constants.url_patcher_support_pkg = psp_url
            with mock.patch.object(utilities, "check_kext_loaded", side_effect=lambda bid: kexts.get(bid, "")), \
                 mock.patch.object(utilities, "check_coretrust_anchor_loaded", side_effect=lambda aid: aid in anchors):
                return gate._override_amfi_level(level)

        self.assertEqual(
            eval_gate(PATCHCRAFT_URL, {"org.legacymackexts.CoreTrustAnchor": "0.1.0"}, {"dev.patchcraft.root-ca"}),
            amfi_detect.AmfiConfigDetectLevel.NO_CHECK,
        )
        # AMFIPass alone must NOT satisfy PatchCraft PSP
        self.assertEqual(
            eval_gate(PATCHCRAFT_URL, {"com.dhinakg.AMFIPass": "1.4.1"}, set()),
            level,
        )
        # CoreTrustAnchor without registered PatchCraft anchor must NOT satisfy
        self.assertEqual(
            eval_gate(PATCHCRAFT_URL, {"org.legacymackexts.CoreTrustAnchor": "0.1.0"}, set()),
            level,
        )
        # Dortania PSP still uses AMFIPass
        self.assertEqual(
            eval_gate(DORTANIA_URL, {"com.dhinakg.AMFIPass": "1.4.1"}, set()),
            amfi_detect.AmfiConfigDetectLevel.NO_CHECK,
        )
        # Unknown PSP always falls back to boot-args
        self.assertEqual(
            eval_gate(BRIDGEPATCHER_URL, {"org.legacymackexts.CoreTrustAnchor": "0.1.0", "com.dhinakg.AMFIPass": "1.4.1"}, {"dev.patchcraft.root-ca"}),
            level,
        )

    def test_manifest_records_psp_source_and_detect_treats_as_metadata(self) -> None:
        self.assertIn("PatcherSupportPkgSource", detect.MANIFEST_METADATA_KEYS)
        with tempfile.TemporaryDirectory() as tmpdir:
            c = constants.Constants()
            c.payload_path = Path(tmpdir)
            c.detected_os = 25
            c.detected_os_minor = 0
            c.detected_os_build = "25A123"
            c.commit_info = ("main", "2026-12-26", "https://example.invalid/commit")
            helpers = sys_patch_helpers.SysPatchHelpers(c)
            with mock.patch.object(sys_patch_helpers, "get_disabled_patchsets", return_value=[]):
                ok = helpers.generate_patchset_plist({"Modern Wireless Common": {}}, "BridgePatcher.plist", None, None)
            self.assertTrue(ok)
            manifest = plistlib.loads((Path(tmpdir) / "BridgePatcher.plist").read_bytes())
            self.assertEqual(manifest.get("PatcherSupportPkgSource"), c.url_patcher_support_pkg)

            # Wireless-only stage-1 manifest with PatcherSupportPkgSource must NOT block stage 2
            gate = object.__new__(detect.HardwarePatchsetDetection)
            gate._constants = c
            with mock.patch.object(detect, "read_root_volume_manifest", return_value=manifest):
                self.assertFalse(gate._validation_check_repatching_not_possible())

            # Different PatcherSupportPkgSource must require unpatch
            manifest_other = dict(manifest, PatcherSupportPkgSource=DORTANIA_URL)
            with mock.patch.object(detect, "read_root_volume_manifest", return_value=manifest_other):
                self.assertTrue(gate._validation_check_repatching_not_possible())

    def test_device_probe_reads_psp_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest_path = Path(tmpdir) / "BridgePatcher.plist"
            manifest_path.write_bytes(plistlib.dumps({
                constants.ROOT_PATCH_MANIFEST_VERSION_KEY: "v4.0.0.2021000",
                "PatcherSupportPkg": "v0.0.3",
                "PatcherSupportPkgSource": PATCHCRAFT_URL,
                "Custom Signature": True,
            }))
            comp = device_probe.Computer()
            with mock.patch.object(utilities, "root_patch_manifest_path", return_value=manifest_path):
                comp.sys_patch_probe()
            self.assertEqual(comp.sys_patch_psp_version, "v0.0.3")
            self.assertEqual(comp.sys_patch_psp_source, PATCHCRAFT_URL)
            self.assertTrue(comp.sys_patch_signed)


class TestAutoUpdateCoreTrustTransition(unittest.TestCase):
    def _make_auto(self) -> auto_update.AutomaticUpdates:
        c = constants.Constants()
        c.computer = copy.deepcopy(example_data.MacBookPro.MacBookPro111_Stock)
        c.computer.real_model = "MacBookPro11,1"
        c.computer.booted_patcher_version = "4.0.0.2020000"
        c.detected_os = os_data.os_data.tahoe
        c.detected_os_build = "25G100"
        c.launcher_script = None
        return auto_update.AutomaticUpdates(c, ask=lambda *_: False, notify=lambda *_: None)

    def test_preflight_requires_opencore_update_for_coretrust_migration(self) -> None:
        updater = self._make_auto()
        fake_det = types.SimpleNamespace(
            patches={"Graphics: Intel Haswell": {}},
            available_patchsets=["Graphics: Intel Haswell"],
            can_unpatch=True,
            device_properties={
                detect.HardwarePatchsetValidation.AMFI_ENABLED: True,
                detect.HardwarePatchsetSettings.KERNEL_DEBUG_KIT_REQUIRED: False,
            },
        )

        # Case 1: Auto OpenCore updates enabled and EFI partition found -> preflight passes & stages CoreTrustAnchor flag
        with mock.patch.object(auto_update, "auto_root_patch_updates_enabled", return_value=True), \
             mock.patch.object(auto_update, "auto_opencore_updates_enabled", return_value=True), \
             mock.patch.object(updater, "_installed_binary_is_running", return_value=True), \
             mock.patch.object(utilities, "fetch_staged_update", return_value=(None, None)), \
             mock.patch.object(auto_update, "HardwarePatchsetDetection", return_value=fake_det), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}), \
             mock.patch.object(utilities, "check_kext_loaded", return_value=""), \
             mock.patch.object(utilities, "check_coretrust_anchor_loaded", return_value=False), \
             mock.patch.object(updater, "_opencore_target", return_value=("disk0s1", "", False)), \
             mock.patch.object(utilities, "get_free_space", return_value=50 * 1024 ** 3), \
             mock.patch.object(global_settings, "GlobalEnviromentSettings", _FakeSettings):
            det, reason = updater.preflight()
            self.assertIs(det, fake_det)
            self.assertEqual(reason, "")
            self.assertTrue(updater._pending_needs_coretrust_anchor)
            state = updater._new_state(det)
            self.assertTrue(state.get("Needs CoreTrustAnchor"))
            # Before OpenCore is installed, restart_needs_new_opencore must be True
            self.assertTrue(updater.restart_needs_new_opencore())
            # Once OpenCore is installed on disk, restart_needs_new_opencore becomes False
            updater._opencore_already_on_disk = True
            self.assertFalse(updater.restart_needs_new_opencore())

        # Case 2: Auto OpenCore updates turned off -> preflight blocks with clear guidance
        updater2 = self._make_auto()
        with mock.patch.object(auto_update, "auto_root_patch_updates_enabled", return_value=True), \
             mock.patch.object(auto_update, "auto_opencore_updates_enabled", return_value=False), \
             mock.patch.object(updater2, "_installed_binary_is_running", return_value=True), \
             mock.patch.object(utilities, "fetch_staged_update", return_value=(None, None)), \
             mock.patch.object(auto_update, "HardwarePatchsetDetection", return_value=fake_det), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}), \
             mock.patch.object(utilities, "check_kext_loaded", return_value=""), \
             mock.patch.object(utilities, "check_coretrust_anchor_loaded", return_value=False), \
             mock.patch.object(global_settings, "GlobalEnviromentSettings", _FakeSettings):
            det, reason = updater2.preflight()
            self.assertIsNone(det)
            self.assertIn("CoreTrustAnchor", reason)

        # Case 3: Another blocker (SIP enabled) alongside AMFI still blocks preflight
        fake_det_sip = types.SimpleNamespace(
            patches={"Graphics: Intel Haswell": {}},
            available_patchsets=["Graphics: Intel Haswell"],
            can_unpatch=True,
            device_properties={
                detect.HardwarePatchsetValidation.AMFI_ENABLED: True,
                detect.HardwarePatchsetValidation.SIP_ENABLED: True,
                detect.HardwarePatchsetSettings.KERNEL_DEBUG_KIT_REQUIRED: False,
            },
        )
        updater3 = self._make_auto()
        with mock.patch.object(auto_update, "auto_root_patch_updates_enabled", return_value=True), \
             mock.patch.object(auto_update, "auto_opencore_updates_enabled", return_value=True), \
             mock.patch.object(updater3, "_installed_binary_is_running", return_value=True), \
             mock.patch.object(utilities, "fetch_staged_update", return_value=(None, None)), \
             mock.patch.object(auto_update, "HardwarePatchsetDetection", return_value=fake_det_sip), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}), \
             mock.patch.object(utilities, "check_kext_loaded", return_value=""), \
             mock.patch.object(utilities, "check_coretrust_anchor_loaded", return_value=False), \
             mock.patch.object(updater3, "_opencore_target", return_value=("disk0s1", "", False)), \
             mock.patch.object(global_settings, "GlobalEnviromentSettings", _FakeSettings):
            det, reason = updater3.preflight()
            self.assertIsNone(det)
            self.assertIn("System Integrity Protection", reason)

        # Case 4: Same-version booted OpenCore (opencore_outdated() == False) without CoreTrustAnchor
        # must NOT bypass AMFI_ENABLED or silently revert root patches
        updater4 = self._make_auto()
        updater4.constants.computer.booted_patcher_version = updater4.constants.patcher_version
        with mock.patch.object(auto_update, "auto_root_patch_updates_enabled", return_value=True), \
             mock.patch.object(auto_update, "auto_opencore_updates_enabled", return_value=True), \
             mock.patch.object(updater4, "_installed_binary_is_running", return_value=True), \
             mock.patch.object(utilities, "fetch_staged_update", return_value=(None, None)), \
             mock.patch.object(auto_update, "HardwarePatchsetDetection", return_value=fake_det), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}), \
             mock.patch.object(utilities, "check_kext_loaded", return_value=""), \
             mock.patch.object(utilities, "check_coretrust_anchor_loaded", return_value=False), \
             mock.patch.object(global_settings, "GlobalEnviromentSettings", _FakeSettings):
            det, reason = updater4.preflight()
            self.assertIsNone(det)
            self.assertIn("CoreTrustAnchor", reason)

    def test_update_opencore_does_not_skip_same_version_efi_missing_coretrust(self) -> None:
        updater = self._make_auto()
        updater._pending_needs_coretrust_anchor = True
        with tempfile.TemporaryDirectory() as tmp:
            efi_mnt = Path(tmp) / "efi"
            (efi_mnt / "EFI" / "OC").mkdir(parents=True)
            (efi_mnt / "EFI" / "OC" / "config.plist").write_bytes(plistlib.dumps({
                "#Revision": {"Build-Version": f"{updater.constants.patcher_version} - 2026-12-26"},
                "Kernel": {"Add": [{"BundlePath": "AMFIPass.kext", "Enabled": True}]},
            }))
            updater.constants.oc_build_path = Path(tmp) / "build" / "OpenCore-Build"
            (Path(updater.constants.opencore_release_folder) / "EFI" / "OC").mkdir(parents=True)

            with mock.patch.object(auto_update, "auto_opencore_updates_enabled", return_value=True), \
                 mock.patch.object(global_settings, "GlobalEnviromentSettings", _FakeSettings), \
                 mock.patch.object(updater, "_opencore_target", return_value=("disk0s1", "", False)), \
                 mock.patch.object(updater, "_wait_for_payloads", return_value=True), \
                 mock.patch.object(updater, "_diskutil_info", return_value={"MountPoint": str(efi_mnt)}), \
                 mock.patch.object(utilities, "check_kext_loaded", return_value=""), \
                 mock.patch.object(utilities, "check_coretrust_anchor_loaded", return_value=False), \
                 mock.patch("bridgepatcher.efi_builder.build.BuildOpenCore") as mock_build, \
                 mock.patch("bridgepatcher.support.install.tui_disk_installation") as mock_install, \
                 mock.patch.object(auto_update.threading, "Thread"):
                mock_install.return_value.install_opencore.return_value = True
                updated = updater.update_opencore(auto_update.RootPatchUpdate.STAGED)

            self.assertTrue(updated)
            mock_build.assert_called_once()
            mock_install.return_value.install_opencore.assert_called_once_with("disk0s1")

    def test_update_opencore_turned_off_root_patches_guides_coretrust_opencore_first(self) -> None:
        from bridgepatcher.sys_patch.auto_patcher import start as start_mod

        # Migrating from pre-CoreTrustAnchor OpenCore with automatic root patch updates OFF:
        # dialog must instruct installing OpenCore first, NOT updating root patches first.
        updater = self._make_auto()
        fake_amfi = types.SimpleNamespace(check_config=lambda _lvl: False)
        with mock.patch.object(auto_update, "auto_opencore_updates_enabled", return_value=True), \
             mock.patch.object(global_settings, "GlobalEnviromentSettings", _FakeSettings), \
             mock.patch.object(utilities, "check_kext_loaded", return_value=""), \
             mock.patch.object(utilities, "check_coretrust_anchor_loaded", return_value=False), \
             mock.patch.object(auto_update.amfi_detect, "AmfiConfigurationDetection", return_value=fake_amfi):
            updated = updater.update_opencore(auto_update.RootPatchUpdate.TURNED_OFF)

        self.assertFalse(updated)
        self.assertFalse(updater.opencore_failed)
        self.assertFalse(updater.opencore_wait_for_root_patches)
        self.assertIn("CoreTrustAnchor.kext", updater.opencore_error)
        self.assertIn("Install OpenCore first, restart, and then update the root patches", updater.opencore_error)
        self.assertNotIn("Update the root patches first", updater.opencore_error)

        auto_patch = start_mod.StartAutomaticPatching(updater.constants)
        auto_patch._opencore_error = updater.opencore_error
        auto_patch._opencore_ready = False
        auto_patch._opencore_wait_for_root_patches = updater.opencore_wait_for_root_patches
        with mock.patch.object(start_mod.global_settings, "GlobalEnviromentSettings", _FakeSettings), \
             mock.patch.object(start_mod.updates.CheckBinaryUpdates, "check_if_newer", return_value=False), \
             mock.patch.object(auto_patch, "_show_confirm_dialog", return_value=False) as mock_dialog:
            auto_patch._determine_if_versions_match()
        dialog_text = mock_dialog.call_args.args[0]
        self.assertIn("Install OpenCore first, restart, and then update the root patches", dialog_text)
        self.assertIn("Would you like to update the OpenCore bootloader?", dialog_text)

    def test_update_opencore_turned_off_root_patches_non_coretrust_avoids_contradiction(self) -> None:
        from bridgepatcher.sys_patch.auto_patcher import start as start_mod

        # Already booted with CoreTrustAnchor loaded: old root patches should still be updated
        # first, and start.py's question uses "still" instead of contradicting the guidance.
        updater = self._make_auto()
        with mock.patch.object(auto_update, "auto_opencore_updates_enabled", return_value=True), \
             mock.patch.object(global_settings, "GlobalEnviromentSettings", _FakeSettings), \
             mock.patch.object(utilities, "check_kext_loaded", return_value="0.1.0"), \
             mock.patch.object(utilities, "check_coretrust_anchor_loaded", return_value=True), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}):
            updated = updater.update_opencore(auto_update.RootPatchUpdate.TURNED_OFF)

        self.assertFalse(updated)
        self.assertFalse(updater.opencore_failed)
        self.assertTrue(updater.opencore_wait_for_root_patches)
        self.assertIn("Update the root patches first", updater.opencore_error)

        auto_patch = start_mod.StartAutomaticPatching(updater.constants)
        auto_patch._opencore_error = updater.opencore_error
        auto_patch._opencore_ready = False
        auto_patch._opencore_wait_for_root_patches = updater.opencore_wait_for_root_patches
        with mock.patch.object(start_mod.global_settings, "GlobalEnviromentSettings", _FakeSettings), \
             mock.patch.object(start_mod.updates.CheckBinaryUpdates, "check_if_newer", return_value=False), \
             mock.patch.object(auto_patch, "_show_confirm_dialog", return_value=False) as mock_dialog:
            auto_patch._determine_if_versions_match()
        dialog_text = mock_dialog.call_args.args[0]
        self.assertIn("Update the root patches first", dialog_text)
        self.assertIn("Would you still like to update the OpenCore bootloader now?", dialog_text)

    def test_update_opencore_turned_off_with_amfi_disabled_does_not_force_coretrust_order(self) -> None:
        # When amfi=0x80 is already active, root patching does not require CoreTrustAnchor first.
        updater = self._make_auto()
        fake_amfi = types.SimpleNamespace(check_config=lambda _lvl: True)
        with mock.patch.object(auto_update, "auto_opencore_updates_enabled", return_value=True), \
             mock.patch.object(global_settings, "GlobalEnviromentSettings", _FakeSettings), \
             mock.patch.object(utilities, "check_kext_loaded", return_value=""), \
             mock.patch.object(utilities, "check_coretrust_anchor_loaded", return_value=False), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}), \
             mock.patch.object(auto_update.amfi_detect, "AmfiConfigurationDetection", return_value=fake_amfi):
            updated = updater.update_opencore(auto_update.RootPatchUpdate.TURNED_OFF)

        self.assertFalse(updated)
        self.assertTrue(updater.opencore_wait_for_root_patches)
        self.assertIn("Update the root patches first", updater.opencore_error)


class TestGuiSupportGaugePulse(unittest.TestCase):
    def test_patchcraft_psp_uses_native_pulse_on_non_metal(self) -> None:
        from bridgepatcher.wx_gui import gui_support

        with tempfile.TemporaryDirectory() as tmpdir:
            manifest_path = Path(tmpdir) / "BridgePatcher.plist"
            manifest_path.write_bytes(plistlib.dumps({
                "PatcherSupportPkg": "v0.0.3",
                "PatcherSupportPkgSource": PATCHCRAFT_URL,
            }))
            c = constants.Constants()
            c.detected_os = os_data.os_data.tahoe
            with mock.patch.object(gui_support.CheckProperties, "host_is_non_metal", return_value=True), \
                 mock.patch.object(gui_support.utilities, "root_patch_manifest_path", return_value=manifest_path):
                self.assertFalse(gui_support.GaugePulseCallback._needs_manual_animation(c))

            # Old Dortania 1.0.0 still uses manual animation
            manifest_path.write_bytes(plistlib.dumps({
                "PatcherSupportPkg": "v1.0.0",
            }))
            with mock.patch.object(gui_support.CheckProperties, "host_is_non_metal", return_value=True), \
                 mock.patch.object(gui_support.utilities, "root_patch_manifest_path", return_value=manifest_path):
                self.assertTrue(gui_support.GaugePulseCallback._needs_manual_animation(c))


if __name__ == "__main__":
    unittest.main()
