import importlib
import importlib.util
import os
import plistlib
import shutil
import subprocess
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


def _module_available(mod_name: str) -> bool:
    try:
        return importlib.util.find_spec(mod_name) is not None
    except ModuleNotFoundError:
        return False


def _install_platform_stubs():
    stubs = {}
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
        "markdown",
        "markdown2",
        "py_sip_xnu",
        "packaging",
        "packaging.version",
        "requests",
        "requests.adapters",
        "urllib3",
    ):
        if mod_name not in sys.modules and not _module_available(mod_name):
            stubs[mod_name] = _StubModule(mod_name)
    if "packaging" in stubs:
        stubs["packaging"].version = stubs["packaging.version"]
    if "requests" in stubs:
        stubs["requests"].adapters = stubs["requests.adapters"]
        stubs["requests.adapters"].HTTPAdapter = object
    if "wx" not in sys.modules and (not _module_available("wx") or not _module_available("wx.html2")):
        for mod_name in ("wx", "wx.html2", "wx.adv", "wx.lib", "wx.lib.agw", "wx.lib.agw.hyperlink"):
            stubs[mod_name] = _StubModule(mod_name)
        wx_mod = stubs["wx"]
        wx_mod.App = object
        wx_mod.Frame = object
        wx_mod.Dialog = object
        wx_mod.Window = object
        wx_mod.Event = object
        wx_mod.StaticText = object
        wx_mod.Button = object
        wx_mod.Choice = object
        wx_mod.Notebook = object
        wx_mod.DEFAULT_FRAME_STYLE = 0xFFFF
        wx_mod.RESIZE_BORDER = 0x1
        wx_mod.MAXIMIZE_BOX = 0x2
        wx_mod.OK = 0x4
        wx_mod.YES_NO = 0x8
        wx_mod.NO_DEFAULT = 0x10
        wx_mod.ICON_ERROR = 0x20
        wx_mod.ICON_WARNING = 0x40
        wx_mod.ICON_INFORMATION = 0x80
        wx_mod.ID_YES = 5103
        wx_mod.HORIZONTAL = 0x4
        wx_mod.html2 = stubs["wx.html2"]
        wx_mod.adv = stubs["wx.adv"]
        wx_mod.lib = stubs["wx.lib"]
        wx_mod.lib.agw = stubs["wx.lib.agw"]
        wx_mod.lib.agw.hyperlink = stubs["wx.lib.agw.hyperlink"]
    return stubs


_SAVED_MODULES = {}


def setUpModule():
    stubs = _install_platform_stubs()
    for name, mod in stubs.items():
        _SAVED_MODULES[name] = sys.modules.get(name)
        sys.modules[name] = mod


def tearDownModule():
    for name in list(sys.modules):
        if name == "bridgepatcher" or name.startswith("bridgepatcher."):
            sys.modules.pop(name, None)
    for name, old in _SAVED_MODULES.items():
        if old is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = old
    _SAVED_MODULES.clear()


def _completed(args, returncode=0, stdout=b"", stderr=b""):
    return subprocess.CompletedProcess(args=args, returncode=returncode, stdout=stdout, stderr=stderr)


class TestAuxiliaryKernelCollectionForceUsage(unittest.TestCase):
    def test_force_auxiliary_usage_tolerates_stopped_daemon_and_uses_rm_f(self):
        aux_mod = importlib.import_module("bridgepatcher.sys_patch.kernelcache.kernel_collection.auxiliary")
        aux = aux_mod.AuxiliaryKernelCollection("/System/Volumes/Update/mnt1")

        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            if args == ["/usr/bin/killall", "kernelmanagerd"]:
                return _completed(args, returncode=1, stdout=b"No matching processes were found\n")
            return _completed(args, returncode=0)

        with mock.patch.object(aux_mod.subprocess_wrapper, "run_as_root", side_effect=fake_run):
            self.assertTrue(aux._force_auxiliary_usage())

        self.assertEqual(
            calls,
            [
                ["/usr/bin/killall", "syspolicyd"],
                ["/usr/bin/killall", "kernelmanagerd"],
                ["/bin/rm", "-f", "/private/var/db/SystemPolicyConfiguration/KextPolicy"],
                ["/bin/rm", "-f", "/private/var/db/SystemPolicyConfiguration/KextPolicy-shm"],
                ["/bin/rm", "-f", "/private/var/db/SystemPolicyConfiguration/KextPolicy-wal"],
            ],
        )

    def test_force_auxiliary_usage_fails_on_real_killall_or_rm_error(self):
        aux_mod = importlib.import_module("bridgepatcher.sys_patch.kernelcache.kernel_collection.auxiliary")
        aux = aux_mod.AuxiliaryKernelCollection("/System/Volumes/Update/mnt1")

        def kill_perm_denied(args, **kwargs):
            if args == ["/usr/bin/killall", "syspolicyd"]:
                return _completed(args, returncode=1, stdout=b"killall: Operation not permitted\n")
            return _completed(args, returncode=0)

        with mock.patch.object(aux_mod.subprocess_wrapper, "run_as_root", side_effect=kill_perm_denied), \
             mock.patch.object(aux_mod.subprocess_wrapper, "log"):
            self.assertFalse(aux._force_auxiliary_usage())

        def rm_perm_denied(args, **kwargs):
            if args[:2] == ["/bin/rm", "-f"] and args[2].endswith("KextPolicy"):
                return _completed(args, returncode=1, stdout=b"rm: Operation not permitted\n")
            return _completed(args, returncode=0)

        with mock.patch.object(aux_mod.subprocess_wrapper, "run_as_root", side_effect=rm_perm_denied), \
             mock.patch.object(aux_mod.subprocess_wrapper, "log"):
            self.assertFalse(aux._force_auxiliary_usage())


class TestCleanAuxiliaryKC(unittest.TestCase):
    def test_clean_auxiliary_kc_removes_manifest_kexts_and_relocates_stale_kext_over_existing(self):
        support_mod = importlib.import_module("bridgepatcher.sys_patch.kernelcache.kernel_collection.support")
        patchsets_mod = importlib.import_module("bridgepatcher.sys_patch.patchsets")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ext_dir = root / "Library" / "Extensions"
            reloc_dir = root / "Library" / "Relocated Extensions"
            ext_dir.mkdir(parents=True)
            reloc_dir.mkdir(parents=True)

            # Manifest-tracked kexts to remove, plus an unrelated stock kext and a pre-2021 kext
            azul = ext_dir / "AppleIntelFramebufferAzul.kext"
            hd5000 = ext_dir / "AppleIntelHD5000Graphics.kext"
            highpoint = ext_dir / "HighPointIOP.kext"
            legacy_kext = ext_dir / "OldThirdParty.kext"
            existing_reloc = reloc_dir / "OldThirdParty.kext"
            for p in (azul, hd5000, highpoint, legacy_kext, existing_reloc):
                p.mkdir()
            # Pre-Oct-2021 timestamp triggers relocation (and overwrite of existing_reloc)
            os.utime(legacy_kext, (1_577_836_800, 1_577_836_800))

            manifest_file = root / "BridgePatcher.plist"
            manifest_file.write_bytes(plistlib.dumps({
                "BridgePatcher": "v4.0.0.2019000",
                "Custom Signature": False,
                "Intel Haswell": {
                    str(patchsets_mod.PatchType.OVERWRITE_SYSTEM_VOLUME): {
                        "/Library/Extensions": {
                            "AppleIntelFramebufferAzul.kext": "12.7.6-23.4",
                            "AppleIntelHD5000Graphics.kext": "12.7.6-23.4",
                        },
                        "/System/Library/Extensions": {
                            "AppleIntelHD5000GraphicsMTLDriver.bundle": "12.7.6-3802-24",
                        },
                    },
                },
            }))

            def fake_run_as_root(args, **kwargs):
                if args[:2] == ["/bin/rm", "-Rf"]:
                    shutil.rmtree(args[2], ignore_errors=True)
                elif args[:2] == ["/bin/mkdir", "-p"]:
                    Path(args[2]).mkdir(parents=True, exist_ok=True)
                elif args[0] == "/bin/mv":
                    shutil.move(args[1], args[2])
                return _completed(args, returncode=0)

            helper = support_mod.KernelCacheSupport(
                mount_location_data=str(root),
                detected_os=os_data_mod.os_data.sequoia.value,
                skip_root_kmutil_requirement=True,
            )
            with mock.patch.object(support_mod.utilities, "root_patch_manifest_path", return_value=manifest_file), \
                 mock.patch.object(support_mod.subprocess_wrapper, "run_as_root", side_effect=fake_run_as_root):
                removed = helper.clean_auxiliary_kc()

            self.assertEqual(sorted(removed), ["AppleIntelFramebufferAzul.kext", "AppleIntelHD5000Graphics.kext"])
            self.assertEqual(helper.relocated_kexts, ["OldThirdParty.kext"])
            self.assertFalse(azul.exists())
            self.assertFalse(hd5000.exists())
            self.assertTrue(highpoint.exists())
            self.assertFalse(legacy_kext.exists())
            self.assertTrue((reloc_dir / "OldThirdParty.kext").exists())

    @staticmethod
    def _write_test_kext(
        ext_dir: Path,
        name: str,
        bundle_id: str,
        *,
        executable: str | None = None,
        macho_bytes: bytes | None = None,
        mtime: int | None = None,
    ) -> Path:
        kext = ext_dir / name
        contents = kext / "Contents"
        contents.mkdir(parents=True, exist_ok=True)
        plist: dict = {
            "CFBundleIdentifier": bundle_id,
            "CFBundleVersion": "1.0.0",
            "CFBundlePackageType": "KEXT",
        }
        if executable:
            plist["CFBundleExecutable"] = executable
            macos_dir = contents / "MacOS"
            macos_dir.mkdir(exist_ok=True)
            (macos_dir / executable).write_bytes(macho_bytes or b"\xcf\xfa\xed\xfe\x07\x00\x00\x01")
        (contents / "Info.plist").write_bytes(plistlib.dumps(plist))
        if mtime is not None:
            os.utime(kext, (mtime, mtime))
        return kext

    def test_clean_auxiliary_kc_preserves_valid_pre_2021_signed_auxkc_and_loaded_kexts(self):
        support_mod = importlib.import_module("bridgepatcher.sys_patch.kernelcache.kernel_collection.support")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        old_mtime = 1_595_000_000  # July 2020 (before Oct 2021 cutoff)
        x86_64_macho = b"\xcf\xfa\xed\xfe\x07\x00\x00\x01"
        fat_arm64_x86_64 = (
            b"\xca\xfe\xba\xbe\x00\x00\x00\x02"
            + b"\x01\x00\x00\x0c" + b"\x00" * 16
            + b"\x01\x00\x00\x07" + b"\x00" * 16
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ext_dir = root / "Library" / "Extensions"
            ext_dir.mkdir(parents=True)

            energy = self._write_test_kext(
                ext_dir, "EnergyDriver.kext", "com.intel.driver.EnergyDriver",
                executable="EnergyDriver", macho_bytes=x86_64_macho, mtime=old_mtime,
            )
            satsmart = self._write_test_kext(
                ext_dir, "SATSMARTDriver.kext", "fi.dungeon.driver.SATSMARTDriver",
                executable="SATSMARTDriver", macho_bytes=fat_arm64_x86_64, mtime=old_mtime,
            )
            loaded = self._write_test_kext(
                ext_dir, "LoadedThirdParty.kext", "org.example.LoadedThirdParty",
                executable="LoadedThirdParty", macho_bytes=x86_64_macho, mtime=old_mtime,
            )
            codeless = self._write_test_kext(
                ext_dir, "CodelessSigned.kext", "org.example.CodelessSigned",
                executable=None, mtime=old_mtime,
            )

            # Mark SATSMARTDriver.kext as present in CurrentAuxKC instructions
            auxkc_plist = root / "private/var/db/KernelExtensionManagement/AuxKC/CurrentAuxKC/com.apple.kcgen.instructions.plist"
            auxkc_plist.parent.mkdir(parents=True)
            auxkc_plist.write_bytes(plistlib.dumps({
                "kextsToBuild": {
                    "0": {"bundlePathMainOS": "/Library/Extensions/SATSMARTDriver.kext"},
                }
            }))

            signed_names = {"EnergyDriver.kext", "CodelessSigned.kext"}

            def fake_codesign_check(path: Path) -> bool:
                return path.name in signed_names

            helper = support_mod.KernelCacheSupport(
                mount_location_data=str(root),
                detected_os=os_data_mod.os_data.tahoe.value,
                skip_root_kmutil_requirement=True,
            )
            with mock.patch.object(support_mod.utilities, "root_patch_manifest_path", return_value=None), \
                 mock.patch.object(support_mod.KernelCacheSupport, "_has_valid_developer_signature", side_effect=fake_codesign_check), \
                 mock.patch.object(helper, "_loaded_kext_bundle_ids", return_value={"org.example.LoadedThirdParty"}), \
                 mock.patch.object(support_mod.subprocess_wrapper, "run_as_root") as mock_root:
                removed = helper.clean_auxiliary_kc()

            self.assertEqual(removed, [])
            self.assertEqual(helper.relocated_kexts, [])
            for kext in (energy, satsmart, loaded, codeless):
                self.assertTrue(kext.exists(), f"{kext.name} should not have been relocated")
            self.assertFalse((root / "Library" / "Relocated Extensions").exists())
            mock_root.assert_not_called()

    def test_clean_auxiliary_kc_relocates_known_incompatible_orphaned_apple_and_broken_kexts(self):
        support_mod = importlib.import_module("bridgepatcher.sys_patch.kernelcache.kernel_collection.support")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        old_mtime = 1_577_836_800  # Jan 2020
        x86_64_macho = b"\xcf\xfa\xed\xfe\x07\x00\x00\x01"
        i386_macho = b"\xce\xfa\xed\xfe\x07\x00\x00\x00"
        arm64_only_macho = b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ext_dir = root / "Library" / "Extensions"
            ext_dir.mkdir(parents=True)

            # Known incompatible (relocated even with recent mtime and valid signature)
            self._write_test_kext(ext_dir, "NetUSB.kext", "com.kcodes.NetUSB", executable="NetUSB", macho_bytes=x86_64_macho)
            self._write_test_kext(ext_dir, "NVDAStartupWeb.kext", "com.nvidia.NVDAStartupWeb", executable="NVDAStartupWeb", macho_bytes=x86_64_macho)
            self._write_test_kext(ext_dir, "LegacyUSBInjector.kext", "com.dosdude1.LegacyUSBInjector")
            # Orphaned Apple kext left in /Library/Extensions
            self._write_test_kext(ext_dir, "OrphanedApple.kext", "com.apple.driver.AppleOrphaned")
            # Broken pre-2021 kexts: 32-bit only, arm64 only, dead symlink, unverified unsigned
            self._write_test_kext(ext_dir, "Legacy32Bit.kext", "org.example.Legacy32", executable="Legacy32", macho_bytes=i386_macho, mtime=old_mtime)
            self._write_test_kext(ext_dir, "ArmOnly.kext", "org.example.ArmOnly", executable="ArmOnly", macho_bytes=arm64_only_macho, mtime=old_mtime)
            (ext_dir / "DeadLink.kext").symlink_to(ext_dir / "NonExistentTarget.kext")
            self._write_test_kext(ext_dir, "UnsignedOld.kext", "org.example.UnsignedOld", executable="UnsignedOld", macho_bytes=x86_64_macho, mtime=old_mtime)
            # Valid pre-2021 signed kext that must be preserved
            valid_old = self._write_test_kext(ext_dir, "EnergyDriver.kext", "com.intel.driver.EnergyDriver", executable="EnergyDriver", macho_bytes=x86_64_macho, mtime=old_mtime)

            def fake_run_as_root(args, **kwargs):
                if args[:2] == ["/bin/rm", "-Rf"]:
                    shutil.rmtree(args[2], ignore_errors=True)
                elif args[:2] == ["/bin/mkdir", "-p"]:
                    Path(args[2]).mkdir(parents=True, exist_ok=True)
                elif args[0] == "/bin/mv":
                    shutil.move(args[1], args[2])
                return _completed(args, returncode=0)

            helper = support_mod.KernelCacheSupport(
                mount_location_data=str(root),
                detected_os=os_data_mod.os_data.tahoe.value,
                skip_root_kmutil_requirement=True,
            )
            with mock.patch.object(support_mod.utilities, "root_patch_manifest_path", return_value=None), \
                 mock.patch.object(support_mod.KernelCacheSupport, "_has_valid_developer_signature", side_effect=lambda p: p.name in {"NetUSB.kext", "EnergyDriver.kext"}), \
                 mock.patch.object(support_mod.subprocess_wrapper, "run_as_root", side_effect=fake_run_as_root):
                helper.clean_auxiliary_kc()

            expected_relocated = sorted([
                "ArmOnly.kext",
                "DeadLink.kext",
                "Legacy32Bit.kext",
                "LegacyUSBInjector.kext",
                "NVDAStartupWeb.kext",
                "NetUSB.kext",
                "OrphanedApple.kext",
                "UnsignedOld.kext",
            ])
            self.assertEqual(helper.relocated_kexts, expected_relocated)
            self.assertTrue(valid_old.exists())
            reloc_dir = root / "Library" / "Relocated Extensions"
            for name in expected_relocated:
                self.assertTrue((reloc_dir / name).exists() or (reloc_dir / name).is_symlink(), f"{name} missing in Relocated Extensions")

    def test_kmutil_diagnostics_and_codesign_helpers(self):
        support_mod = importlib.import_module("bridgepatcher.sys_patch.kernelcache.kernel_collection.support")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        helper = support_mod.KernelCacheSupport(
            mount_location_data="",
            detected_os=os_data_mod.os_data.tahoe.value,
            skip_root_kmutil_requirement=True,
        )
        dummy = Path("/Library/Extensions/Example.kext")

        with mock.patch.object(support_mod.subprocess, "run", return_value=_completed([], stdout="Dependencies: OK\n")):
            self.assertTrue(helper._is_loadable_via_kmutil(dummy))

        with mock.patch.object(
            support_mod.subprocess,
            "run",
            return_value=_completed([], stdout="Error: Unable to resolve dependencies: 'x' missing\n"),
        ):
            self.assertFalse(helper._is_loadable_via_kmutil(dummy))

        with mock.patch.object(support_mod.subprocess, "run", side_effect=subprocess.TimeoutExpired(["kmutil"], 15)):
            self.assertTrue(helper._is_loadable_via_kmutil(dummy))

        dev_id_info = (
            "Identifier=com.intel.driver.EnergyDriver\n"
            "Authority=Developer ID Application: Intel Corporation Apps (Z3W7R5649D)\n"
            "Authority=Developer ID Certification Authority\n"
            "Authority=Apple Root CA\n"
            "TeamIdentifier=Z3W7R5649D\n"
        )
        with mock.patch.object(
            support_mod.subprocess,
            "run",
            side_effect=[_completed([], returncode=0), _completed([], returncode=0, stdout=dev_id_info)],
        ) as mock_run:
            self.assertTrue(helper._has_valid_developer_signature(dummy))
        self.assertEqual(mock_run.call_args_list[1].args[0][:2], ["/usr/bin/codesign", "-dvv"])

        self_signed_info = (
            "Identifier=org.example.SelfSigned\n"
            "Authority=Developer ID Application: Fake Local Cert\n"
            "TeamIdentifier=FAKE123456\n"
        )
        with mock.patch.object(
            support_mod.subprocess,
            "run",
            side_effect=[_completed([], returncode=0), _completed([], returncode=0, stdout=self_signed_info)],
        ):
            self.assertFalse(helper._has_valid_developer_signature(dummy))

        adhoc_info = "Identifier=org.example.Adhoc\nSignature=adhoc\nTeamIdentifier=not set\n"
        with mock.patch.object(
            support_mod.subprocess,
            "run",
            side_effect=[_completed([], returncode=0), _completed([], returncode=0, stdout=adhoc_info)],
        ):
            self.assertFalse(helper._has_valid_developer_signature(dummy))

    def test_clean_auxiliary_kc_raises_on_rm_failure(self):
        support_mod = importlib.import_module("bridgepatcher.sys_patch.kernelcache.kernel_collection.support")
        patchsets_mod = importlib.import_module("bridgepatcher.sys_patch.patchsets")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ext_dir = root / "Library" / "Extensions"
            ext_dir.mkdir(parents=True)
            azul = ext_dir / "AppleIntelFramebufferAzul.kext"
            hd5000 = ext_dir / "AppleIntelHD5000Graphics.kext"
            azul.mkdir()
            hd5000.mkdir()

            manifest_file = root / "BridgePatcher.plist"
            manifest_file.write_bytes(plistlib.dumps({
                "Intel Haswell": {
                    str(patchsets_mod.PatchType.OVERWRITE_SYSTEM_VOLUME): {
                        "/Library/Extensions": {
                            "AppleIntelFramebufferAzul.kext": "12.7.6-23.4",
                            "AppleIntelHD5000Graphics.kext": "12.7.6-23.4",
                        },
                    },
                },
            }))

            attempted = []

            def fail_hd5000(args, **kwargs):
                attempted.append(args)
                if args[:2] == ["/bin/rm", "-Rf"] and args[2].endswith("AppleIntelHD5000Graphics.kext"):
                    return _completed(args, returncode=1, stdout=b"rm: Operation not permitted\n")
                if args[:2] == ["/bin/rm", "-Rf"]:
                    shutil.rmtree(args[2], ignore_errors=True)
                return _completed(args, returncode=0)

            helper = support_mod.KernelCacheSupport(
                mount_location_data=str(root),
                detected_os=os_data_mod.os_data.sequoia.value,
                skip_root_kmutil_requirement=True,
            )
            with mock.patch.object(support_mod.utilities, "root_patch_manifest_path", return_value=manifest_file), \
                 mock.patch.object(support_mod.subprocess_wrapper, "run_as_root", side_effect=fail_hd5000), \
                 mock.patch.object(support_mod.subprocess_wrapper, "log"):
                with self.assertRaises(RuntimeError) as ctx:
                    helper.clean_auxiliary_kc()

            self.assertIn("AppleIntelHD5000Graphics.kext", str(ctx.exception))
            self.assertFalse(azul.exists())
            self.assertTrue(hd5000.exists())
            self.assertEqual(len(attempted), 2)


class TestPatchAndUnpatchAuxKCRollback(unittest.TestCase):
    def _make_patcher(self, tmp: Path, *, skip_kdk: bool = True, os_ver: int = 24):
        sp = importlib.import_module("bridgepatcher.sys_patch.sys_patch")
        patcher = sp.PatchSysVolume.__new__(sp.PatchSysVolume)
        patcher.model = "MacBookPro11,4"
        patcher.constants = types.SimpleNamespace(
            detected_os=os_ver,
            wxpython_variant=False,
            root_patcher_succeeded=False,
            needs_to_open_preferences=False,
            payload_local_binaries_root_path=tmp / "Universal-Binaries",
            payload_path=tmp / "payloads",
            computer=types.SimpleNamespace(cpu=types.SimpleNamespace(leafs=["AVX2"])),
        )
        patcher.computer = patcher.constants.computer
        patcher.root_supports_snapshot = True
        patcher.mount_location = str(tmp / "mnt1")
        patcher.mount_location_data = str(tmp / "data")
        patcher.mount_extensions = f"{patcher.mount_location}/System/Library/Extensions"
        patcher.mount_application_support = f"{patcher.mount_location_data}/Library/Application Support"
        patcher.skip_root_kmutil_requirement = skip_kdk
        patcher.requires_kdk_caching = False
        patcher.requires_metallib_caching = False
        patcher.needs_kmutil_exemptions = False
        patcher.kdk_path = None
        patcher.metallib_path = None
        patcher._metallib_preflight_refresh_attempted = False
        patcher._installed_auxkc_kexts = []
        patcher._auxkc_rebuilt = False
        patcher._installed_coexistence_daemon = False
        patcher.failure_reason = ""
        patcher.restart_unsafe = False
        patcher.rollback_performed = False
        patcher.user_already_prompted = False
        patcher.patch_set_dictionary = {}
        patcher.mount_obj = mock.MagicMock()
        return sp, patcher

    def _seed_haswell_kext(self, root: Path, version_dir: str, kext_name: str):
        plist_path = root / version_dir / "System" / "Library" / "Extensions" / kext_name / "Contents" / "Info.plist"
        plist_path.parent.mkdir(parents=True, exist_ok=True)
        plist_path.write_bytes(plistlib.dumps({
            "CFBundleIdentifier": f"com.apple.driver.{kext_name.replace('.kext', '')}",
            "OSBundleRequired": "Root",
        }))

    def test_failed_snapshot_rolls_back_data_kexts_and_rebuilds_clean_auxkc(self):
        patchsets_mod = importlib.import_module("bridgepatcher.sys_patch.patchsets")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sp, patcher = self._make_patcher(root, skip_kdk=True, os_ver=os_data_mod.os_data.sequoia.value)
            ext_dir = Path(patcher.mount_location_data) / "Library" / "Extensions"
            ext_dir.mkdir(parents=True)
            stock_kext = ext_dir / "HighPointIOP.kext"
            stock_kext.mkdir()

            ub = patcher.constants.payload_local_binaries_root_path
            self._seed_haswell_kext(ub, "12.7.6-23.4", "AppleIntelFramebufferAzul.kext")
            self._seed_haswell_kext(ub, "12.7.6-23.4", "AppleIntelHD5000Graphics.kext")
            patcher.patch_set_dictionary = {
                "Intel Haswell": {
                    patchsets_mod.PatchType.OVERWRITE_SYSTEM_VOLUME: {
                        "/System/Library/Extensions": {
                            "AppleIntelFramebufferAzul.kext": "12.7.6-23.4",
                            "AppleIntelHD5000Graphics.kext": "12.7.6-23.4",
                        },
                    },
                },
            }

            def fake_install_new_file(src, dst, name, method):
                (Path(dst) / name).mkdir(parents=True, exist_ok=True)

            def fake_run_as_root(args, **kwargs):
                if args[:2] == ["/bin/rm", "-Rf"]:
                    shutil.rmtree(args[2], ignore_errors=True)
                return _completed(args, returncode=0)

            rebuild_calls = []

            class FakeRebuildKC:
                def __init__(self, os_version, mount_location, auxiliary_cache, auxiliary_cache_only):
                    self.args = (os_version, mount_location, auxiliary_cache, auxiliary_cache_only)

                def rebuild(self):
                    rebuild_calls.append((self.args, sorted(p.name for p in ext_dir.iterdir())))
                    return True

            with mock.patch.object(sp, "install_new_file", side_effect=fake_install_new_file), \
                 mock.patch.object(sp.subprocess_wrapper, "run_as_root", side_effect=fake_run_as_root), \
                 mock.patch.object(patcher, "_preflight_checks", side_effect=lambda p, _: p), \
                 mock.patch.object(patcher, "_write_patchset"), \
                 mock.patch.object(sp.kernelcache, "RebuildKernelCache", FakeRebuildKC), \
                 mock.patch.object(patcher, "_create_new_apfs_snapshot", return_value=False):
                patcher._patch_root_vol()

            self.assertFalse(patcher.constants.root_patcher_succeeded)
            self.assertTrue(patcher.rollback_performed)
            self.assertFalse(patcher.restart_unsafe)
            self.assertIn("APFS boot snapshot", patcher.failure_reason)
            self.assertFalse((ext_dir / "AppleIntelFramebufferAzul.kext").exists())
            self.assertFalse((ext_dir / "AppleIntelHD5000Graphics.kext").exists())
            self.assertTrue(stock_kext.exists())

            # First rebuild ran with the Haswell kexts; rollback rebuild ran
            # against the mounted root's untouched BootKC/SysKC after removing them.
            self.assertEqual(len(rebuild_calls), 2)
            self.assertEqual(rebuild_calls[0][0][1], patcher.mount_location)
            self.assertEqual(
                rebuild_calls[0][1],
                ["AppleIntelFramebufferAzul.kext", "AppleIntelHD5000Graphics.kext", "HighPointIOP.kext"],
            )
            self.assertEqual(rebuild_calls[1][0][1], patcher.mount_location)
            self.assertTrue(rebuild_calls[1][0][3])
            self.assertEqual(rebuild_calls[1][1], ["HighPointIOP.kext"])
            patcher.mount_obj.unmount.assert_called_once_with(ignore_errors=True)

    def test_successful_patch_keeps_installed_data_kexts_without_rollback(self):
        patchsets_mod = importlib.import_module("bridgepatcher.sys_patch.patchsets")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sp, patcher = self._make_patcher(root, skip_kdk=True, os_ver=os_data_mod.os_data.sequoia.value)
            ext_dir = Path(patcher.mount_location_data) / "Library" / "Extensions"
            ext_dir.mkdir(parents=True)

            ub = patcher.constants.payload_local_binaries_root_path
            self._seed_haswell_kext(ub, "12.7.6-23.4", "AppleIntelHD5000Graphics.kext")
            patcher.patch_set_dictionary = {
                "Intel Haswell": {
                    patchsets_mod.PatchType.OVERWRITE_SYSTEM_VOLUME: {
                        "/System/Library/Extensions": {
                            "AppleIntelHD5000Graphics.kext": "12.7.6-23.4",
                        },
                    },
                },
            }

            def fake_install_new_file(src, dst, name, method):
                (Path(dst) / name).mkdir(parents=True, exist_ok=True)

            with mock.patch.object(sp, "install_new_file", side_effect=fake_install_new_file), \
                 mock.patch.object(patcher, "_preflight_checks", side_effect=lambda p, _: p), \
                 mock.patch.object(patcher, "_write_patchset"), \
                 mock.patch.object(sp.kernelcache, "RebuildKernelCache") as mock_rebuild, \
                 mock.patch.object(patcher, "_create_new_apfs_snapshot", return_value=True):
                mock_rebuild.return_value.rebuild.return_value = True
                patcher._patch_root_vol()

            self.assertTrue(patcher.constants.root_patcher_succeeded)
            self.assertTrue((ext_dir / "AppleIntelHD5000Graphics.kext").exists())
            mock_rebuild.assert_called_once()

    def test_failed_rebuild_kernel_cache_still_rolls_back_auxkc(self):
        patchsets_mod = importlib.import_module("bridgepatcher.sys_patch.patchsets")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sp, patcher = self._make_patcher(root, skip_kdk=True, os_ver=os_data_mod.os_data.sequoia.value)
            ext_dir = Path(patcher.mount_location_data) / "Library" / "Extensions"
            ext_dir.mkdir(parents=True)

            ub = patcher.constants.payload_local_binaries_root_path
            self._seed_haswell_kext(ub, "12.7.6-23.4", "AppleIntelHD5000Graphics.kext")
            patcher.patch_set_dictionary = {
                "Intel Haswell": {
                    patchsets_mod.PatchType.OVERWRITE_SYSTEM_VOLUME: {
                        "/System/Library/Extensions": {
                            "AppleIntelHD5000Graphics.kext": "12.7.6-23.4",
                        },
                    },
                },
            }

            def fake_install_new_file(src, dst, name, method):
                (Path(dst) / name).mkdir(parents=True, exist_ok=True)

            def fake_run_as_root(args, **kwargs):
                if args[:2] == ["/bin/rm", "-Rf"]:
                    shutil.rmtree(args[2], ignore_errors=True)
                return _completed(args, returncode=0)

            rebuild_mount_locations = []

            class FakeRebuildKC:
                def __init__(self, os_version, mount_location, auxiliary_cache, auxiliary_cache_only):
                    self.mount_location = mount_location

                def rebuild(self):
                    rebuild_mount_locations.append(self.mount_location)
                    # Simulate kmutil writing AuxKC and _force_auxiliary_usage failing on the first call
                    return len(rebuild_mount_locations) > 1

            with mock.patch.object(sp, "install_new_file", side_effect=fake_install_new_file), \
                 mock.patch.object(sp.subprocess_wrapper, "run_as_root", side_effect=fake_run_as_root), \
                 mock.patch.object(patcher, "_preflight_checks", side_effect=lambda p, _: p), \
                 mock.patch.object(patcher, "_write_patchset"), \
                 mock.patch.object(sp.kernelcache, "RebuildKernelCache", FakeRebuildKC), \
                 mock.patch.object(patcher, "_create_new_apfs_snapshot") as mock_snap:
                patcher._patch_root_vol()

            mock_snap.assert_not_called()
            self.assertFalse((ext_dir / "AppleIntelHD5000Graphics.kext").exists())
            self.assertEqual(rebuild_mount_locations, [patcher.mount_location, patcher.mount_location])

    def test_exception_mid_patchset_removes_partial_kext_without_rebuilding_auxkc(self):
        patchsets_mod = importlib.import_module("bridgepatcher.sys_patch.patchsets")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sp, patcher = self._make_patcher(root, skip_kdk=True, os_ver=os_data_mod.os_data.sequoia.value)
            ext_dir = Path(patcher.mount_location_data) / "Library" / "Extensions"
            ext_dir.mkdir(parents=True)

            ub = patcher.constants.payload_local_binaries_root_path
            self._seed_haswell_kext(ub, "12.7.6-23.4", "AppleIntelFramebufferAzul.kext")
            self._seed_haswell_kext(ub, "12.7.6-23.4", "AppleIntelHD5000Graphics.kext")
            patcher.patch_set_dictionary = {
                "Intel Haswell": {
                    patchsets_mod.PatchType.OVERWRITE_SYSTEM_VOLUME: {
                        "/System/Library/Extensions": {
                            "AppleIntelFramebufferAzul.kext": "12.7.6-23.4",
                            "AppleIntelHD5000Graphics.kext": "12.7.6-23.4",
                        },
                    },
                },
            }

            def failing_install(src, dst, name, method):
                (Path(dst) / name).mkdir(parents=True, exist_ok=True)
                if name == "AppleIntelHD5000Graphics.kext":
                    raise RuntimeError("simulated copy failure")

            def fake_run_as_root(args, **kwargs):
                if args[:2] == ["/bin/rm", "-Rf"]:
                    shutil.rmtree(args[2], ignore_errors=True)
                return _completed(args, returncode=0)

            with mock.patch.object(sp, "install_new_file", side_effect=failing_install), \
                 mock.patch.object(sp.subprocess_wrapper, "run_as_root", side_effect=fake_run_as_root), \
                 mock.patch.object(patcher, "_preflight_checks", side_effect=lambda p, _: p), \
                 mock.patch.object(sp.kernelcache, "RebuildKernelCache") as mock_rebuild:
                patcher._patch_root_vol()

            self.assertFalse(patcher.constants.root_patcher_succeeded)
            self.assertTrue(patcher.rollback_performed)
            self.assertFalse(patcher.restart_unsafe)
            self.assertIn("simulated copy failure", patcher.failure_reason)
            self.assertFalse((ext_dir / "AppleIntelFramebufferAzul.kext").exists())
            self.assertFalse((ext_dir / "AppleIntelHD5000Graphics.kext").exists())
            mock_rebuild.assert_not_called()
            patcher.mount_obj.unmount.assert_called_once_with(ignore_errors=True)

    def test_unpatch_cleans_before_manifest_removal_rebuilds_auxkc_and_unmounts(self):
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sp, patcher = self._make_patcher(root, skip_kdk=True, os_ver=os_data_mod.os_data.sequoia.value)
            mounted_manifest = Path(patcher.mount_location) / "System" / "Library" / "CoreServices" / sp.PATCHSET_FILENAME
            mounted_manifest.parent.mkdir(parents=True)
            mounted_manifest.write_bytes(b"manifest")

            events = []

            class FakeKCSupport:
                def __init__(self, *args, **kwargs):
                    pass

                def clean_auxiliary_kc(self):
                    events.append(("clean_auxkc", mounted_manifest.exists()))
                    return ["AppleIntelHD5000Graphics.kext"]

            class FakeRebuildKC:
                def __init__(self, os_version, mount_location, auxiliary_cache, auxiliary_cache_only):
                    self.args = (os_version, mount_location, auxiliary_cache, auxiliary_cache_only)

                def rebuild(self):
                    events.append(("rebuild_auxkc", self.args))
                    return True

            def fake_run_as_root(args, **kwargs):
                if args[:2] == ["/bin/rm", "-f"] and args[2] == str(mounted_manifest):
                    mounted_manifest.unlink(missing_ok=True)
                    events.append(("rm_manifest", args[2]))
                return _completed(args, returncode=0)

            with mock.patch.object(sp.APFSSnapshot, "revert_snapshot", return_value=True), \
                 mock.patch.object(sp.utilities, "root_patch_manifest_path", return_value=None), \
                 mock.patch.object(patcher, "_clean_skylight_plugins"), \
                 mock.patch.object(patcher, "_clean_coexistence_daemon"), \
                 mock.patch.object(patcher, "_delete_nonmetal_enforcement"), \
                 mock.patch.object(patcher, "_delete_nonmetal_defaults"), \
                 mock.patch.object(sp.kernelcache, "KernelCacheSupport", FakeKCSupport), \
                 mock.patch.object(sp.kernelcache, "RebuildKernelCache", FakeRebuildKC), \
                 mock.patch.object(sp.subprocess_wrapper, "run_as_root", side_effect=fake_run_as_root):
                patcher._unpatch_root_vol()

            self.assertTrue(patcher.constants.root_patcher_succeeded)
            self.assertFalse(mounted_manifest.exists())
            self.assertEqual(
                events,
                [
                    ("clean_auxkc", True),
                    ("rebuild_auxkc", (os_data_mod.os_data.sequoia.value, patcher.mount_location, False, True)),
                    ("rm_manifest", str(mounted_manifest)),
                ],
            )
            patcher.mount_obj.unmount.assert_called_once_with(ignore_errors=True)

    def test_unpatch_skips_auxkc_rebuild_on_kdk_macs_and_still_unmounts(self):
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sp, patcher = self._make_patcher(root, skip_kdk=False, os_ver=os_data_mod.os_data.sequoia.value)

            with mock.patch.object(sp.APFSSnapshot, "revert_snapshot", return_value=True), \
                 mock.patch.object(sp.utilities, "root_patch_manifest_path", return_value=None), \
                 mock.patch.object(patcher, "_clean_skylight_plugins"), \
                 mock.patch.object(patcher, "_clean_coexistence_daemon"), \
                 mock.patch.object(patcher, "_delete_nonmetal_enforcement"), \
                 mock.patch.object(patcher, "_delete_nonmetal_defaults"), \
                 mock.patch.object(sp.kernelcache, "KernelCacheSupport") as mock_support, \
                 mock.patch.object(sp.kernelcache, "RebuildKernelCache") as mock_rebuild, \
                 mock.patch.object(sp.subprocess_wrapper, "run_as_root", return_value=_completed([], 0)):
                mock_support.return_value.clean_auxiliary_kc.return_value = []
                patcher._unpatch_root_vol()

            self.assertTrue(patcher.constants.root_patcher_succeeded)
            mock_rebuild.assert_not_called()
            patcher.mount_obj.unmount.assert_called_once_with(ignore_errors=True)

    def test_unpatch_respects_installed_manifest_kdk_status(self):
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Current detection says KDK-less, but installed manifest used a KDK:
            # mnt1 holds the patched BootKC/SysKC, so AuxKC must not be rebuilt against it.
            sp, patcher = self._make_patcher(root, skip_kdk=True, os_ver=os_data_mod.os_data.sequoia.value)
            manifest_file = root / "BridgePatcher.plist"
            manifest_file.write_bytes(plistlib.dumps({
                "Kernel Debug Kit Used": "/Library/Developer/KDKs/KDK_15.8.3.kdk",
            }))

            with mock.patch.object(sp.APFSSnapshot, "revert_snapshot", return_value=True), \
                 mock.patch.object(sp.utilities, "root_patch_manifest_path", return_value=manifest_file), \
                 mock.patch.object(patcher, "_clean_skylight_plugins"), \
                 mock.patch.object(patcher, "_clean_coexistence_daemon"), \
                 mock.patch.object(patcher, "_delete_nonmetal_enforcement"), \
                 mock.patch.object(patcher, "_delete_nonmetal_defaults"), \
                 mock.patch.object(sp.kernelcache, "KernelCacheSupport") as mock_support, \
                 mock.patch.object(sp.kernelcache, "RebuildKernelCache") as mock_rebuild, \
                 mock.patch.object(sp.subprocess_wrapper, "run_as_root", return_value=_completed([], 0)):
                mock_support.return_value.clean_auxiliary_kc.return_value = []
                patcher._unpatch_root_vol()

            self.assertTrue(patcher.constants.root_patcher_succeeded)
            mock_rebuild.assert_not_called()

    def test_write_patchset_raises_on_copy_failure_and_skips_when_generator_returns_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sp, patcher = self._make_patcher(root)
            patcher.constants.payload_path.mkdir(parents=True)
            (patcher.constants.payload_path / sp.PATCHSET_FILENAME).write_bytes(b"plist")
            dest_dir = Path(patcher.mount_location) / "System" / "Library" / "CoreServices"
            dest_dir.mkdir(parents=True)

            with mock.patch.object(sp.sys_patch_helpers.SysPatchHelpers, "generate_patchset_plist", return_value=False), \
                 mock.patch.object(sp.subprocess_wrapper, "run_as_root_and_verify") as mock_run:
                patcher._write_patchset({"Intel Haswell": {}})
                mock_run.assert_not_called()

            with mock.patch.object(sp.sys_patch_helpers.SysPatchHelpers, "generate_patchset_plist", return_value=True), \
                 mock.patch.object(sp, "generate_copy_arguments", return_value=["/bin/cp", "a", "b"]), \
                 mock.patch.object(sp.subprocess_wrapper, "run_as_root_and_verify", side_effect=RuntimeError("cp failed")):
                with self.assertRaises(RuntimeError):
                    patcher._write_patchset({"Intel Haswell": {}})

    def test_start_patch_resyncs_kdk_flags_from_fresh_detection(self):
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")
        patchsets_mod = importlib.import_module("bridgepatcher.sys_patch.patchsets")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sp, patcher = self._make_patcher(root, skip_kdk=True, os_ver=os_data_mod.os_data.sequoia.value)
            # Simulate stale offline hardware_details (KDK not required), then fresh online detection requiring KDK
            fake_detect = mock.MagicMock()
            fake_detect.device_properties = {
                patchsets_mod.HardwarePatchsetSettings.KERNEL_DEBUG_KIT_REQUIRED: True,
                patchsets_mod.HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_REQUIRED: True,
                patchsets_mod.HardwarePatchsetValidation.T2_SSV_PROTECTED: False,
            }
            fake_detect.patches = {"AMD Legacy GCN": {}}
            fake_detect.can_patch = False

            with mock.patch.object(sp, "HardwarePatchsetDetection", return_value=fake_detect):
                patcher._start_patch()

            self.assertFalse(patcher.skip_root_kmutil_requirement)
            self.assertTrue(patcher.requires_kdk_caching)
            self.assertTrue(patcher.requires_metallib_caching)


class TestElevatedOverlayAndSupportFixes(unittest.TestCase):
    def test_add_auxkc_support_falls_back_to_elevated_copy_on_permission_error(self):
        support_mod = importlib.import_module("bridgepatcher.sys_patch.kernelcache.kernel_collection.support")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plist_path = root / "AppleIntelFramebufferAzul.kext" / "Contents" / "Info.plist"
            plist_path.parent.mkdir(parents=True)
            plist_path.write_bytes(plistlib.dumps({
                "CFBundleIdentifier": "com.apple.driver.AppleIntelFramebufferAzul",
                "OSBundleRequired": "Safe Boot",
            }))

            copied_staging_dirs = []

            def fake_elevated_cp(args, **kwargs):
                self.assertEqual(args[0], "/bin/cp")
                self.assertEqual(args[2], str(plist_path))
                copied_staging_dirs.append(Path(args[1]).parent)
                shutil.copy2(args[1], args[2])

            real_open = Path.open

            def deny_write(path_self, mode="r", *args, **kwargs):
                if path_self == plist_path and "w" in mode:
                    raise PermissionError("root-owned Universal-Binaries.dmg overlay")
                return real_open(path_self, mode, *args, **kwargs)

            helper = support_mod.KernelCacheSupport(
                mount_location_data=str(root / "data"),
                detected_os=os_data_mod.os_data.sequoia.value,
                skip_root_kmutil_requirement=True,
            )
            with mock.patch.object(Path, "open", deny_write), \
                 mock.patch.object(support_mod.subprocess_wrapper, "run_as_root_and_verify", side_effect=fake_elevated_cp):
                dest = helper.add_auxkc_support(
                    "AppleIntelFramebufferAzul.kext",
                    str(root),
                    "/System/Library/Extensions",
                    "/System/Volumes/Update/mnt1/System/Library/Extensions",
                )

            self.assertEqual(dest, f"{root / 'data'}/Library/Extensions")
            updated = plistlib.loads(plist_path.read_bytes())
            self.assertEqual(updated["OSBundleRequired"], "Auxiliary")
            self.assertEqual(len(copied_staging_dirs), 1)
            self.assertFalse(copied_staging_dirs[0].exists())

    def test_check_kexts_needs_authentication_respects_mount_location_data_and_handles_corrupt_plist(self):
        support_mod = importlib.import_module("bridgepatcher.sys_patch.kernelcache.kernel_collection.support")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            instr = root / "private/var/db/KernelExtensionManagement/AuxKC/CurrentAuxKC/com.apple.kcgen.instructions.plist"
            instr.parent.mkdir(parents=True)
            instr.write_bytes(plistlib.dumps({
                "kextsToBuild": {
                    "0": {"bundlePathMainOS": "/Library/Extensions/AppleIntelHD5000Graphics.kext"},
                }
            }))

            helper = support_mod.KernelCacheSupport(
                mount_location_data=str(root),
                detected_os=os_data_mod.os_data.sequoia.value,
                skip_root_kmutil_requirement=True,
            )
            self.assertFalse(helper.check_kexts_needs_authentication("AppleIntelHD5000Graphics.kext"))
            self.assertTrue(helper.check_kexts_needs_authentication("AppleIntelFramebufferAzul.kext"))

            instr.write_bytes(b"not a valid plist")
            self.assertTrue(helper.check_kexts_needs_authentication("AppleIntelHD5000Graphics.kext"))

    def test_snb_board_id_patch_falls_back_to_elevated_copy_on_permission_error(self):
        helpers_mod = importlib.import_module("bridgepatcher.sys_patch.sys_patch_helpers")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_path = root / "10.13.6/System/Library/Extensions/AppleIntelSNBGraphicsFB.kext/Contents/MacOS/AppleIntelSNBGraphicsFB"
            bin_path.parent.mkdir(parents=True)
            bin_path.write_bytes(b"PREFIXMac-94245B3640C91C81SUFFIX")

            c = types.SimpleNamespace(
                computer=types.SimpleNamespace(reported_board_id="Mac-1111111111111111", gpus=[]),
                sandy_board_id_stock=["Mac-94245B3640C91C81"],
            )
            helper = helpers_mod.SysPatchHelpers(c)

            def fake_elevated_cp(args, **kwargs):
                shutil.copy2(args[1], args[2])

            real_open = open

            def deny_write(file, mode="r", *args, **kwargs):
                if Path(file) == bin_path and "w" in mode:
                    raise PermissionError("root-owned Universal-Binaries.dmg overlay")
                return real_open(file, mode, *args, **kwargs)

            with mock.patch.object(helpers_mod.generate_smbios, "determine_best_board_id_for_sandy", return_value="Mac-94245B3640C91C81"), \
                 mock.patch("builtins.open", side_effect=deny_write), \
                 mock.patch.object(helpers_mod.subprocess_wrapper, "run_as_root_and_verify", side_effect=fake_elevated_cp):
                helper.snb_board_id_patch(str(root))

            self.assertEqual(bin_path.read_bytes(), b"PREFIXMac-1111111111111111SUFFIX")

    def test_generate_patchset_plist_falls_back_to_elevated_copy_on_permission_error(self):
        helpers_mod = importlib.import_module("bridgepatcher.sys_patch.sys_patch_helpers")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload_dir = root / "payloads"
            payload_dir.mkdir()
            target_file = payload_dir / "BridgePatcher.plist"
            tmp_file = target_file.with_suffix(".plist.tmp")

            c = types.SimpleNamespace(
                payload_path=payload_dir,
                payload_local_binaries_root_path=payload_dir / "Universal-Binaries",
                patcher_version="4.0.0",
                patcher_support_pkg_version="2.0.12",
                commit_info=("main", "2026-01-01", "https://example.invalid/commit"),
                detected_os=24,
                detected_os_minor=8,
                detected_os_build="24G419",
            )
            helper = helpers_mod.SysPatchHelpers(c)

            def fake_elevated_cp(args, **kwargs):
                shutil.copy2(args[1], args[2])

            real_open = Path.open

            def deny_tmp_write(path_self, mode="r", *args, **kwargs):
                if path_self == tmp_file and "w" in mode:
                    raise PermissionError("root-owned payloads.dmg overlay")
                return real_open(path_self, mode, *args, **kwargs)

            with mock.patch.object(helpers_mod, "get_disabled_patchsets", return_value=[]), \
                 mock.patch.object(Path, "open", deny_tmp_write), \
                 mock.patch.object(helpers_mod.subprocess_wrapper, "run_as_root_and_verify", side_effect=fake_elevated_cp):
                ok = helper.generate_patchset_plist({"Intel Haswell": {}}, "BridgePatcher.plist", None, None)

            self.assertTrue(ok)
            written = plistlib.loads(target_file.read_bytes())
            self.assertIn("Intel Haswell", written)


class TestFileUtilitiesAndKDKMergeAndMountFixes(unittest.TestCase):
    def test_install_new_file_raises_on_mkdir_failure_and_handles_dangling_symlinks(self):
        files_mod = importlib.import_module("bridgepatcher.sys_patch.utilities.files")
        patchsets_mod = importlib.import_module("bridgepatcher.sys_patch.patchsets.base")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir = root / "src"
            src_dir.mkdir()
            (src_dir / "foo.dylib").write_bytes(b"new-bytes")

            missing_dest = root / "nonexistent/nested"
            with mock.patch.object(files_mod.subprocess_wrapper, "run_as_root_and_verify", side_effect=RuntimeError("mkdir failed")):
                with self.assertRaises(RuntimeError):
                    files_mod.install_new_file(
                        str(src_dir), str(missing_dest), "foo.dylib", patchsets_mod.PatchType.OVERWRITE_SYSTEM_VOLUME
                    )

            # Dangling symlink at destination must be removed before copy and removed by remove_file()
            dest_dir = root / "dst"
            dest_dir.mkdir()
            dangling = dest_dir / "foo.dylib"
            dangling.symlink_to(root / "does-not-exist")

            recorded = []

            def fake_run_verified(args, **kwargs):
                recorded.append(args)
                if args[0] == "/bin/rm":
                    Path(args[-1]).unlink()
                elif args[0] == "/bin/cp":
                    shutil.copy2(args[-2], Path(args[-1]) / Path(args[-2]).name)

            with mock.patch.object(files_mod.subprocess_wrapper, "run_as_root_and_verify", side_effect=fake_run_verified), \
                 mock.patch.object(files_mod, "generate_copy_arguments", return_value=["/bin/cp", str(src_dir / "foo.dylib"), str(dest_dir)]):
                files_mod.install_new_file(
                    str(src_dir), str(dest_dir), "foo.dylib", patchsets_mod.PatchType.OVERWRITE_SYSTEM_VOLUME
                )

            self.assertIn(["/bin/rm", str(dangling)], recorded)
            self.assertEqual(dangling.read_bytes(), b"new-bytes")

            # remove_file() removes dangling symlinks and fix_permissions() uses -h on symlinks
            dangling2 = dest_dir / "bar.dylib"
            dangling2.symlink_to(root / "still-missing")
            rm_calls = []
            with mock.patch.object(files_mod.subprocess_wrapper, "run_as_root_and_verify", side_effect=lambda a, **k: rm_calls.append(a)):
                files_mod.remove_file(str(dest_dir), "bar.dylib")
                files_mod.fix_permissions(dangling2)
            self.assertEqual(rm_calls[0], ["/bin/rm", str(dangling2)])
            self.assertEqual(rm_calls[1], ["/bin/chmod", "-h", "755", str(dangling2)])
            self.assertEqual(rm_calls[2], ["/usr/sbin/chown", "-h", "root:wheel", str(dangling2)])

    def test_kdk_merge_raises_on_nonzero_rsync_and_restores_hid_cs_in_place(self):
        kdk_merge_mod = importlib.import_module("bridgepatcher.sys_patch.utilities.kdk_merge")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mnt = root / "mnt1"
            libkern = mnt / "System/Library/Extensions/System.kext/PlugIns/Libkern.kext/Libkern"
            libkern.parent.mkdir(parents=True)
            libkern.write_bytes(b"already-there")

            c = types.SimpleNamespace(payload_path=root / "payloads")
            c.payload_path.mkdir()
            merger = kdk_merge_mod.KernelDebugKitMerge(c, str(mnt), skip_root_kmutil_requirement=False)

            with mock.patch.object(kdk_merge_mod.subprocess_wrapper, "run_as_root", return_value=_completed(["rsync"], 23, b"disk full")), \
                 mock.patch.object(kdk_merge_mod.subprocess_wrapper, "log"):
                with self.assertRaises(Exception):
                    merger._merge_kdk(str(root / "KDK.kdk"))

            # Verify _backup_hid_cs / _restore_hid_cs does not nest .bak inside _CodeSignature
            cs_dir = mnt / "System/Library/Extensions/IOHIDFamily.kext/Contents/PlugIns/IOHIDEventDriver.kext/Contents/_CodeSignature"
            cs_dir.mkdir(parents=True)
            (cs_dir / "CodeResources").write_text("original-cs")

            def real_fs_cmd(args, **kwargs):
                if args[:2] == ["/bin/rm", "-rf"]:
                    shutil.rmtree(args[2], ignore_errors=True)
                elif args[:2] == ["/bin/mkdir", "-p"]:
                    Path(args[2]).mkdir(parents=True, exist_ok=True)
                elif args[0] == "/bin/cp":
                    subprocess.run(["/bin/cp", "-R", args[-2], args[-1]], check=True)
                return _completed(args, 0)

            with mock.patch.object(kdk_merge_mod.subprocess_wrapper, "run_as_root", side_effect=real_fs_cmd):
                merger._backup_hid_cs()
                (cs_dir / "CodeResources").write_text("kdk-overwritten-cs")
                merger._restore_hid_cs()

            self.assertEqual((cs_dir / "CodeResources").read_text(), "original-cs")
            self.assertFalse((cs_dir / "IOHIDEventDriver_CodeSignature.bak").exists())

            # If restoring _CodeSignature fails, raise and preserve the backup directory
            backup_dir = c.payload_path / "IOHIDEventDriver_CodeSignature.bak"
            backup_dir.mkdir()
            (backup_dir / "CodeResources").write_text("backup-cs")

            def fail_restore_cp(args, **kwargs):
                if args[0] == "/bin/cp":
                    return _completed(args, 1, b"cp: No space left on device\n")
                return real_fs_cmd(args, **kwargs)

            with mock.patch.object(kdk_merge_mod.subprocess_wrapper, "run_as_root", side_effect=fail_restore_cp), \
                 mock.patch.object(kdk_merge_mod.subprocess_wrapper, "log"):
                with self.assertRaises(Exception):
                    merger._restore_hid_cs()
            self.assertTrue(backup_dir.exists())

    def test_snapshot_revert_and_mount_return_failure_cleanly_without_sys_exit(self):
        snap_mod = importlib.import_module("bridgepatcher.sys_patch.mount.snapshot")
        mount_mod = importlib.import_module("bridgepatcher.sys_patch.mount.mount")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        snap = snap_mod.APFSSnapshot(os_data_mod.os_data.sequoia.value, "/System/Volumes/Update/mnt1")
        with mock.patch.object(snap_mod.subprocess_wrapper, "run_as_root", return_value=_completed(["bless"], 1, b"bless error")), \
             mock.patch.object(snap_mod.subprocess_wrapper, "log"):
            self.assertFalse(snap.revert_snapshot())

        diskutil_plist = plistlib.dumps({"DeviceIdentifier": "disk3s1s10", "APFSSnapshot": True})
        with mock.patch.object(mount_mod.subprocess, "run", return_value=_completed(["diskutil"], 0, diskutil_plist)):
            rvm = mount_mod.RootVolumeMount(os_data_mod.os_data.sequoia.value)
        self.assertEqual(rvm.root_volume_identifier, "disk3s1")

        with mock.patch.object(mount_mod.Path, "exists", return_value=False), \
             mock.patch.object(mount_mod.subprocess_wrapper, "run_as_root", return_value=_completed(["mount"], 1, b"denied")), \
             mock.patch.object(mount_mod.subprocess_wrapper, "log"):
            self.assertIsNone(rvm.mount())


class TestRestartSafetyAndGuiFailureUX(unittest.TestCase):
    def _make_patcher(self, tmp: Path, *, skip_kdk: bool = True, os_ver: int = 24):
        return TestPatchAndUnpatchAuxKCRollback()._make_patcher(tmp, skip_kdk=skip_kdk, os_ver=os_ver)

    def test_failed_auxkc_rollback_marks_restart_unsafe(self):
        patchsets_mod = importlib.import_module("bridgepatcher.sys_patch.patchsets")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sp, patcher = self._make_patcher(root, skip_kdk=True, os_ver=os_data_mod.os_data.sequoia.value)
            ext_dir = Path(patcher.mount_location_data) / "Library" / "Extensions"
            ext_dir.mkdir(parents=True)

            ub = patcher.constants.payload_local_binaries_root_path
            TestPatchAndUnpatchAuxKCRollback()._seed_haswell_kext(ub, "12.7.6-23.4", "AppleIntelHD5000Graphics.kext")
            patcher.patch_set_dictionary = {
                "Intel Haswell": {
                    patchsets_mod.PatchType.OVERWRITE_SYSTEM_VOLUME: {
                        "/System/Library/Extensions": {
                            "AppleIntelHD5000Graphics.kext": "12.7.6-23.4",
                        },
                    },
                },
            }

            def fake_install(src, dst, name, method):
                (Path(dst) / name).mkdir(parents=True, exist_ok=True)

            def fake_run_as_root(args, **kwargs):
                if args[:2] == ["/bin/rm", "-Rf"]:
                    shutil.rmtree(args[2], ignore_errors=True)
                return _completed(args, 0)

            call_count = {"n": 0}

            class FailingRollbackKC:
                def __init__(self, *args, **kwargs):
                    pass

                def rebuild(self):
                    call_count["n"] += 1
                    # First build succeeds, rollback AuxKC rebuild fails
                    return call_count["n"] == 1

            with mock.patch.object(sp, "install_new_file", side_effect=fake_install), \
                 mock.patch.object(sp.subprocess_wrapper, "run_as_root", side_effect=fake_run_as_root), \
                 mock.patch.object(patcher, "_preflight_checks", side_effect=lambda p, _: p), \
                 mock.patch.object(patcher, "_write_patchset"), \
                 mock.patch.object(sp.kernelcache, "RebuildKernelCache", FailingRollbackKC), \
                 mock.patch.object(patcher, "_create_new_apfs_snapshot", return_value=False):
                patcher._patch_root_vol()

            self.assertFalse(patcher.constants.root_patcher_succeeded)
            self.assertTrue(patcher.rollback_performed)
            self.assertTrue(patcher.restart_unsafe)

    def test_unpatch_auxkc_rebuild_failure_marks_failed_and_restart_unsafe(self):
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sp, patcher = self._make_patcher(root, skip_kdk=True, os_ver=os_data_mod.os_data.sequoia.value)

            with mock.patch.object(sp.APFSSnapshot, "revert_snapshot", return_value=True), \
                 mock.patch.object(sp.utilities, "root_patch_manifest_path", return_value=None), \
                 mock.patch.object(patcher, "_clean_skylight_plugins"), \
                 mock.patch.object(patcher, "_clean_coexistence_daemon"), \
                 mock.patch.object(patcher, "_delete_nonmetal_enforcement"), \
                 mock.patch.object(patcher, "_delete_nonmetal_defaults"), \
                 mock.patch.object(sp.kernelcache, "KernelCacheSupport") as mock_support, \
                 mock.patch.object(sp.kernelcache, "RebuildKernelCache") as mock_rebuild:
                mock_support.return_value.clean_auxiliary_kc.return_value = ["AppleIntelHD5000Graphics.kext"]
                mock_rebuild.return_value.rebuild.return_value = False
                patcher._unpatch_root_vol()

            self.assertFalse(patcher.constants.root_patcher_succeeded)
            self.assertTrue(patcher.restart_unsafe)
            self.assertIn("Auxiliary Kernel Collection", patcher.failure_reason)
            patcher.mount_obj.unmount.assert_called_once_with(ignore_errors=True)

    def test_unpatch_bless_failure_keeps_restart_safe(self):
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sp, patcher = self._make_patcher(root, skip_kdk=True, os_ver=os_data_mod.os_data.sequoia.value)

            with mock.patch.object(sp.APFSSnapshot, "revert_snapshot", return_value=False):
                patcher._unpatch_root_vol()

            self.assertFalse(patcher.constants.root_patcher_succeeded)
            self.assertFalse(patcher.restart_unsafe)
            self.assertIn("APFS snapshot", patcher.failure_reason)
            patcher.mount_obj.unmount.assert_called_once_with(ignore_errors=True)

    def test_gui_download_failure_returns_to_main_menu_without_sys_exit(self):
        gui_mod = importlib.import_module("bridgepatcher.wx_gui.gui_sys_patch_start")
        patchsets_mod = importlib.import_module("bridgepatcher.sys_patch.patchsets")

        frame = gui_mod.SysPatchStartFrame.__new__(gui_mod.SysPatchStartFrame)
        frame.title = "BridgePatcher"
        frame.constants = types.SimpleNamespace(thread_sleep_interval=0.0, root_patcher_succeeded=False)
        frame.frame_modal = None
        frame.modal_title = None
        frame.return_button = None
        frame.reveal_log_button = None
        frame._last_patcher = None
        frame._internal_error = ""
        frame.patches = {
            patchsets_mod.HardwarePatchsetSettings.KERNEL_DEBUG_KIT_REQUIRED: True,
            patchsets_mod.HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_REQUIRED: False,
            patchsets_mod.HardwarePatchsetValidation.T2_SSV_PROTECTED: False,
        }

        with mock.patch.object(gui_mod.gui_support, "PayloadMount") as mock_pm, \
             mock.patch.object(frame, "_kdk_download", return_value=False), \
             mock.patch.object(frame, "_return_to_main_menu") as mock_return, \
             mock.patch.object(gui_mod.sys, "exit", side_effect=AssertionError("must not call sys.exit")):
            mock_pm.return_value.is_unpack_finished.return_value = True
            frame.start_root_patching()

        mock_return.assert_called_once()

    def test_gui_post_patch_failure_dialog_distinguishes_safe_vs_unsafe_and_reveals_log(self):
        gui_mod = importlib.import_module("bridgepatcher.wx_gui.gui_sys_patch_start")

        frame = gui_mod.SysPatchStartFrame.__new__(gui_mod.SysPatchStartFrame)
        frame.title = "BridgePatcher"
        frame.constants = types.SimpleNamespace(
            root_patcher_succeeded=False,
            log_filepath=Path("/tmp/BridgePatcher.log"),
        )
        frame.frame_modal = mock.MagicMock()
        frame.modal_title = mock.MagicMock()
        frame._internal_error = ""

        # Case 1: Unsafe rollback -> loud "Do NOT restart" warning + Reveal Log File clicked
        frame._last_patcher = types.SimpleNamespace(
            failure_reason="Failed to create the new APFS boot snapshot (bless failed).",
            restart_unsafe=True,
            rollback_performed=True,
            user_already_prompted=False,
        )
        header, title, msg, _ = frame._build_failure_dialog_content("Root Patching")
        self.assertEqual(header, "Patching Failed - Do Not Restart")
        self.assertIn("Do Not Restart", title)
        self.assertIn("Do NOT restart your Mac yet", msg)
        self.assertIn("APFS boot snapshot", msg)

        revert_header, revert_title, _, _ = frame._build_failure_dialog_content("Revert Root Patches")
        self.assertEqual(revert_header, "Revert Failed - Do Not Restart")
        self.assertEqual(revert_title, "Revert Root Patches Failed - Do Not Restart Yet")

        fake_dialog = mock.MagicMock()
        fake_dialog.ShowModal.return_value = gui_mod.wx.ID_YES
        with mock.patch.object(gui_mod.wx, "MessageDialog", return_value=fake_dialog) as mock_dlg, \
             mock.patch.object(gui_mod.gui_support, "is_app_exiting", return_value=False), \
             mock.patch.object(gui_mod.subprocess, "run") as mock_open:
            frame._post_patch("Root Patching")

        frame.modal_title.SetLabel.assert_called_with(header)
        frame.modal_title.Fit.assert_called_once()
        mock_dlg.assert_called_once()
        fake_dialog.SetYesNoLabels.assert_called_once_with("Reveal Log File", "OK")
        mock_open.assert_called_once_with(["/usr/bin/open", "--reveal", "/tmp/BridgePatcher.log"], check=False)

        # Case 2: Clean rollback -> reassuring message that no restart is needed
        frame._last_patcher = types.SimpleNamespace(
            failure_reason="Failed to rebuild the Kernel Cache (kmutil failed).",
            restart_unsafe=False,
            rollback_performed=True,
            user_already_prompted=False,
        )
        header2, title2, msg2, _ = frame._build_failure_dialog_content("Root Patching")
        self.assertEqual(header2, "Root Patching Failed")
        self.assertEqual(title2, "Root Patching Failed")
        self.assertIn("rolled back", msg2)
        self.assertIn("do not need to restart", msg2)
        self.assertNotIn("Do NOT restart", msg2)

        # Case 3: user_already_prompted=True -> updates modal header, skips duplicate dialog
        frame._last_patcher.user_already_prompted = True
        with mock.patch.object(gui_mod.wx, "MessageDialog") as mock_dlg2, \
             mock.patch.object(gui_mod.gui_support, "is_app_exiting", return_value=False):
            frame._post_patch("Root Patching")
        mock_dlg2.assert_not_called()

    def test_gui_post_patch_success_dialog_reports_relocated_kexts_when_present(self):
        gui_mod = importlib.import_module("bridgepatcher.wx_gui.gui_sys_patch_start")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        frame = gui_mod.SysPatchStartFrame.__new__(gui_mod.SysPatchStartFrame)
        frame.title = "BridgePatcher"
        frame.constants = types.SimpleNamespace(
            root_patcher_succeeded=True,
            needs_to_open_preferences=False,
            detected_os=os_data_mod.os_data.tahoe.value,
        )
        frame.frame_modal = mock.MagicMock()
        frame.modal_title = mock.MagicMock()
        frame._internal_error = ""

        frame._last_patcher = types.SimpleNamespace(relocated_kexts=["NetUSB.kext", "LegacyUSBInjector.kext"])
        with mock.patch.object(gui_mod.gui_support, "RestartHost") as mock_restart:
            frame._post_patch("Revert Root Patches")
        msg = mock_restart.return_value.restart.call_args.kwargs["message"]
        self.assertIn("/Library/Relocated Extensions", msg)
        self.assertIn("- NetUSB.kext", msg)
        self.assertIn("- LegacyUSBInjector.kext", msg)

        frame._last_patcher = types.SimpleNamespace(relocated_kexts=[])
        with mock.patch.object(gui_mod.gui_support, "RestartHost") as mock_restart_clean:
            frame._post_patch("Revert Root Patches")
        clean_msg = mock_restart_clean.return_value.restart.call_args.kwargs["message"]
        self.assertNotIn("Relocated Extensions", clean_msg)

    def test_unpatch_records_and_warns_about_relocated_kexts(self):
        sp = importlib.import_module("bridgepatcher.sys_patch.sys_patch")
        os_data_mod = importlib.import_module("bridgepatcher.datasets.os_data")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            patcher = sp.PatchSysVolume.__new__(sp.PatchSysVolume)
            patcher.model = "MacBookPro14,1"
            patcher.constants = types.SimpleNamespace(
                detected_os=os_data_mod.os_data.tahoe.value,
                wxpython_variant=False,
                root_patcher_succeeded=False,
                needs_to_open_preferences=False,
            )
            patcher.mount_location = str(root / "mnt")
            patcher.mount_location_data = str(root)
            patcher.skip_root_kmutil_requirement = False
            patcher.relocated_kexts = []

            class FakeKCSupport:
                def __init__(self, *args, **kwargs):
                    self.relocated_kexts = []

                def clean_auxiliary_kc(self):
                    self.relocated_kexts = ["NetUSB.kext"]
                    return []

            with mock.patch.object(sp, "APFSSnapshot") as mock_snap, \
                 mock.patch.object(patcher, "_clean_skylight_plugins"), \
                 mock.patch.object(patcher, "_clean_coexistence_daemon"), \
                 mock.patch.object(patcher, "_delete_nonmetal_enforcement"), \
                 mock.patch.object(patcher, "_delete_nonmetal_defaults"), \
                 mock.patch.object(patcher, "_unmount_root_vol"), \
                 mock.patch.object(sp.utilities, "root_patch_manifest_path", return_value=None), \
                 mock.patch.object(sp.kernelcache, "KernelCacheSupport", FakeKCSupport), \
                 mock.patch.object(sp.logging, "warning") as mock_warn:
                mock_snap.return_value.revert_snapshot.return_value = True
                patcher._unpatch_root_vol()

            self.assertTrue(patcher.constants.root_patcher_succeeded)
            self.assertEqual(patcher.relocated_kexts, ["NetUSB.kext"])
            warn_text = "\n".join(str(call.args[0]) for call in mock_warn.call_args_list if call.args)
            self.assertIn("NetUSB.kext", warn_text)
            self.assertIn("Relocated Extensions", warn_text)

    def test_gui_offline_to_online_refreshes_patches_and_on_close_ends_modal(self):
        gui_mod = importlib.import_module("bridgepatcher.wx_gui.gui_sys_patch_start")
        patchsets_mod = importlib.import_module("bridgepatcher.sys_patch.patchsets")

        frame = gui_mod.SysPatchStartFrame.__new__(gui_mod.SysPatchStartFrame)
        frame.title = "BridgePatcher"
        frame.constants = types.SimpleNamespace(thread_sleep_interval=0.0, root_patcher_succeeded=False)
        frame.frame_modal = None
        frame.modal_title = None
        frame.return_button = None
        frame.reveal_log_button = None
        frame._last_patcher = None
        frame._internal_error = ""
        # Stale offline dict from Post-Install menu opened without internet
        frame.patches = {
            patchsets_mod.HardwarePatchsetSettings.KERNEL_DEBUG_KIT_REQUIRED: False,
            patchsets_mod.HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_REQUIRED: False,
            patchsets_mod.HardwarePatchsetValidation.MISSING_NETWORK_CONNECTION: True,
            patchsets_mod.HardwarePatchsetValidation.T2_SSV_PROTECTED: False,
        }

        fresh_detect = mock.MagicMock()
        fresh_detect.device_properties = {
            patchsets_mod.HardwarePatchsetSettings.KERNEL_DEBUG_KIT_REQUIRED: True,
            patchsets_mod.HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_REQUIRED: False,
            patchsets_mod.HardwarePatchsetValidation.MISSING_NETWORK_CONNECTION: False,
            patchsets_mod.HardwarePatchsetValidation.T2_SSV_PROTECTED: False,
        }

        with mock.patch.object(gui_mod, "HardwarePatchsetDetection", return_value=fresh_detect) as mock_detect, \
             mock.patch.object(gui_mod.gui_support, "PayloadMount") as mock_pm, \
             mock.patch.object(frame, "_kdk_download", return_value=False) as mock_kdk, \
             mock.patch.object(frame, "_return_to_main_menu") as mock_return:
            mock_pm.return_value.is_unpack_finished.return_value = True
            frame.start_root_patching()

        mock_detect.assert_called_once_with(constants=frame.constants)
        mock_kdk.assert_called_once_with(frame)
        mock_return.assert_called_once()

        # Verify on_close releases sheet modal before propagating close
        modal = mock.MagicMock()
        event = mock.MagicMock()
        frame.frame_modal = modal
        with mock.patch.object(gui_mod.gui_support, "end_window_modal") as mock_end:
            frame.on_close(event)
        mock_end.assert_called_once_with(modal)
        self.assertIsNone(frame.frame_modal)
        event.Skip.assert_called_once()

    def test_unpatch_clean_auxkc_rm_failure_marks_restart_unsafe_and_skips_rebuild(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sp, patcher = self._make_patcher(root, skip_kdk=True)
            ext_dir = Path(patcher.mount_location_data) / "Library" / "Extensions"
            ext_dir.mkdir(parents=True)
            hd5000 = ext_dir / "AppleIntelHD5000Graphics.kext"
            hd5000.mkdir()

            manifest = root / "BridgePatcher.plist"
            patchsets_mod = importlib.import_module("bridgepatcher.sys_patch.patchsets")
            manifest.write_bytes(plistlib.dumps({
                "Kernel Debug Kit Used": "Not applicable",
                "Intel Haswell": {
                    str(patchsets_mod.PatchType.OVERWRITE_SYSTEM_VOLUME): {
                        "/Library/Extensions": {
                            "AppleIntelHD5000Graphics.kext": "12.7.6-23.4",
                        },
                    },
                },
            }))

            with mock.patch.object(sp, "APFSSnapshot") as mock_snap, \
                 mock.patch.object(patcher, "_clean_skylight_plugins"), \
                 mock.patch.object(patcher, "_clean_coexistence_daemon", return_value=True), \
                 mock.patch.object(patcher, "_delete_nonmetal_enforcement"), \
                 mock.patch.object(patcher, "_delete_nonmetal_defaults"), \
                 mock.patch.object(sp.utilities, "root_patch_manifest_path", return_value=manifest), \
                 mock.patch.object(sp.subprocess_wrapper, "run_as_root", return_value=_completed(["rm"], 1, b"Operation not permitted")), \
                 mock.patch.object(sp.subprocess_wrapper, "log"), \
                 mock.patch.object(sp.kernelcache, "RebuildKernelCache") as mock_rebuild:
                mock_snap.return_value.revert_snapshot.return_value = True
                patcher._unpatch_root_vol()

            self.assertFalse(patcher.constants.root_patcher_succeeded)
            self.assertTrue(patcher.restart_unsafe)
            self.assertIn("AppleIntelHD5000Graphics.kext", patcher.failure_reason)
            mock_rebuild.assert_not_called()
            patcher.mount_obj.unmount.assert_called_once_with(ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
