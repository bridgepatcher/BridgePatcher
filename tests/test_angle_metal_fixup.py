"""Unit tests for AngleMetalFixup.kext payloads, EFI builder gating, and ANGLE Metal Compat root patches."""

import copy
import hashlib
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile
from pathlib import Path

from bridgepatcher import constants
from bridgepatcher.datasets import example_data, model_array, os_data
from bridgepatcher.detections import device_probe
from bridgepatcher.efi_builder import build, misc, support
from bridgepatcher.support import generate_smbios, utilities
from bridgepatcher.sys_patch.patchsets.base import PatchType
from bridgepatcher.sys_patch.patchsets.hardware.graphics import (
    amd_legacy_gcn,
    intel_broadwell,
    intel_haswell,
    intel_ivy_bridge,
    intel_skylake,
    nvidia_kepler,
)
from bridgepatcher.sys_patch.patchsets.shared_patches.angle_metal_compat import AngleMetalCompat


class TestAngleMetalFixupPayload(unittest.TestCase):
    def test_release_and_debug_archives_structure_and_macho(self) -> None:
        exe_hashes = {}
        for variant in ("RELEASE", "DEBUG"):
            c = constants.Constants()
            c.kext_variant = variant
            self.assertEqual(c.anglemetalfixup_version, "0.1.3")

            zip_path = c.anglemetalfixup_path
            self.assertTrue(zip_path.is_file(), f"Missing payload: {zip_path}")

            with zipfile.ZipFile(zip_path) as zf:
                names = zf.namelist()
                self.assertTrue(all(n.startswith("AngleMetalFixup.kext/") for n in names), names)
                self.assertFalse(any("__MACOSX" in n or n.endswith(".DS_Store") for n in names), names)

                exec_info = zf.getinfo("AngleMetalFixup.kext/Contents/MacOS/AngleMetalFixup")
                self.assertEqual((exec_info.external_attr >> 16) & 0o777, 0o755)

                info_plist = plistlib.loads(zf.read("AngleMetalFixup.kext/Contents/Info.plist"))
                self.assertEqual(info_plist["CFBundleIdentifier"], "org.anglemetalfixup.AngleMetalFixup")
                self.assertEqual(info_plist["CFBundleShortVersionString"], c.anglemetalfixup_version)
                self.assertEqual(info_plist["CFBundleVersion"], c.anglemetalfixup_version)
                self.assertEqual(info_plist["CFBundleExecutable"], "AngleMetalFixup")
                self.assertIn("as.vit9696.Lilu", info_plist["OSBundleLibraries"])

                macho = zf.read(exec_info)
                exe_hashes[variant] = hashlib.sha256(macho).hexdigest()

            magic, cputype, _sub, filetype, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from("<IiIIIIII", macho, 0)
            self.assertEqual(magic, 0xFEEDFACF)
            self.assertEqual(cputype, 0x01000007)  # CPU_TYPE_X86_64
            self.assertEqual(filetype, 0xB)        # MH_KEXT_BUNDLE

            symtab = None
            off = 32
            for _ in range(ncmds):
                cmd, cmdsize = struct.unpack_from("<II", macho, off)
                if cmd == 0x2:  # LC_SYMTAB
                    symtab = struct.unpack_from("<IIII", macho, off + 8)
                    break
                off += cmdsize
            self.assertIsNotNone(symtab)
            symoff, nsyms, stroff, _strsize = symtab
            names_set = set()
            for i in range(nsyms):
                n_strx = struct.unpack_from("<I", macho, symoff + i * 16)[0]
                end = macho.index(b"\x00", stroff + n_strx)
                names_set.add(macho[stroff + n_strx : end].decode("ascii", errors="ignore"))
            self.assertIn("___stack_chk_fail", names_set)
            self.assertIn("__ZN14BaseDeviceInfo3getEv", names_set)
            self.assertIn("_gIODTPlane", names_set)
            self.assertIn(b"bridge-model", macho)
            self.assertIn(b"Mac-937A206F2EE63C01", macho)
            self.assertIn(b"MacBookPro15,1", macho)

        self.assertNotEqual(exe_hashes["RELEASE"], exe_hashes["DEBUG"])

    def test_config_template_entry(self) -> None:
        c = constants.Constants()
        with c.plist_template.open("rb") as f:
            config = plistlib.load(f)

        entries = config["Kernel"]["Add"]
        by_path = {entry["BundlePath"]: (idx, entry) for idx, entry in enumerate(entries)}
        self.assertIn("Lilu.kext", by_path)
        self.assertIn("AngleMetalFixup.kext", by_path)

        lilu_idx, _ = by_path["Lilu.kext"]
        angle_idx, angle = by_path["AngleMetalFixup.kext"]
        self.assertLess(lilu_idx, angle_idx)
        self.assertEqual(angle["Arch"], "x86_64")
        self.assertEqual(angle["Enabled"], False)
        self.assertEqual(angle["ExecutablePath"], "Contents/MacOS/AngleMetalFixup")
        self.assertEqual(angle["PlistPath"], "Contents/Info.plist")
        self.assertEqual(angle["MinKernel"], "21.0.0")
        self.assertEqual(angle["MaxKernel"], "")


class TestAngleMetalFixupEFIBuilder(unittest.TestCase):
    def tearDown(self) -> None:
        extracted = constants.Constants().payload_kexts_path / "AngleMetalFixup.kext"
        if extracted.exists():
            shutil.rmtree(extracted, ignore_errors=True)

    def test_angle_smbios_blacklist_boundaries(self) -> None:
        blacklisted = (
            "MacBookAir5,2",
            "MacBookAir7,2",
            "MacBookPro9,1",
            "MacBookPro10,1",
            "MacBookPro11,3",
            "MacBookPro12,1",
            "MacBook8,1",
            "Macmini6,2",
            "Macmini7,1",
            "iMac12,2",
            "iMac14,2",
            "iMac16,2",
        )
        not_blacklisted = (
            "MacBookAir8,1",
            "MacBookPro13,1",
            "MacBookPro15,1",
            "MacBook9,1",
            "Macmini8,1",
            "iMac17,1",
            "iMac19,1",
            "iMac20,1",
            "iMacPro1,1",
            "MacPro3,1",
            "MacPro5,1",
            "MacPro6,1",
            "MacPro7,1",
            "MacBookPro11,3x",
            "",
        )
        for model in blacklisted:
            with self.subTest(blacklisted=model):
                self.assertTrue(misc.BuildMiscellaneous._is_angle_blacklisted_smbios(model))
        for model in not_blacklisted:
            with self.subTest(not_blacklisted=model):
                self.assertFalse(misc.BuildMiscellaneous._is_angle_blacklisted_smbios(model))

    def _run_misc_angle_only(
        self,
        model: str,
        *,
        custom_model: str = "",
        computer=None,
        serial_settings: str = "None",
        override_smbios: str = "Default",
        metal_build: bool = False,
        kext_variant: str = "RELEASE",
        opencore_build_for_t2: bool | None = None,
    ) -> tuple[dict, bytes | None]:
        with tempfile.TemporaryDirectory() as tmp:
            c = constants.Constants()
            c.oc_build_path = Path(tmp) / "OpenCore-Build"
            c.custom_model = custom_model
            c.computer = copy.deepcopy(computer if computer is not None else example_data.iMac.iMac201_Stock)
            c.detected_os = os_data.os_data.sequoia
            c.serial_settings = serial_settings
            c.override_smbios = override_smbios
            c.metal_build = metal_build
            c.kext_variant = kext_variant
            c.opencore_build_for_t2 = (model in model_array.T2Macs) if opencore_build_for_t2 is None else opencore_build_for_t2

            c.kexts_path.mkdir(parents=True, exist_ok=True)
            with c.plist_template.open("rb") as f:
                config = plistlib.load(f)

            builder = object.__new__(misc.BuildMiscellaneous)
            builder.model = model
            builder.config = config
            builder.constants = c
            builder.computer = c.computer
            builder._angle_metal_fixup_handling()

            entry = next(k for k in config["Kernel"]["Add"] if k["BundlePath"] == "AngleMetalFixup.kext")
            exe_path = c.kexts_path / "AngleMetalFixup.kext" / "Contents" / "MacOS" / "AngleMetalFixup"
            exe_bytes = exe_path.read_bytes() if exe_path.is_file() else None
            return entry, exe_bytes

    def test_blacklisted_metal_macs_enable_angle_metal_fixup(self) -> None:
        for model in ("MacBookPro10,1", "MacBookPro11,3", "MacBookPro12,1", "MacBookAir7,2", "iMac14,2", "Macmini7,1"):
            with self.subTest(model=model):
                entry, exe_bytes = self._run_misc_angle_only(model, custom_model=model, serial_settings="None")
                self.assertTrue(entry["Enabled"])
                self.assertEqual(entry["MinKernel"], "21.0.0")
                self.assertIsNotNone(exe_bytes)

        # Minimal spoofing preserves the model ID and still needs AngleMetalFixup
        entry_min, exe_min = self._run_misc_angle_only("MacBookPro10,1", custom_model="MacBookPro10,1", serial_settings="Minimal")
        self.assertTrue(entry_min["Enabled"])
        self.assertIsNotNone(exe_min)

        # Upgraded Metal MXM iMac (live hardware dump and custom metal_build=True)
        dump = example_data.iMac.iMac122_Upgraded_Nvidia
        entry_live, exe_live = self._run_misc_angle_only(dump.real_model, custom_model="", computer=dump)
        self.assertTrue(entry_live["Enabled"])
        self.assertIsNotNone(exe_live)

        entry_mxm, exe_mxm = self._run_misc_angle_only("iMac12,2", custom_model="iMac12,2", metal_build=True)
        self.assertTrue(entry_mxm["Enabled"])
        self.assertIsNotNone(exe_mxm)

    def test_non_blacklisted_non_metal_t2_and_high_spoof_omit_angle_metal_fixup(self) -> None:
        # Non-blacklisted Metal Macs, Mac Pros, T2 Macs, and stock non-Metal Macs
        for model in ("MacBookPro13,1", "MacBookPro15,1", "iMac17,1", "iMacPro1,1", "MacPro6,1", "MacBookPro8,1", "iMac12,2"):
            with self.subTest(model=model):
                entry, exe_bytes = self._run_misc_angle_only(model, custom_model=model)
                self.assertFalse(entry["Enabled"])
                self.assertIsNone(exe_bytes)

        # Moderate spoof to a post-blacklist SMBIOS omits AngleMetalFixup
        spoofed = generate_smbios.set_smbios_model_spoof("MacBookPro11,3")
        self.assertFalse(misc.BuildMiscellaneous._is_angle_blacklisted_smbios(spoofed))
        entry_mod, exe_mod = self._run_misc_angle_only("MacBookPro11,3", custom_model="MacBookPro11,3", serial_settings="Moderate")
        self.assertFalse(entry_mod["Enabled"])
        self.assertIsNone(exe_mod)

    def test_t2_defense_in_depth_across_all_layers(self) -> None:
        # Layer 1: every T2 model is rejected with stock and spoofed pre-2016 SMBIOS
        for t2_model in model_array.T2Macs:
            with self.subTest(t2_stock=t2_model):
                entry, exe_bytes = self._run_misc_angle_only(t2_model, custom_model=t2_model)
                self.assertFalse(entry["Enabled"])
                self.assertIsNone(exe_bytes)
            with self.subTest(t2_spoofed=t2_model):
                entry, exe_bytes = self._run_misc_angle_only(
                    t2_model,
                    custom_model=t2_model,
                    serial_settings="Moderate",
                    override_smbios="MacBookPro11,3",
                )
                self.assertFalse(entry["Enabled"])
                self.assertIsNone(exe_bytes)

        # Layer 1b: on-host build on a T2 Mac is rejected even if self.model is mismatched
        t2_host = copy.deepcopy(example_data.iMac.iMac201_Stock)
        t2_host.real_model = "MacBookPro15,1"
        entry_mismatch, exe_mismatch = self._run_misc_angle_only(
            "MacBookPro11,3", custom_model="", computer=t2_host, opencore_build_for_t2=False
        )
        self.assertFalse(entry_mismatch["Enabled"])
        self.assertIsNone(exe_mismatch)

        # Layer 1c: fail-closed when opencore_build_for_t2 was left at default True
        entry_uninit, exe_uninit = self._run_misc_angle_only(
            "MacBookPro11,3", custom_model="MacBookPro11,3", opencore_build_for_t2=True
        )
        self.assertFalse(entry_uninit["Enabled"])
        self.assertIsNone(exe_uninit)

        # Layer 2: BuildSupport.enable_kext centrally blocks AngleMetalFixup on T2 targets
        with tempfile.TemporaryDirectory() as tmp:
            c = constants.Constants()
            c.oc_build_path = Path(tmp) / "OpenCore-Build"
            c.custom_model = "MacBookPro15,1"
            c.opencore_build_for_t2 = False  # prove model-based block still fires even if flag is tampered
            c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
            c.kexts_path.mkdir(parents=True, exist_ok=True)
            with c.plist_template.open("rb") as f:
                config = plistlib.load(f)

            entry = next(k for k in config["Kernel"]["Add"] if k["BundlePath"] == "AngleMetalFixup.kext")
            entry["Enabled"] = True
            support.BuildSupport("MacBookPro15,1", c, config).enable_kext(
                "AngleMetalFixup.kext", c.anglemetalfixup_version, c.anglemetalfixup_path
            )
            self.assertFalse(entry["Enabled"])
            self.assertFalse((c.kexts_path / "AngleMetalFixup.kext").exists())

            # Also blocked via opencore_build_for_t2 flag even on a non-T2 model name
            c.custom_model = "MacBookPro11,3"
            c.opencore_build_for_t2 = True
            entry["Enabled"] = True
            support.BuildSupport("MacBookPro11,3", c, config).enable_kext(
                "AngleMetalFixup.kext", c.anglemetalfixup_version, c.anglemetalfixup_path
            )
            self.assertFalse(entry["Enabled"])
            self.assertFalse((c.kexts_path / "AngleMetalFixup.kext").exists())

        # Layer 3: _t2_handling strips pre-enabled and pre-staged AngleMetalFixup on T2
        with tempfile.TemporaryDirectory() as tmp:
            c = constants.Constants()
            c.oc_build_path = Path(tmp) / "OpenCore-Build"
            c.custom_model = "MacBookPro15,1"
            c.opencore_build_for_t2 = False  # prove model-based block still fires even if flag is tampered
            c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
            c.detected_os = os_data.os_data.tahoe
            c.kexts_path.mkdir(parents=True, exist_ok=True)
            with c.plist_template.open("rb") as f:
                config = plistlib.load(f)

            entry = next(k for k in config["Kernel"]["Add"] if k["BundlePath"] == "AngleMetalFixup.kext")
            entry["Enabled"] = True
            staged = c.kexts_path / "AngleMetalFixup.kext" / "Contents"
            staged.mkdir(parents=True, exist_ok=True)
            (staged / "Info.plist").write_bytes(b"stub")

            builder = object.__new__(misc.BuildMiscellaneous)
            builder.model = "MacBookPro15,1"
            builder.config = config
            builder.constants = c
            builder.computer = c.computer
            builder._t2_handling()

            self.assertFalse(entry["Enabled"])
            self.assertFalse((c.kexts_path / "AngleMetalFixup.kext").exists())

        # Layer 4: BuildOpenCore post-build T2 invariant raises on enabled or staged AngleMetalFixup
        with tempfile.TemporaryDirectory() as tmp:
            c = constants.Constants()
            c.oc_build_path = Path(tmp) / "OpenCore-Build"
            c.kexts_path.mkdir(parents=True, exist_ok=True)
            with c.plist_template.open("rb") as f:
                config = plistlib.load(f)

            oc = object.__new__(build.BuildOpenCore)
            oc.model = "MacBookPro15,1"
            oc.constants = c
            oc.config = config
            oc._enforce_t2_kext_invariants()  # clean config passes

            entry = next(k for k in config["Kernel"]["Add"] if k["BundlePath"] == "AngleMetalFixup.kext")
            entry["Enabled"] = True
            with self.assertRaises(RuntimeError):
                oc._enforce_t2_kext_invariants()

            entry["Enabled"] = False
            (c.kexts_path / "AngleMetalFixup.kext").mkdir(parents=True, exist_ok=True)
            with self.assertRaises(RuntimeError):
                oc._enforce_t2_kext_invariants()

    def test_debug_variant_stages_debug_binary(self) -> None:
        c = constants.Constants()
        c.kext_variant = "DEBUG"
        with zipfile.ZipFile(c.anglemetalfixup_path) as zf:
            expected_debug = zf.read("AngleMetalFixup.kext/Contents/MacOS/AngleMetalFixup")

        entry, exe_bytes = self._run_misc_angle_only("MacBookPro10,1", custom_model="MacBookPro10,1", kext_variant="DEBUG")
        self.assertTrue(entry["Enabled"])
        self.assertEqual(exe_bytes, expected_debug)

    def test_full_opencore_build_and_ocvalidate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            c = constants.Constants()
            c.oc_build_path = Path(tmp) / "OpenCore-Build"
            c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
            c.detected_os = os_data.os_data.sequoia
            c.custom_model = "MacBookPro10,1"
            c.validate = True

            with mock.patch.object(utilities, "cls"):
                build.BuildOpenCore("MacBookPro10,1", c)
            config_path = c.oc_build_path / "EFI" / "OC" / "config.plist"
            with config_path.open("rb") as f:
                config = plistlib.load(f)

            enabled = [k["BundlePath"] for k in config["Kernel"]["Add"] if k.get("Enabled")]
            self.assertIn("Lilu.kext", enabled)
            self.assertIn("AngleMetalFixup.kext", enabled)
            self.assertLess(enabled.index("Lilu.kext"), enabled.index("AngleMetalFixup.kext"))

            kext_dir = c.oc_build_path / "EFI" / "OC" / "Kexts" / "AngleMetalFixup.kext"
            self.assertTrue((kext_dir / "Contents" / "Info.plist").is_file())
            self.assertTrue((kext_dir / "Contents" / "MacOS" / "AngleMetalFixup").is_file())

            if sys.platform == "darwin" and c.ocvalidate_path.is_file():
                proc = subprocess.run(
                    [str(c.ocvalidate_path), str(config_path)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout)


class TestAngleMetalCompatRootPatchset(unittest.TestCase):
    def test_shared_patchset_os_gating(self) -> None:
        self.assertEqual(AngleMetalCompat(os_data.os_data.big_sur.value, 0, "11.7.10").patches(), {})

        for darwin in (
            os_data.os_data.monterey.value,
            os_data.os_data.ventura.value,
            os_data.os_data.sonoma.value,
            os_data.os_data.sequoia.value,
            os_data.os_data.tahoe.value,
        ):
            patches = AngleMetalCompat(darwin, 0, "").patches()
            self.assertIn("ANGLE Metal Compat", patches)
            overwrite = patches["ANGLE Metal Compat"][PatchType.OVERWRITE_SYSTEM_VOLUME]
            self.assertEqual(
                overwrite["/System/Library/PrivateFrameworks"],
                {"libAngleMetalCompat.dylib": "AngleMetalCompat"},
            )

    def test_mac1_gpu_patchsets_include_angle_metal_compat(self) -> None:
        c = constants.Constants()
        c.detected_os_version = "15.8.3"

        cases = (
            (intel_ivy_bridge.IntelIvyBridge, os_data.os_data.monterey.value),
            (intel_ivy_bridge.IntelIvyBridge, os_data.os_data.sequoia.value),
            (intel_haswell.IntelHaswell, os_data.os_data.ventura.value),
            (intel_haswell.IntelHaswell, os_data.os_data.tahoe.value),
            (intel_broadwell.IntelBroadwell, os_data.os_data.ventura.value),
            (intel_broadwell.IntelBroadwell, os_data.os_data.tahoe.value),
            (nvidia_kepler.NvidiaKepler, os_data.os_data.monterey.value),
            (nvidia_kepler.NvidiaKepler, os_data.os_data.sequoia.value),
            (nvidia_kepler.NvidiaKepler, os_data.os_data.tahoe.value),
        )
        for cls, darwin in cases:
            with self.subTest(cls=cls.__name__, darwin=darwin):
                patches = cls(darwin, 1, "21A559", c).patches()
                self.assertIn("ANGLE Metal Compat", patches)
                self.assertEqual(
                    patches["ANGLE Metal Compat"][PatchType.OVERWRITE_SYSTEM_VOLUME]["/System/Library/PrivateFrameworks"],
                    {"libAngleMetalCompat.dylib": "AngleMetalCompat"},
                )

    def test_non_mac1_gpu_patchsets_do_not_include_angle_metal_compat(self) -> None:
        c = constants.Constants()
        c.detected_os_version = "15.8.3"
        c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
        c.computer.gpus = [
            device_probe.Intel(vendor_id=0x8086, device_id=0x1912, class_code=0x030000),
            device_probe.AMD(vendor_id=0x1002, device_id=0x6798, class_code=0x030000),
        ]

        self.assertNotIn(
            "ANGLE Metal Compat",
            intel_skylake.IntelSkylake(os_data.os_data.sequoia.value, 0, "24G90", c).patches(),
        )
        self.assertNotIn(
            "ANGLE Metal Compat",
            amd_legacy_gcn.AMDLegacyGCN(os_data.os_data.sequoia.value, 0, "24G90", c).patches(),
        )


if __name__ == "__main__":
    unittest.main()
