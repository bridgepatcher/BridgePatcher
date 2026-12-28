"""Unit tests for bundled KeplerFixup.kext payloads and OpenCore EFI builder wiring."""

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
from bridgepatcher.datasets import example_data, os_data
from bridgepatcher.efi_builder import build, graphics_audio
from bridgepatcher.support import utilities


STOCK_KEPLER_MODELS = (
    "MacBookPro9,1",
    "MacBookPro10,1",
    "MacBookPro11,3",
    "iMac13,1",
    "iMac13,2",
    "iMac14,2",
    "iMac14,3",
)

NON_KEPLER_MODELS = (
    "MacBookPro11,1",
    "MacBookPro11,5",
    "iMac15,1",
    "MacPro6,1",
    "iMacPro1,1",
    "MacBookPro15,1",
)


class TestKeplerFixupPayload(unittest.TestCase):
    def test_release_and_debug_archives_structure_and_macho(self) -> None:
        exe_hashes = {}
        for variant in ("RELEASE", "DEBUG"):
            c = constants.Constants()
            c.kext_variant = variant
            self.assertEqual(c.kepler_fixup_version, "0.1.0")

            zip_path = c.kepler_fixup_path
            self.assertTrue(zip_path.is_file(), f"Missing payload: {zip_path}")

            with zipfile.ZipFile(zip_path) as zf:
                names = zf.namelist()
                self.assertTrue(all(n.startswith("KeplerFixup.kext/") for n in names), names)
                self.assertFalse(any("__MACOSX" in n or n.endswith(".DS_Store") for n in names), names)

                exec_info = zf.getinfo("KeplerFixup.kext/Contents/MacOS/KeplerFixup")
                self.assertEqual((exec_info.external_attr >> 16) & 0o777, 0o755)

                info_plist = plistlib.loads(zf.read("KeplerFixup.kext/Contents/Info.plist"))
                self.assertEqual(info_plist["CFBundleIdentifier"], "org.legacymackexts.KeplerFixup")
                self.assertEqual(info_plist["CFBundleShortVersionString"], c.kepler_fixup_version)
                self.assertEqual(info_plist["CFBundleVersion"], c.kepler_fixup_version)
                self.assertEqual(info_plist["CFBundleExecutable"], "KeplerFixup")
                self.assertIn("as.vit9696.Lilu", info_plist["OSBundleLibraries"])

                macho = zf.read(exec_info)
                exe_hashes[variant] = hashlib.sha256(macho).hexdigest()

            magic, cputype, _sub, filetype, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from("<IiIIIIII", macho, 0)
            self.assertEqual(magic, 0xFEEDFACF)
            self.assertEqual(cputype, 0x01000007)  # CPU_TYPE_X86_64
            self.assertEqual(filetype, 0xB)        # MH_KEXT_BUNDLE

            # Verify stack protector symbol is present (required by check_kexts.py for open-source kexts)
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

        self.assertNotEqual(exe_hashes["RELEASE"], exe_hashes["DEBUG"])

    def test_config_template_entry(self) -> None:
        c = constants.Constants()
        with c.plist_template.open("rb") as f:
            config = plistlib.load(f)

        entries = config["Kernel"]["Add"]
        by_path = {entry["BundlePath"]: (idx, entry) for idx, entry in enumerate(entries)}
        self.assertIn("Lilu.kext", by_path)
        self.assertIn("KeplerFixup.kext", by_path)

        lilu_idx, _ = by_path["Lilu.kext"]
        kepler_idx, kepler = by_path["KeplerFixup.kext"]
        self.assertLess(lilu_idx, kepler_idx)
        self.assertEqual(kepler["Arch"], "x86_64")
        self.assertEqual(kepler["Enabled"], False)
        self.assertEqual(kepler["ExecutablePath"], "Contents/MacOS/KeplerFixup")
        self.assertEqual(kepler["PlistPath"], "Contents/Info.plist")
        self.assertEqual(kepler["MinKernel"], "21.0.0")
        self.assertEqual(kepler["MaxKernel"], "")


class TestKeplerFixupEFIBuilder(unittest.TestCase):
    def tearDown(self) -> None:
        extracted = constants.Constants().payload_kexts_path / "KeplerFixup.kext"
        if extracted.exists():
            shutil.rmtree(extracted, ignore_errors=True)

    def _run_graphics_audio(
        self,
        model: str,
        *,
        custom_model: str = "",
        computer=None,
        metal_build: bool = False,
        imac_vendor: str = "None",
        nvidia_kepler_gop_injection: bool = False,
        force_nv_web: bool = False,
        kext_variant: str = "RELEASE",
    ) -> tuple[dict, bytes | None]:
        with tempfile.TemporaryDirectory() as tmp:
            c = constants.Constants()
            c.oc_build_path = Path(tmp) / "OpenCore-Build"
            c.custom_model = custom_model
            c.computer = copy.deepcopy(computer if computer is not None else example_data.iMac.iMac201_Stock)
            c.detected_os = os_data.os_data.sequoia
            c.metal_build = metal_build
            c.imac_vendor = imac_vendor
            c.nvidia_kepler_gop_injection = nvidia_kepler_gop_injection
            c.force_nv_web = force_nv_web
            c.kext_variant = kext_variant

            c.kexts_path.mkdir(parents=True, exist_ok=True)
            c.drivers_path.mkdir(parents=True, exist_ok=True)
            c.acpi_path.mkdir(parents=True, exist_ok=True)
            with c.plist_template.open("rb") as f:
                config = plistlib.load(f)

            graphics_audio.BuildGraphicsAudio(model, c, config)
            entry = next(k for k in config["Kernel"]["Add"] if k["BundlePath"] == "KeplerFixup.kext")
            exe_path = c.kexts_path / "KeplerFixup.kext" / "Contents" / "MacOS" / "KeplerFixup"
            exe_bytes = exe_path.read_bytes() if exe_path.is_file() else None
            return entry, exe_bytes

    def test_stock_kepler_custom_models_enable_kepler_fixup(self) -> None:
        for model in STOCK_KEPLER_MODELS:
            with self.subTest(model=model):
                entry, exe_bytes = self._run_graphics_audio(model, custom_model=model)
                self.assertTrue(entry["Enabled"])
                self.assertEqual(entry["MinKernel"], "21.0.0")
                self.assertIsNotNone(exe_bytes)

    def test_live_kepler_hardware_enables_kepler_fixup(self) -> None:
        for label, dump in (
            ("MacPro31_Modern_Kepler", example_data.MacPro.MacPro31_Modern_Kepler),
            ("iMac122_Upgraded_Nvidia", example_data.iMac.iMac122_Upgraded_Nvidia),
        ):
            with self.subTest(dump=label):
                entry, exe_bytes = self._run_graphics_audio(dump.real_model, custom_model="", computer=dump)
                self.assertTrue(entry["Enabled"])
                self.assertIsNotNone(exe_bytes)

    def test_explicit_kepler_overrides_enable_kepler_fixup(self) -> None:
        entry_mxm, exe_mxm = self._run_graphics_audio(
            "iMac12,2",
            custom_model="iMac12,2",
            metal_build=True,
            imac_vendor="Nvidia",
        )
        self.assertTrue(entry_mxm["Enabled"])
        self.assertIsNotNone(exe_mxm)

        entry_gop, exe_gop = self._run_graphics_audio(
            "MacPro5,1",
            custom_model="MacPro5,1",
            nvidia_kepler_gop_injection=True,
        )
        self.assertTrue(entry_gop["Enabled"])
        self.assertIsNotNone(exe_gop)

    def test_debug_variant_stages_debug_binary(self) -> None:
        c = constants.Constants()
        c.kext_variant = "DEBUG"
        with zipfile.ZipFile(c.kepler_fixup_path) as zf:
            expected_debug = zf.read("KeplerFixup.kext/Contents/MacOS/KeplerFixup")

        entry, exe_bytes = self._run_graphics_audio("MacBookPro10,1", custom_model="MacBookPro10,1", kext_variant="DEBUG")
        self.assertTrue(entry["Enabled"])
        self.assertEqual(exe_bytes, expected_debug)

    def test_non_kepler_and_web_driver_builds_do_not_enable_kepler_fixup(self) -> None:
        for model in NON_KEPLER_MODELS:
            with self.subTest(model=model):
                entry, exe_bytes = self._run_graphics_audio(model, custom_model=model)
                self.assertFalse(entry["Enabled"])
                self.assertIsNone(exe_bytes)

        for label, dump in (
            ("MacPro31_Stock", example_data.MacPro.MacPro31_Stock),
            ("MacPro41_51_Flashed_NVIDIA_WEB_DRIVERS", example_data.MacPro.MacPro41_51_Flashed_NVIDIA_WEB_DRIVERS),
            ("iMac201_Stock", example_data.iMac.iMac201_Stock),
        ):
            with self.subTest(dump=label):
                entry, exe_bytes = self._run_graphics_audio(dump.real_model, custom_model="", computer=dump)
                self.assertFalse(entry["Enabled"])
                self.assertIsNone(exe_bytes)

        entry_web_custom, exe_web_custom = self._run_graphics_audio(
            "MacBookPro11,3",
            custom_model="MacBookPro11,3",
            force_nv_web=True,
        )
        self.assertFalse(entry_web_custom["Enabled"])
        self.assertIsNone(exe_web_custom)

        entry_web_live, exe_web_live = self._run_graphics_audio(
            "MacPro3,1",
            custom_model="",
            computer=example_data.MacPro.MacPro31_Modern_Kepler,
            force_nv_web=True,
        )
        self.assertFalse(entry_web_live["Enabled"])
        self.assertIsNone(exe_web_live)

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
            self.assertIn("KeplerFixup.kext", enabled)
            self.assertLess(enabled.index("Lilu.kext"), enabled.index("KeplerFixup.kext"))

            kext_dir = c.oc_build_path / "EFI" / "OC" / "Kexts" / "KeplerFixup.kext"
            self.assertTrue((kext_dir / "Contents" / "Info.plist").is_file())
            self.assertTrue((kext_dir / "Contents" / "MacOS" / "KeplerFixup").is_file())

            if sys.platform == "darwin" and c.ocvalidate_path.is_file():
                proc = subprocess.run(
                    [str(c.ocvalidate_path), str(config_path)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_full_opencore_build_omits_kepler_fixup_on_non_kepler_model(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            c = constants.Constants()
            c.oc_build_path = Path(tmp) / "OpenCore-Build"
            c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
            c.detected_os = os_data.os_data.sequoia
            c.custom_model = "MacBookPro11,1"
            c.validate = True

            with mock.patch.object(utilities, "cls"):
                build.BuildOpenCore("MacBookPro11,1", c)
            config_path = c.oc_build_path / "EFI" / "OC" / "config.plist"
            with config_path.open("rb") as f:
                config = plistlib.load(f)

            bundles = [k["BundlePath"] for k in config["Kernel"]["Add"]]
            self.assertNotIn("KeplerFixup.kext", bundles)
            self.assertFalse((c.oc_build_path / "EFI" / "OC" / "Kexts" / "KeplerFixup.kext").exists())


if __name__ == "__main__":
    unittest.main()
