import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from bridgepatcher import constants


class TestLegacyWiFiCompatPayload(unittest.TestCase):
    def test_payload_sets_loaded_flag_and_version_parity(self) -> None:
        c = constants.Constants()
        self.assertEqual(c.legacy_wifi_compat_version, "1.0.1")

        zip_path = c.legacy_wifi_compat_path
        self.assertTrue(zip_path.is_file(), f"Missing payload: {zip_path}")

        with zipfile.ZipFile(zip_path) as zf:
            names = zf.namelist()
            self.assertTrue(all(n.startswith("LegacyWiFiCompat.kext/") for n in names), names)
            self.assertFalse(any("__MACOSX" in n or n.endswith(".DS_Store") for n in names), names)
            exec_info = zf.getinfo("LegacyWiFiCompat.kext/Contents/MacOS/LegacyWiFiCompat")
            self.assertEqual((exec_info.external_attr >> 16) & 0o777, 0o755)

            info_plist = plistlib.loads(zf.read("LegacyWiFiCompat.kext/Contents/Info.plist"))
            self.assertEqual(info_plist["CFBundleShortVersionString"], c.legacy_wifi_compat_version)
            self.assertEqual(info_plist["CFBundleVersion"], c.legacy_wifi_compat_version)

            macho = zf.read("LegacyWiFiCompat.kext/Contents/MacOS/LegacyWiFiCompat")

            if sys.platform == "darwin":
                with tempfile.TemporaryDirectory() as tmp:
                    zf.extractall(tmp)
                    kext_dir = Path(tmp) / "LegacyWiFiCompat.kext"
                    proc = subprocess.run(
                        ["codesign", "--verify", "--deep", "--strict", str(kext_dir)],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout)

        magic, _cpu, _sub, _ft, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from("<IIIIIIII", macho, 0)
        self.assertEqual(magic, 0xFEEDFACF)

        segments = []
        symtab = None
        off = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", macho, off)
            if cmd == 0x19:  # LC_SEGMENT_64
                vmaddr, _vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", macho, off + 24)
                segments.append((vmaddr, fileoff, filesize))
            elif cmd == 0x2:  # LC_SYMTAB
                symtab = struct.unpack_from("<IIII", macho, off + 8)
            off += cmdsize
        self.assertIsNotNone(symtab)

        symoff, nsyms, stroff, _strsize = symtab
        symbols = {}
        for i in range(nsyms):
            n_strx, _n_type, _n_sect, _n_desc, n_value = struct.unpack_from("<IBBHQ", macho, symoff + i * 16)
            end = macho.index(b"\x00", stroff + n_strx)
            name = macho[stroff + n_strx : end].decode("ascii", errors="ignore")
            if name in ("__ZN12_GLOBAL__N_16familyE", "_kmod_info", "_LegacyWiFiCompat_config"):
                symbols[name] = n_value

        def vm_to_file(addr: int) -> int:
            for vmaddr, fileoff, filesize in segments:
                if vmaddr <= addr < vmaddr + filesize:
                    return fileoff + (addr - vmaddr)
            self.fail(f"Address 0x{addr:x} not mapped in any Mach-O segment")

        # KernelPatcher::KextInfo::sys[] starts at +0x18: [Loaded, Reloadable, Disabled, FSOnly, FSFallback, Reserved]
        family_off = vm_to_file(symbols["__ZN12_GLOBAL__N_16familyE"])
        sys_flags = macho[family_off + 0x18 : family_off + 0x1D]
        self.assertEqual(
            sys_flags[0],
            1,
            "family.sys[Loaded] must be 1 so Lilu patches IO80211FamilyLegacy when waitingForAlreadyLoadedKexts is set",
        )
        self.assertEqual(sys_flags[2], 0, "family.sys[Disabled] must remain 0")
        self.assertEqual(sys_flags[3], 0, "family.sys[FSOnly] must remain 0 for OpenCore-injected kexts")
        self.assertEqual(sys_flags[4], 0, "family.sys[FSFallback] must remain 0 for OpenCore-injected kexts")

        # kmod_info_t.version starts at +0x50
        kmod_off = vm_to_file(symbols["_kmod_info"])
        kmod_ver = macho[kmod_off + 0x50 : kmod_off + 0x90].split(b"\x00", 1)[0].decode("ascii")
        self.assertEqual(kmod_ver, c.legacy_wifi_compat_version)

        # PluginConfiguration.version (Lilu parseModuleVersion: major*100 + minor*10 + patch) at +0x08
        cfg_off = vm_to_file(symbols["_LegacyWiFiCompat_config"])
        cfg_ver = struct.unpack_from("<I", macho, cfg_off + 0x08)[0]
        major, minor, patch = (int(p) for p in c.legacy_wifi_compat_version.split("."))
        self.assertEqual(cfg_ver, major * 100 + minor * 10 + patch)

    def test_bundled_lilu_payload_contains_activation_race_fix(self) -> None:
        c = constants.Constants()
        for variant in ("RELEASE", "DEBUG"):
            c.kext_variant = variant
            lilu_zip = c.lilu_path
            self.assertTrue(lilu_zip.is_file(), f"Missing bundled Lilu payload: {lilu_zip}")
            with zipfile.ZipFile(lilu_zip) as zf:
                names = zf.namelist()
                self.assertTrue(all(n.startswith("Lilu.kext/") for n in names), names)
                self.assertFalse(any(".dSYM" in n or "__MACOSX" in n for n in names), names)
                exec_info = zf.getinfo("Lilu.kext/Contents/MacOS/Lilu")
                self.assertEqual((exec_info.external_attr >> 16) & 0o777, 0o755)
                info_plist = plistlib.loads(zf.read("Lilu.kext/Contents/Info.plist"))
                self.assertEqual(info_plist["CFBundleIdentifier"], "as.vit9696.Lilu")
                self.assertEqual(info_plist["CFBundleVersion"], "1.7.3")
                macho = zf.read("Lilu.kext/Contents/MacOS/Lilu")

            magic = struct.unpack_from(">I", macho, 0)[0]
            self.assertEqual(magic, 0xCAFEBABE, f"Expected universal fat Mach-O in {lilu_zip.name}, got 0x{magic:x}")
            nfat = struct.unpack_from(">I", macho, 4)[0]
            slices = {}
            for i in range(nfat):
                cputype, _cpusubtype, offset, size, _align = struct.unpack_from(">IIIII", macho, 8 + i * 20)
                slices[cputype] = macho[offset : offset + size]
            self.assertIn(0x01000007, slices, f"Missing x86_64 slice in {lilu_zip.name}")
            self.assertIn(0x00000007, slices, f"Missing i386 slice in {lilu_zip.name}")
            self.assertIn(b"\xf0\x83\x0c\x24\x00", slices[0x01000007], f"Missing x86_64 seq_cst fence in {lilu_zip.name}")


if __name__ == "__main__":
    unittest.main()
