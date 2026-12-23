import importlib.util
import plistlib
import sys
import tempfile
import types
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
PAYLOADS_PLISTS = REPO_ROOT / "payloads" / "Kexts" / "Plists"
USB_MAPS_PATH = PAYLOADS_PLISTS / "USBMaps"
USB_MAP_TEMPLATE_PATH = PAYLOADS_PLISTS / "USB-Map.kext"
APPLE_NVRAM_GUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"


def _load_efi_builder_modules():
    """Load efi_builder misc, usb_map, and smbios modules without PyObjC or GUI deps."""
    pkg = "_bp_test_fl1100_pkg"
    for name in [k for k in list(sys.modules) if k == pkg or k.startswith(f"{pkg}.")]:
        sys.modules.pop(name, None)

    def _pkg(name: str, rel: Path) -> types.ModuleType:
        mod = types.ModuleType(name)
        mod.__path__ = [str(REPO_ROOT / rel)]
        sys.modules[name] = mod
        return mod

    _pkg(pkg, Path("bridgepatcher"))
    _pkg(f"{pkg}.datasets", Path("bridgepatcher/datasets"))
    _pkg(f"{pkg}.detections", Path("bridgepatcher/detections"))
    support_pkg = _pkg(f"{pkg}.support", Path("bridgepatcher/support"))
    _pkg(f"{pkg}.efi_builder", Path("bridgepatcher/efi_builder"))

    constants_mod = types.ModuleType(f"{pkg}.constants")
    constants_mod.Constants = object
    sys.modules[f"{pkg}.constants"] = constants_mod

    device_probe_mod = types.ModuleType(f"{pkg}.detections.device_probe")
    sys.modules[f"{pkg}.detections.device_probe"] = device_probe_mod

    network_mod = types.ModuleType(f"{pkg}.support.network_handler")
    utilities_mod = types.ModuleType(f"{pkg}.support.utilities")
    gen_smbios_mod = types.ModuleType(f"{pkg}.support.generate_smbios")
    support_pkg.network_handler = network_mod
    support_pkg.utilities = utilities_mod
    support_pkg.generate_smbios = gen_smbios_mod
    sys.modules[f"{pkg}.support.network_handler"] = network_mod
    sys.modules[f"{pkg}.support.utilities"] = utilities_mod
    sys.modules[f"{pkg}.support.generate_smbios"] = gen_smbios_mod

    def _exec(mod_name: str, rel_path: str) -> types.ModuleType:
        spec = importlib.util.spec_from_file_location(mod_name, REPO_ROOT / rel_path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        return mod

    cpu_mod = _exec(f"{pkg}.datasets.cpu_data", "bridgepatcher/datasets/cpu_data.py")
    _exec(f"{pkg}.datasets.os_data", "bridgepatcher/datasets/os_data.py")
    model_array_mod = _exec(f"{pkg}.datasets.model_array", "bridgepatcher/datasets/model_array.py")
    utilities_mod.is_t2_mac = lambda model, _constants=None: model in model_array_mod.T2Macs
    smbios_data_mod = types.ModuleType(f"{pkg}.datasets.smbios_data")
    smbios_data_mod.smbios_dictionary = {
        "MacPro6,1": {"CPU Generation": cpu_mod.CPUGen.ivy_bridge.value},
        "iMac15,1": {"CPU Generation": cpu_mod.CPUGen.haswell.value},
    }
    sys.modules[f"{pkg}.datasets.smbios_data"] = smbios_data_mod
    _exec(f"{pkg}.datasets.usb_map_data", "bridgepatcher/datasets/usb_map_data.py")
    _exec(f"{pkg}.efi_builder.support", "bridgepatcher/efi_builder/support.py")
    usb_map_mod = _exec(f"{pkg}.efi_builder.usb_map", "bridgepatcher/efi_builder/usb_map.py")
    misc_mod = _exec(f"{pkg}.efi_builder.misc", "bridgepatcher/efi_builder/misc.py")
    smbios_mod = _exec(f"{pkg}.efi_builder.smbios", "bridgepatcher/efi_builder/smbios.py")
    return misc_mod, usb_map_mod, smbios_mod


def _make_constants(tmp_dir: Path, model: str) -> types.SimpleNamespace:
    kexts_path = tmp_dir / "EFI" / "OC" / "Kexts"
    kexts_path.mkdir(parents=True, exist_ok=True)
    return types.SimpleNamespace(
        custom_model=model,
        serial_settings="None",
        allow_oc_everywhere=False,
        allow_native_spoofs=False,
        detected_os=25,
        usb_maps_path=USB_MAPS_PATH,
        usb_map_template_path=USB_MAP_TEMPLATE_PATH,
        kexts_path=kexts_path,
        disable_tb=False,
        computer=types.SimpleNamespace(
            internal_keyboard_type="",
            trackpad_type="",
            pcie_webcam=False,
        ),
    )


def _make_config() -> dict:
    return {
        "DeviceProperties": {"Add": {}},
        "NVRAM": {"Add": {APPLE_NVRAM_GUID: {"boot-args": "keepsyms=1"}}},
        "Kernel": {
            "Add": [
                {"BundlePath": "USB-Map.kext", "Enabled": False, "MinKernel": ""},
                {"BundlePath": "USB-Map-Tahoe.kext", "Enabled": False, "MinKernel": ""},
            ]
        },
    }


class TestMacPro61FL1100(unittest.TestCase):
    def setUp(self) -> None:
        self.misc_mod, self.usb_map_mod, self.smbios_mod = _load_efi_builder_modules()

    def _run_usb_handling(self, model: str, constants, config: dict) -> None:
        obj = object.__new__(self.misc_mod.BuildMiscellaneous)
        obj.model = model
        obj.constants = constants
        obj.config = config
        obj._usb_handling()

    def test_macpro61_fl1100_quirks_and_device_mapper_override(self) -> None:
        br13_path = "PciRoot(0x0)/Pci(0x1,0x0)/Pci(0x0,0x0)/Pci(0x1,0x0)"
        xhc1_path = f"{br13_path}/Pci(0x0,0x0)"

        with tempfile.TemporaryDirectory() as tmp:
            c = _make_constants(Path(tmp), "MacPro6,1")
            config = _make_config()
            config["DeviceProperties"]["Add"][xhc1_path] = {"custom-prop": b"\xaa"}

            self._run_usb_handling("MacPro6,1", c, config)

            # DeviceProperties on BR13@1 and XHC1@0 preserve existing keys
            self.assertEqual(
                config["DeviceProperties"]["Add"][br13_path],
                {"pci-aspm-default": b"\x00\x00\x00\x00"},
            )
            self.assertEqual(
                config["DeviceProperties"]["Add"][xhc1_path],
                {
                    "custom-prop": b"\xaa",
                    "pci-aspm-default": b"\x00\x00\x00\x00",
                    "pci-skip-rematch-reset": b"\x01\x00\x00\x00",
                },
            )

            # usb-no-rtd3=1 added once and stays deduplicated on repeated runs
            boot_args = config["NVRAM"]["Add"][APPLE_NVRAM_GUID]["boot-args"].split()
            self.assertEqual(boot_args.count("usb-no-rtd3=1"), 1)
            self._run_usb_handling("MacPro6,1", c, config)
            boot_args_after = config["NVRAM"]["Add"][APPLE_NVRAM_GUID]["boot-args"].split()
            self.assertEqual(boot_args_after.count("usb-no-rtd3=1"), 1)

            smbios_obj = object.__new__(self.smbios_mod.BuildSMBIOS)

            for kext_name, expect_tahoe_keys in (("USB-Map.kext", False), ("USB-Map-Tahoe.kext", True)):
                plist_path = c.kexts_path / kext_name / "Contents" / "Info.plist"
                self.assertTrue(plist_path.is_file(), f"Missing {kext_name}")
                with plist_path.open("rb") as f:
                    plist = plistlib.load(f)
                personalities = plist["IOKitPersonalities_x86_64"]

                fl1100 = personalities["MacPro6,1-FL1100"]
                self.assertEqual(fl1100["CFBundleIdentifier"], "com.apple.driver.usb.AppleUSBXHCIPCI")
                self.assertEqual(fl1100["IOClass"], "AppleUSBXHCIFL1100")
                self.assertEqual(fl1100["IOProviderClass"], "IOPCIDevice")
                self.assertEqual(fl1100["IOPCIPrimaryMatch"], "0x11001b73")
                self.assertEqual(fl1100["IOProbeScore"], 2000)
                self.assertTrue(fl1100["IOPCIPauseCompatible"])
                self.assertTrue(fl1100["IOPCITunnelCompatible"])
                self.assertNotIn("IOPCIUseDeviceMapper", fl1100)
                self.assertNotIn("model", fl1100)

                xhc1 = personalities["MacPro6,1-XHC1"]
                xhc1_ports = xhc1["IOProviderMergeProperties"]["ports"]
                self.assertEqual(xhc1["model"], "MacPro6,1")
                self.assertEqual(xhc1["IONameMatch"], "XHC1")
                self.assertEqual("usb-port-type" in xhc1_ports["HS01"], expect_tahoe_keys)

                # SMBIOS post-pass must preserve MacPro6,1-FL1100 without stamping "model"
                smbios_obj._patch_usb_map(plist_path, "MacPro7,1", "Moderate")
                with plist_path.open("rb") as f:
                    spoofed_plist = plistlib.load(f)
                spoofed = spoofed_plist["IOKitPersonalities_x86_64"]
                self.assertNotIn("model", spoofed["MacPro6,1-FL1100"])
                self.assertEqual(spoofed["MacPro6,1-XHC1"]["model"], "MacPro7,1")
                self.assertEqual(spoofed["MacPro6,1-XHC1"]["IONameMatch"], "SHC1")

    def test_non_macpro61_models_do_not_receive_fl1100_quirks(self) -> None:
        br13_path = "PciRoot(0x0)/Pci(0x1,0x0)/Pci(0x0,0x0)/Pci(0x1,0x0)"
        xhc1_path = f"{br13_path}/Pci(0x0,0x0)"

        with tempfile.TemporaryDirectory() as tmp:
            c = _make_constants(Path(tmp), "iMac15,1")
            config = _make_config()

            self._run_usb_handling("iMac15,1", c, config)

            self.assertNotIn(br13_path, config["DeviceProperties"]["Add"])
            self.assertNotIn(xhc1_path, config["DeviceProperties"]["Add"])
            self.assertNotIn(
                "usb-no-rtd3=1",
                config["NVRAM"]["Add"][APPLE_NVRAM_GUID]["boot-args"].split(),
            )
            with (c.kexts_path / "USB-Map-Tahoe.kext" / "Contents" / "Info.plist").open("rb") as f:
                other_plist = plistlib.load(f)
            self.assertNotIn("MacPro6,1-FL1100", other_plist["IOKitPersonalities_x86_64"])


if __name__ == "__main__":
    unittest.main()
