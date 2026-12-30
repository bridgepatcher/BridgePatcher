"""Regression tests for SMBIOS spoof model routing, FireWire checks, and T1 build logging."""

import ast
import copy
import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bridgepatcher import constants
from bridgepatcher.datasets import cpu_data, example_data, model_array, os_data, smbios_data
from bridgepatcher.efi_builder import build, smbios
from bridgepatcher.support import generate_smbios


T1_MODELS = ["MacBookPro13,2", "MacBookPro13,3", "MacBookPro14,2", "MacBookPro14,3"]


class TestGenerateSmbios(unittest.TestCase):
    def test_macbookpro_spoof_routes_by_screen_size(self) -> None:
        intel_mbp_15_plus = [
            m for m, d in smbios_data.smbios_dictionary.items()
            if m.startswith("MacBookPro")
            and d.get("CPU Generation", 0) < cpu_data.CPUGen.apple_silicon.value
            and (d.get("Screen Size") or 0) >= 15
        ]
        intel_mbp_13 = [
            m for m, d in smbios_data.smbios_dictionary.items()
            if m.startswith("MacBookPro")
            and d.get("CPU Generation", 0) < cpu_data.CPUGen.apple_silicon.value
            and d.get("Screen Size") == 13
        ]

        self.assertIn("MacBookPro11,3", intel_mbp_15_plus)
        self.assertIn("MacBookPro13,3", intel_mbp_15_plus)
        self.assertIn("MacBookPro14,3", intel_mbp_15_plus)
        self.assertIn("MacBookPro15,1", intel_mbp_15_plus)
        self.assertIn("MacBookPro14,1", intel_mbp_13)
        self.assertIn("MacBookPro14,2", intel_mbp_13)

        for model in intel_mbp_15_plus:
            with self.subTest(mbp_15_plus=model):
                self.assertEqual(generate_smbios.set_smbios_model_spoof(model), "MacBookPro16,1")

        for model in intel_mbp_13:
            with self.subTest(mbp_13=model):
                self.assertEqual(generate_smbios.set_smbios_model_spoof(model), "MacBookPro16,2")

    def test_macbook_and_macbookair_still_route_to_macbookpro16_2(self) -> None:
        for model in ("MacBook5,1", "MacBook8,1", "MacBook10,1", "MacBookAir3,1", "MacBookAir7,2", "MacBookAir9,1"):
            with self.subTest(model=model):
                self.assertEqual(generate_smbios.set_smbios_model_spoof(model), "MacBookPro16,2")

    def test_desktop_spoof_routing_unchanged(self) -> None:
        expected = {
            "MacPro5,1": "MacPro7,1",
            "MacPro6,1": "MacPro7,1",
            "Xserve3,1": "MacPro7,1",
            "Macmini5,1": "iMac20,1",
            "Macmini8,1": "iMac20,1",
            "iMac12,2": "iMacPro1,1",
            "iMac14,2": "iMac20,1",
            "iMac18,3": "iMac20,1",
            "iMacPro1,1": "iMac20,1",
        }
        for model, target in expected.items():
            with self.subTest(model=model):
                self.assertEqual(generate_smbios.set_smbios_model_spoof(model), target)

    def test_apple_silicon_14_inch_macbookpro_raises_unknown_smbios(self) -> None:
        for model in ("MacBookAir10,1", "MacBookPro18,3", "MacBookPro18,4"):
            with self.subTest(model=model):
                with self.assertRaises(Exception):
                    generate_smbios.set_smbios_model_spoof(model)

    def test_check_firewire_returns_strict_bool(self) -> None:
        for model in ("MacBookAir4,1", "MacBookAir4,2", "MacBookAir5,2", "MacBookAir6,2", "MacBookAir7,2"):
            with self.subTest(tb_mba=model):
                res = generate_smbios.check_firewire(model)
                self.assertIs(res, True)

        for model in ("MacBookAir1,1", "MacBookAir2,1", "MacBookAir3,1", "MacBookAir3,2", "MacBook5,1", "MacBook10,1"):
            with self.subTest(no_fw=model):
                self.assertIs(generate_smbios.check_firewire(model), False)

        for model in model_array.T2Macs:
            with self.subTest(t2=model):
                self.assertIs(generate_smbios.check_firewire(model), False)

        for model in ("MacBookPro11,3", "MacBookPro14,3", "iMac14,2", "Macmini6,2", "MacPro6,1"):
            with self.subTest(non_t2_fw=model):
                self.assertIs(generate_smbios.check_firewire(model), True)

    def test_minimal_spoof_uses_screen_matched_board_id(self) -> None:
        cases = (
            ("MacBookPro14,3", "MacBookPro16,1", "Mac-E1008331FDC96864"),
            ("MacBookPro13,3", "MacBookPro16,1", "Mac-E1008331FDC96864"),
            ("MacBookPro14,2", "MacBookPro16,2", "Mac-5F9802EFE386AA28"),
        )
        for model, expected_spoof, expected_board in cases:
            with self.subTest(model=model), tempfile.TemporaryDirectory() as tmp:
                c = constants.Constants()
                c.current_path = Path(tmp)
                c.kexts_path.mkdir(parents=True, exist_ok=True)
                c.custom_model = model
                c.detected_os = os_data.os_data.tahoe.value
                c.serial_settings = "Minimal"
                c.disallow_cpufriend = True
                c.computer = copy.deepcopy(example_data.MacBookPro.MacBookPro133_Stock)
                c.computer.real_model = model

                config = plistlib.loads(c.plist_template.read_bytes())
                smbios.BuildSMBIOS(model, c, config).set_smbios()

                self.assertEqual(config["#Revision"]["Spoofed-Model"], f"{expected_spoof} - Minimal")
                self.assertEqual(config["PlatformInfo"]["SMBIOS"]["BoardProduct"], expected_board)
                self.assertEqual(config["PlatformInfo"]["DataHub"]["BoardProduct"], expected_board)
                self.assertEqual(config["PlatformInfo"]["PlatformNVRAM"]["BID"], expected_board)
                self.assertEqual(config["PlatformInfo"]["SMBIOS"]["SystemProductName"], model)

    def test_full_15_inch_mbp_moderate_builds_spoof_to_macbookpro16_1_and_pass_ocvalidate(self) -> None:
        for model in ("MacBookPro11,3", "MacBookPro13,3", "MacBookPro14,3"):
            with self.subTest(model=model), tempfile.TemporaryDirectory() as tmp:
                c = constants.Constants()
                c.current_path = Path(tmp)
                c.custom_model = model
                c.detected_os = os_data.os_data.tahoe.value
                c.serial_settings = "Moderate"
                c.validate = True
                c.computer = copy.deepcopy(example_data.MacBookPro.MacBookPro133_Stock)
                c.computer.real_model = model

                with mock.patch.object(build.utilities, "cls"):
                    build.BuildOpenCore(model, c)

                config = plistlib.loads(c.plist_path.read_bytes())
                self.assertEqual(config["PlatformInfo"]["Generic"]["SystemProductName"], "MacBookPro16,1")
                self.assertEqual(config["#Revision"]["Spoofed-Model"], "MacBookPro16,1 - Moderate")

                if sys.platform == "darwin" and c.ocvalidate_path.exists():
                    proc = subprocess.run(
                        [str(c.ocvalidate_path), str(c.plist_path)],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_gui_build_t1_log_list_matches_t1_models(self) -> None:
        gui_build_path = Path(__file__).resolve().parents[1] / "bridgepatcher" / "wx_gui" / "gui_build.py"
        tree = ast.parse(gui_build_path.read_text(encoding="utf-8"), filename=str(gui_build_path))
        found_lists = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.In):
                if isinstance(node.left, ast.Name) and node.left.id == "target_model":
                    comp = node.comparators[0]
                    if isinstance(comp, ast.List):
                        vals = [elt.value for elt in comp.elts if isinstance(elt, ast.Constant)]
                        if any(m in vals for m in T1_MODELS):
                            found_lists.append(vals)

        self.assertEqual(found_lists, [T1_MODELS])
        self.assertNotIn("MacBookPro14,1", found_lists[0])


if __name__ == "__main__":
    unittest.main()
