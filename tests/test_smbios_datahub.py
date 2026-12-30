"""Regression tests for UEFI -> ProtocolOverrides -> DataHub on T1/T2 Macs."""

import copy
import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bridgepatcher import constants
from bridgepatcher.datasets import example_data, model_array, os_data
from bridgepatcher.efi_builder import build, smbios


NON_COPROCESSOR_MODELS = (
    "MacBookPro13,1",
    "MacBookPro14,1",
    "iMac14,2",
    "MacPro6,1",
)


def _load_template_config() -> dict:
    c = constants.Constants()
    return plistlib.loads(c.plist_template.read_bytes())


def _run_smbios_build(
    model: str,
    serial_settings: str,
    *,
    custom_serial: str = "",
    custom_mlb: str = "",
) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        c = constants.Constants()
        c.current_path = Path(tmp)
        c.kexts_path.mkdir(parents=True, exist_ok=True)
        c.custom_model = model
        c.detected_os = os_data.os_data.tahoe.value
        c.serial_settings = serial_settings
        c.custom_serial_number = custom_serial
        c.custom_board_serial_number = custom_mlb
        c.disallow_cpufriend = True
        c.computer = copy.deepcopy(example_data.MacBookPro.MacBookPro133_Stock)
        c.computer.real_model = model

        config = _load_template_config()
        fake_macserial = mock.MagicMock(returncode=0, stdout=b"C02TEST00001 | C0200000000TEST01\n")

        with mock.patch("bridgepatcher.efi_builder.smbios.subprocess.run", return_value=fake_macserial):
            builder = smbios.BuildSMBIOS(model, c, config)
            builder.set_smbios()
        return config


class TestSmbiosDataHubOverride(unittest.TestCase):
    def test_t1_macs_keep_native_datahub_across_all_spoof_modes(self) -> None:
        self.assertEqual(
            model_array.T1Macs,
            ["MacBookPro13,2", "MacBookPro13,3", "MacBookPro14,2", "MacBookPro14,3"],
        )
        cases = (
            ("None", "", "", False),
            ("None", "C02CUSTOM001", "C0200000000CUSTOM", True),
            ("Minimal", "", "", True),
            ("Moderate", "", "", True),
            ("Advanced", "", "", True),
        )
        for model in model_array.T1Macs:
            for level, sn, mlb, expect_update in cases:
                with self.subTest(model=model, level=level, custom_sn=bool(sn)):
                    config = _run_smbios_build(model, level, custom_serial=sn, custom_mlb=mlb)
                    self.assertFalse(
                        config["UEFI"]["ProtocolOverrides"]["DataHub"],
                        f"{model} ({level}, custom_sn={bool(sn)}) must not override Apple's DataHub",
                    )
                    self.assertEqual(config["PlatformInfo"]["UpdateDataHub"], expect_update)

    def test_t2_macs_keep_native_datahub_across_all_spoof_modes(self) -> None:
        cases = (
            ("None", "", ""),
            ("None", "C02CUSTOM001", "C0200000000CUSTOM"),
            ("Minimal", "", ""),
            ("Moderate", "", ""),
            ("Advanced", "", ""),
        )
        for model in model_array.T2Macs:
            for level, sn, mlb in cases:
                with self.subTest(model=model, level=level, custom_sn=bool(sn)):
                    config = _run_smbios_build(model, level, custom_serial=sn, custom_mlb=mlb)
                    self.assertFalse(
                        config["UEFI"]["ProtocolOverrides"]["DataHub"],
                        f"{model} ({level}, custom_sn={bool(sn)}) must not override Apple's DataHub",
                    )

    def test_non_coprocessor_macs_keep_existing_datahub_behavior(self) -> None:
        cases = (
            ("None", "", "", False),
            ("Minimal", "", "", False),
            ("None", "C02CUSTOM001", "C0200000000CUSTOM", True),
            ("Moderate", "", "", True),
            ("Advanced", "", "", True),
        )
        for model in NON_COPROCESSOR_MODELS:
            for level, sn, mlb, expect_override in cases:
                with self.subTest(model=model, level=level, custom_sn=bool(sn)):
                    config = _run_smbios_build(model, level, custom_serial=sn, custom_mlb=mlb)
                    self.assertEqual(
                        config["UEFI"]["ProtocolOverrides"]["DataHub"],
                        expect_override,
                    )

    def test_full_t1_moderate_build_preserves_datahub_and_passes_ocvalidate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            c = constants.Constants()
            c.current_path = Path(tmp)
            c.custom_model = "MacBookPro14,3"
            c.detected_os = os_data.os_data.tahoe.value
            c.serial_settings = "Moderate"
            c.validate = True
            c.computer = copy.deepcopy(example_data.MacBookPro.MacBookPro133_Stock)
            c.computer.real_model = "MacBookPro14,3"

            with mock.patch.object(build.utilities, "cls"):
                build.BuildOpenCore("MacBookPro14,3", c)

            config = plistlib.loads(c.plist_path.read_bytes())
            self.assertFalse(config["UEFI"]["ProtocolOverrides"]["DataHub"])
            self.assertTrue(config["PlatformInfo"]["UpdateDataHub"])
            self.assertTrue(config["PlatformInfo"]["Automatic"])

            if sys.platform == "darwin" and c.ocvalidate_path.exists():
                proc = subprocess.run(
                    [str(c.ocvalidate_path), str(c.plist_path)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout)


if __name__ == "__main__":
    unittest.main()
