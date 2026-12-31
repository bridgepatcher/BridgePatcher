"""Unit tests for keeping the Advanced SMBIOS serial numbers and UUID across builds and updates."""

import copy
import importlib
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

import test_autopatch_followup as platform_stubs


def setUpModule():
    platform_stubs.setUpModule()


def tearDownModule():
    platform_stubs.tearDownModule()


class TestAdvancedIdentity(unittest.TestCase):

    def setUp(self):
        self.stored = {}
        self.nvram = {}
        self.system_id = None
        self.generated = 0
        self.can_write = True

    def _macserial(self, *args, **kwargs):
        self.generated += 1
        return mock.MagicMock(returncode=0, stdout=f"C02TEST{self.generated:05} | C02000000TEST{self.generated:04}\n".encode())

    def _write(self, key, value):
        if self.can_write:
            self.stored[key] = value
        return self.can_write

    def _build(self, model="Macmini8,1", version="1.0", **overrides):
        """
        One Advanced build in a freshly launched app, returns (serial, board serial, UUID)
        """
        constants    = importlib.import_module("bridgepatcher.constants")
        smbios       = importlib.import_module("bridgepatcher.efi_builder.smbios")
        example_data = importlib.import_module("bridgepatcher.datasets.example_data")
        os_data      = importlib.import_module("bridgepatcher.datasets.os_data")
        plistlib     = importlib.import_module("plistlib")

        store = mock.MagicMock()
        store.read_property.side_effect = self.stored.get
        store.write_property.side_effect = self._write

        with tempfile.TemporaryDirectory() as tmp:
            c = constants.Constants()
            config = plistlib.loads(c.plist_template.read_bytes())
            c.current_path = Path(tmp)
            c.kexts_path.mkdir(parents=True, exist_ok=True)
            c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
            c.computer.real_model = model
            c.computer.reported_model = "MacBookPro16,1"
            c.detected_os = os_data.os_data.tahoe.value
            c.disallow_cpufriend = True
            c.serial_settings = "Advanced"
            c.override_smbios = "MacBookPro16,1"
            c.patcher_version = version
            for name, value in overrides.items():
                setattr(c, name, value)

            with mock.patch.object(smbios.global_settings, "GlobalEnviromentSettings", return_value=store), \
                 mock.patch.object(smbios.utilities, "get_patcher_nvram", side_effect=self.nvram.get), \
                 mock.patch.object(smbios.utilities, "get_system_id", return_value=self.system_id), \
                 mock.patch.object(smbios.subprocess, "run", side_effect=self._macserial):
                smbios.BuildSMBIOS(model, c, config).set_smbios()

        generic = config["PlatformInfo"]["Generic"]
        nvram = config["NVRAM"]["Add"][constants.NVRAM_GUID]
        self.assertEqual(nvram["BridgePatcher-Spoofed-SN"], generic["SystemSerialNumber"])
        self.assertEqual(nvram["BridgePatcher-Spoofed-MLB"], generic["MLB"])
        return generic["SystemSerialNumber"], generic["MLB"], generic["SystemUUID"]

    def test_kept_across_updates(self):
        for model in ("Macmini8,1", "iMac14,2"):
            with self.subTest(model=model):
                self.stored.clear()
                first = self._build(model)
                self.assertEqual(self._build(model), first)
                self.assertEqual(self._build(model, version="2.0"), first)

    def test_opt_in_changes_once_per_update(self):
        first = self._build()
        self.assertEqual(self._build(new_serial_after_update=True), first)
        second = self._build(version="2.0", new_serial_after_update=True)
        for old, new in zip(first, second):
            self.assertNotEqual(old, new)
        self.assertEqual(self._build(version="2.0", new_serial_after_update=True), second)

    def test_opt_in_ignores_serials_read_from_nvram(self):
        # defaults.py fills the custom serials from the booted OpenCore on non-T2 Macs
        first = self._build("iMac14,2")
        carried = {"custom_serial_number": first[0], "custom_board_serial_number": first[1]}
        self.assertEqual(self._build("iMac14,2", version="2.0", **carried), first)
        third = self._build("iMac14,2", version="3.0", new_serial_after_update=True, **carried)
        self.assertNotEqual(third[0], first[0])
        # Not restarted yet, so NVRAM still holds the old one
        self.assertEqual(self._build("iMac14,2", version="3.0", new_serial_after_update=True, **carried), third)

    def test_opt_in_keeps_entered_serials(self):
        custom = {"custom_serial_number": "CUSTOMSN", "custom_board_serial_number": "CUSTOMMLB"}
        self.stored["GUI:custom_serial_number"] = "CUSTOMSN"
        first = self._build(new_serial_after_update=True, **custom)
        self.assertEqual(first[:2], ("CUSTOMSN", "CUSTOMMLB"))
        self.assertEqual(self._build(version="2.0", new_serial_after_update=True, **custom), first)

    def test_removed_custom_serials_are_not_kept(self):
        self.stored["GUI:custom_serial_number"] = "CUSTOMSN"
        self._build(custom_serial_number="CUSTOMSN", custom_board_serial_number="CUSTOMMLB")
        self.stored["GUI:custom_serial_number"] = ""
        self.assertNotEqual(self._build()[0], "CUSTOMSN")

    def test_taken_over_from_booted_opencore(self):
        current = uuid.uuid4()
        self.nvram = {"Spoofed-SN": "BOOTEDSN", "Spoofed-MLB": "BOOTEDMLB"}
        self.system_id = current.bytes
        expected = ("BOOTEDSN", "BOOTEDMLB", str(current).upper())
        self.assertEqual(self._build(), expected)
        self.nvram = {}
        self.assertEqual(self._build(version="2.0"), expected)

    def test_new_serial_for_another_spoof_model(self):
        first = self._build()
        second = self._build(override_smbios="Macmini8,1")
        for old, new in zip(first, second):
            self.assertNotEqual(old, new)

    def test_other_targets_do_not_share_the_identity(self):
        first = self._build()
        stored = copy.deepcopy(self.stored)
        for overrides in ({"custom_model": "Macmini8,1"}, {"validate": True}):
            with self.subTest(**overrides):
                self.assertNotEqual(self._build(**overrides)[0], first[0])
                self.assertEqual(self.stored, stored)

    def test_damaged_or_unwritable_settings_still_build(self):
        self.can_write = False
        for damaged in (None, "text", {}, {"Model": 1}, {
            "Model": "MacBookPro16,1", "SerialNumber": "A", "BoardSerialNumber": "B", "SystemUUID": "no", "Version": "1.0",
        }):
            with self.subTest(damaged=damaged):
                self.stored = {"SMBIOSIdentity": damaged}
                self.assertTrue(self._build()[0].startswith("C02TEST"))


if __name__ == "__main__":
    unittest.main()
