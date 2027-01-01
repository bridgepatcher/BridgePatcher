"""Unit tests for ignoring stored OpenCore settings that are greyed out on this Mac."""

import copy
import importlib
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import test_autopatch_followup as platform_stubs


def setUpModule():
    platform_stubs.setUpModule()


def tearDownModule():
    platform_stubs.tearDownModule()


class TestStoredSettingsThatAreGreyedOut(unittest.TestCase):

    def _launch(self, model, stored, t2_chip=False):
        constants    = importlib.import_module("bridgepatcher.constants")
        defaults     = importlib.import_module("bridgepatcher.support.defaults")
        example_data = importlib.import_module("bridgepatcher.datasets.example_data")
        os_data      = importlib.import_module("bridgepatcher.datasets.os_data")

        c = constants.Constants()
        c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
        c.computer.real_model = model
        c.computer.t2_chip = t2_chip
        c.detected_os = os_data.os_data.tahoe

        with tempfile.TemporaryDirectory() as tmp:
            settings_plist = Path(tmp) / "settings.plist"
            original = plistlib.dumps({f"GUI:{key}": value for key, value in stored.items()})
            settings_plist.write_bytes(original)
            store = mock.MagicMock(global_settings_plist=str(settings_plist))
            store.read_property.return_value = None
            with mock.patch.object(defaults.global_settings, "GlobalEnviromentSettings", return_value=store), \
                 mock.patch.object(defaults.global_settings, "migrate_legacy_developer_marker"), \
                 mock.patch.object(defaults.utilities, "get_nvram", return_value=None), \
                 mock.patch.object(defaults.utilities, "get_rom", return_value=None), \
                 mock.patch.object(defaults.utilities, "check_recovery", return_value=False):
                defaults.GenerateDefaults(model, True, c)
            # Ignored, not deleted
            self.assertEqual(settings_plist.read_bytes(), original)
        return c

    def test_ignored_where_greyed_out(self):
        c = self._launch("Macmini8,1", {
            "firewire_boot": True, "xhci_boot": True,
            "amd_gop_injection": True, "imac_vendor": "AMD", "imac_model": "Polaris", "metal_build": True,
            "set_alc_usage": False,
        }, t2_chip=True)
        for variable in ("firewire_boot", "xhci_boot", "amd_gop_injection", "metal_build"):
            self.assertIs(getattr(c, variable), False, variable)
        self.assertEqual((c.imac_vendor, c.imac_model), ("None", ""))
        self.assertIs(c.set_alc_usage, True)

    def test_kept_where_available(self):
        c = self._launch("Macmini8,1", {"disable_internal_ssd": True, "verbose_debug": True, "allow_oc_everywhere": True}, t2_chip=True)
        self.assertTrue(c.disable_internal_ssd and c.verbose_debug and c.allow_oc_everywhere)
        c = self._launch("Macmini8,1", {"fu_status": True, "fu_arguments": " -disable_sidecar_mac"}, t2_chip=True)
        self.assertEqual((c.fu_status, c.fu_arguments), (True, " -disable_sidecar_mac"))
        c = self._launch("iMac12,2", {
            "fu_status": True, "firewire_boot": True, "xhci_boot": True, "nvme_boot": True,
            "amd_gop_injection": True, "imac_vendor": "AMD", "imac_model": "Polaris", "metal_build": True,
        })
        self.assertTrue(c.fu_status and c.firewire_boot and c.xhci_boot and c.nvme_boot and c.amd_gop_injection and c.metal_build)
        self.assertEqual((c.imac_vendor, c.imac_model), ("AMD", "Polaris"))

    def test_unknown_models_still_launch(self):
        for model in ("VMware7,1", "MacBookAir10,1"):
            with self.subTest(model):
                self.assertTrue(self._launch(model, {"fu_status": True}).fu_status)


if __name__ == "__main__":
    unittest.main()
