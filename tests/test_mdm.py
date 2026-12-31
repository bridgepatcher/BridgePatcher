"""Unit tests for the warning before a spoofed serial number is used on an MDM enrolled Mac."""

import importlib
import plistlib
import subprocess
import types
import unittest
from unittest import mock

import test_autopatch_followup as platform_stubs


def setUpModule():
    platform_stubs.setUpModule()


def tearDownModule():
    platform_stubs.tearDownModule()


TAHOE = 25


def _constants(model="MacBookPro14,3", level="None", serials=("", ""), **overrides):
    values = {
        "computer": types.SimpleNamespace(real_model=model),
        "custom_model": None,
        "validate": False,
        "serial_settings": level,
        "custom_serial_number": serials[0],
        "custom_board_serial_number": serials[1],
        "allow_oc_everywhere": False,
        "allow_native_spoofs": False,
        "detected_os": TAHOE,
        "bundle_identifier": "com.bridgepatcher.bridgepatcher",
    }
    return types.SimpleNamespace(**{**values, **overrides})


class TestMDM(unittest.TestCase):

    def setUp(self):
        self.mdm = importlib.import_module("bridgepatcher.support.mdm")

    def _enrolled(self, output):
        with mock.patch.object(self.mdm.subprocess, "run", return_value=mock.Mock(stdout=output.encode())):
            return self.mdm.is_enrolled()

    def test_enrollment(self):
        self.assertTrue(self._enrolled("Enrolled via DEP: No\nMDM enrollment: Yes (User Approved)\n"))
        self.assertTrue(self._enrolled("Enrolled via DEP: Yes\nMDM enrollment: Yes\nMDM server: https://mdm.example.org/\n"))
        self.assertFalse(self._enrolled("Enrolled via DEP: No\nMDM enrollment: No\n"))

    def test_unknown_enrollment_never_warns(self):
        self.assertFalse(self._enrolled(""))
        self.assertFalse(self._enrolled("profiles: unknown command"))
        for error in (FileNotFoundError(), subprocess.TimeoutExpired("profiles", 15)):
            with mock.patch.object(self.mdm.subprocess, "run", side_effect=error):
                self.assertFalse(self.mdm.is_enrolled())

    def test_build_changes_serial(self):
        both = ("C02TEST00001", "C02000000TEST0001")
        for expected, constants in (
            (False, _constants()),
            (False, _constants(level="Minimal")),
            (False, _constants(level="Moderate", serials=both)),
            (True,  _constants(level="Advanced")),
            (True,  _constants(model="Macmini8,1", level="Advanced")),
            (True,  _constants(serials=both)),
            (False, _constants(serials=(both[0], ""))),
            # T2 Macs ignore custom serial numbers without spoofing
            (False, _constants(model="Macmini8,1", serials=both)),
            (False, _constants(level="Advanced", allow_oc_everywhere=True)),
            # Another Mac, or a validation build
            (False, _constants(level="Advanced", custom_model="iMac17,1")),
            (True,  _constants(level="Advanced", custom_model="MacBookPro14,3")),
            (False, _constants(level="Advanced", validate=True)),
        ):
            with self.subTest(constants=constants):
                self.assertEqual(self.mdm.build_changes_serial(constants), expected)

    def test_policy_only_from_a_profile(self):
        for expected, forced, value in (
            (None,  False, True),
            (None,  False, False),
            (True,  True,  True),
            (False, True,  False),
            (None,  True,  "false"),
        ):
            core_foundation = types.SimpleNamespace(
                CFPreferencesAppValueIsForced=mock.Mock(return_value=forced),
                CFPreferencesCopyAppValue=mock.Mock(return_value=value),
            )
            with self.subTest(forced=forced, value=value), mock.patch.dict("sys.modules", {"CoreFoundation": core_foundation}):
                self.assertIs(self.mdm.serial_policy(_constants()), expected)
                core_foundation.CFPreferencesAppValueIsForced.assert_called_once_with(
                    "AllowSerialNumberSpoofing", "com.bridgepatcher.bridgepatcher"
                )

    def test_log_build_warning(self):
        for policy, enrolled, logged, build in (
            (None,  True,  True,  True),
            (None,  False, False, True),
            (True,  True,  False, True),
            (False, True,  True,  False),
            (False, False, True,  False),
        ):
            with self.subTest(policy=policy, enrolled=enrolled), \
                 mock.patch.object(self.mdm, "is_enrolled", return_value=enrolled), \
                 mock.patch.object(self.mdm, "serial_policy", return_value=policy), \
                 mock.patch.object(self.mdm.logging, "warning") as warning:
                self.assertEqual(self.mdm.log_build_warning(_constants(level="Advanced")), build)
                self.assertEqual(warning.called, logged)

    def test_policy_ignored_without_a_new_serial(self):
        with mock.patch.object(self.mdm, "serial_policy", return_value=False):
            self.assertTrue(self.mdm.log_build_warning(_constants()))

    def test_documented_profile(self):
        text = (platform_stubs.REPO_ROOT / "docs" / "MDM.md").read_text(encoding="utf-8")
        profile = plistlib.loads(text.split("```xml\n")[1].split("```")[0].encode())
        content = profile["PayloadContent"][0]["PayloadContent"]
        settings = content["com.bridgepatcher.bridgepatcher"]["Forced"][0]["mcx_preference_settings"]
        self.assertEqual(settings, {self.mdm.SERIAL_POLICY_KEY: False})


if __name__ == "__main__":
    unittest.main()
