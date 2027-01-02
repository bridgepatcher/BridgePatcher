"""Unit tests for the warning before a spoofed serial number is used on a managed Mac."""

import importlib
import pathlib
import plistlib
import subprocess
import tempfile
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
        "mdm_enrolled": False,
        "auto_update": True,
        "sip_status": True,
        "custom_sip_value": None,
        "recommended_sip_status": True,
        "mdm_user_sip": None,
    }
    return types.SimpleNamespace(**{**values, **overrides})


class TestMDM(unittest.TestCase):

    def setUp(self):
        self.mdm = importlib.import_module("bridgepatcher.support.mdm")

    def _profile(self, **settings):
        """A configuration profile with these settings"""
        return mock.patch.dict("sys.modules", {"CoreFoundation": types.SimpleNamespace(
            CFPreferencesAppValueIsForced=lambda key, _domain: key in settings,
            CFPreferencesCopyAppValue=lambda key, _domain: settings.get(key),
        )})

    def test_managed_update_settings(self):
        for key, (_, default) in self.mdm.UPDATE_POLICIES.items():
            allow = f"AllowChanging{key}"
            for enrolled, profile, expected in (
                (False, {}, None),
                (True,  {}, default),
                (True,  {allow: True}, None),
                (True,  {allow: False}, default),
                (False, {allow: False}, default),
                # The organization's own value comes first
                (True,  {key: True}, True),
                (True,  {key: False}, False),
                (False, {key: False}, False),
                (True,  {key: not default, allow: True}, not default),
                # Not a Boolean, or meant for another setting
                (True,  {key: "false"}, default),
                (True,  {allow: 1}, default),
                (True,  {"AllowChangingOther": True}, default),
            ):
                with self.subTest(key=key, enrolled=enrolled, profile=profile), self._profile(**profile):
                    constants = _constants(mdm_enrolled=enrolled)
                    self.assertIs(self.mdm.managed_update_setting(constants, key), expected)
                    for user_value in (True, False):
                        self.assertIs(self.mdm.update_setting(constants, key, user_value), user_value if expected is None else expected)

    def test_enrollment_checked_once_if_unknown(self):
        constants = _constants(mdm_enrolled=None)
        with self._profile(), mock.patch.object(self.mdm, "is_managed", return_value=True) as enrolled:
            for _ in range(2):
                self.assertIs(self.mdm.managed_update_setting(constants, "AutoAppUpdates"), True)
        enrolled.assert_called_once_with()

    def test_managed_settings_reach_the_updaters(self):
        auto_update = importlib.import_module("bridgepatcher.sys_patch.auto_patcher.auto_update")
        stored = {"AutoOpenCoreUpdates": False, "AutoT2WiFiFirmwareUpdates": False, "IncludePrereleases": True,
                  "AutoRootPatchUpdates": False, "AutoRootPatchAfterMacOSUpdate": False}
        readers = (
            self.mdm.auto_app_updates_enabled, auto_update.auto_opencore_updates_enabled,
            auto_update.auto_t2_wifi_firmware_updates_enabled, self.mdm.prereleases_included,
            auto_update.auto_root_patch_updates_enabled, auto_update.auto_root_patch_after_macos_update_enabled,
        )
        with mock.patch.object(self.mdm.global_settings, "GlobalEnviromentSettings") as settings:
            settings.return_value.read_property.side_effect = stored.get
            for enrolled, profile, expected in (
                (False, {}, [False, False, False, True, False, False]),
                (True,  {}, [True, True, True, False, True, True]),
                (True,  {f"AllowChanging{key}": True for key in self.mdm.UPDATE_POLICIES}, [False, False, False, True, False, False]),
                (True,  {"AutoOpenCoreUpdates": False, "IncludePrereleases": True, "AutoRootPatchUpdates": False}, [True, False, True, True, False, True]),
            ):
                with self.subTest(enrolled=enrolled, profile=profile), self._profile(**profile):
                    constants = _constants(mdm_enrolled=enrolled, auto_update=False)
                    self.assertEqual([reader(constants) for reader in readers], expected)
            # The user's own choice stays stored
            settings.return_value.write_property.assert_not_called()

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

    def test_assigned(self):
        with tempfile.TemporaryDirectory() as folder:
            found, not_found = pathlib.Path(folder, "found"), pathlib.Path(folder, "not_found")
            with mock.patch.multiple(self.mdm, ACTIVATION_RECORD_PATH=str(found), NO_ACTIVATION_RECORD_PATH=str(not_found)):
                self.assertFalse(self.mdm.is_assigned())
                found.touch()
                self.assertTrue(self.mdm.is_assigned())
                not_found.touch()
                self.assertFalse(self.mdm.is_assigned())
        with mock.patch.object(self.mdm.os, "stat", side_effect=PermissionError()):
            self.assertFalse(self.mdm.is_assigned())

    def test_chrome_managed(self):
        key = "CloudManagementEnrollmentToken"
        with tempfile.TemporaryDirectory() as folder:
            token = pathlib.Path(folder, key)
            with mock.patch.object(self.mdm, "CHROME_TOKEN_PATH", str(token)):
                for profile, expected in (({}, False), ({key: "secret"}, True), ({key: " "}, False), ({key: 1}, False)):
                    with self.subTest(profile=profile), self._profile(**profile):
                        self.assertIs(self.mdm.is_chrome_managed(), expected)
                with self._profile():
                    token.touch()
                    self.assertFalse(self.mdm.is_chrome_managed())
                    token.write_text("secret", encoding="utf-8")
                    self.assertTrue(self.mdm.is_chrome_managed())

    def test_chrome_policy_is_read_from_chrome(self):
        forced = mock.Mock(return_value=False)
        with mock.patch.dict("sys.modules", {"CoreFoundation": types.SimpleNamespace(
            CFPreferencesAppValueIsForced=forced, CFPreferencesCopyAppValue=None)}):
            self.mdm.is_chrome_managed()
        forced.assert_called_once_with("CloudManagementEnrollmentToken", "com.google.Chrome")

    def test_managed(self):
        checks = ("is_enrolled", "is_assigned", "is_chrome_managed")
        for managed in (None, *checks):
            with self.subTest(managed=managed), \
                 mock.patch.multiple(self.mdm, **{check: mock.Mock(return_value=check == managed) for check in checks}):
                self.assertIs(self.mdm.is_managed(), managed is not None)
                constants = _constants(mdm_enrolled=None)
                with self._profile():
                    self.assertIs(self.mdm.managed_update_setting(constants, "AutoAppUpdates"), True if managed else None)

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

    def _sync(self, constants, synchronized=True, policy=None, enrolled=True):
        core_foundation = types.SimpleNamespace(CFPreferencesAppSynchronize=mock.Mock(return_value=synchronized))
        with mock.patch.dict("sys.modules", {"CoreFoundation": core_foundation}), \
             mock.patch.object(self.mdm, "is_managed", return_value=enrolled), \
             mock.patch.object(self.mdm, "serial_policy", return_value=policy):
            result = self.mdm.sync_policies(constants)
        core_foundation.CFPreferencesAppSynchronize.assert_called_once_with("com.bridgepatcher.bridgepatcher")
        return result

    def test_sync_policies(self):
        for enrolled in (True, False):
            # Only reads, the settings are changed by enforce_serial_policy()
            constants = _constants(level="Advanced", mdm_enrolled=None, mdm_last_sync=0.0)
            with self.subTest(enrolled=enrolled):
                self.assertTrue(self._sync(constants, policy=False, enrolled=enrolled))
                self.assertIs(constants.mdm_enrolled, enrolled)
                self.assertGreater(constants.mdm_last_sync, 0)
                self.assertEqual(constants.serial_settings, "Advanced")

    def test_failed_sync_keeps_the_last_time(self):
        constants = _constants(mdm_enrolled=None, mdm_last_sync=1.0)
        self.assertFalse(self._sync(constants, synchronized=False))
        with mock.patch.dict("sys.modules", {"CoreFoundation": None}), mock.patch.object(self.mdm, "is_managed", return_value=True):
            self.assertFalse(self.mdm.sync_policies(constants))
        self.assertEqual(constants.mdm_last_sync, 1.0)

    def test_policy_summary(self):
        for policy, text in ((True, "Allowed"), (False, "Blocked"), (None, "Not set")):
            with self.subTest(policy=policy), mock.patch.object(self.mdm, "serial_policy", return_value=policy):
                self.assertIn(text, self.mdm.policy_summary(_constants(mdm_last_sync=1.0)))
                self.assertIn("Not yet", self.mdm.policy_summary(_constants(mdm_last_sync=0.0)))

    def test_policy_summary_update_settings(self):
        with self._profile(AutoAppUpdates=False, AllowChangingIncludePrereleases=True):
            summary = self.mdm.policy_summary(_constants(mdm_enrolled=True, mdm_last_sync=0.0))
        for line in ("Automatic app updates: Off", "Automatic OpenCore updates: On", "Pre-releases: You decide"):
            self.assertIn(line, summary)

    def test_sip_policy(self):
        for recommended, default in ((True, (True, None)), (False, (False, None))):
            for profile, expected in (
                ({}, None),
                ({"AllowChangingSIP": False}, default),
                ({"AllowChangingSIP": True}, None),
                ({"SIPValue": "0xFFF"}, (recommended, "0xfff")),
                ({"SIPValue": " 0XA03 "}, (recommended, "0xa03")),
                ({"SIPValue": "0x0"}, default),
                ({"SIPValue": "0x803"}, (False, None)),
                # The organization's own value comes first
                ({"SIPValue": "0x867", "AllowChangingSIP": False}, (recommended, "0x867")),
                ({"SIPValue": "0x867", "AllowChangingSIP": True}, (recommended, "0x867")),
                # Not valid
                *(({"SIPValue": value}, None) for value in ("", "0x", "803", "0x1000", "-0x1", "0x8_03", "0x803 0x1", 803, 0, True, False)),
                ({"SIPValue": "803", "AllowChangingSIP": False}, default),
                # Not a Boolean
                ({"AllowChangingSIP": 0}, None),
            ):
                for user in ((True, None), (False, None), (True, "0xa03"), (False, "0xfff")):
                    constants = _constants(sip_status=user[0], custom_sip_value=user[1], recommended_sip_status=recommended, mdm_enrolled=True)
                    with self.subTest(recommended=recommended, profile=profile, user=user):
                        with self._profile(**profile):
                            for _ in range(2):
                                self.assertIs(self.mdm.apply_sip_policy(constants), expected is not None)
                                self.assertEqual((constants.sip_status, constants.custom_sip_value), expected or user)
                        # The user's own choice is used again without the policy
                        with self._profile():
                            self.assertFalse(self.mdm.apply_sip_policy(constants))
                        self.assertEqual((constants.sip_status, constants.custom_sip_value), user)

    def test_sip_policy_only_for_this_mac(self):
        for overrides in ({"custom_model": "iMac17,1"}, {"validate": True}):
            constants = _constants(custom_sip_value="0xa03", **overrides)
            with self.subTest(overrides=overrides), self._profile(SIPValue="0xFFF"):
                self.assertFalse(self.mdm.apply_sip_policy(constants))
                self.assertEqual(constants.custom_sip_value, "0xa03")

    def test_too_strict_sip_value_is_ignored(self):
        for reason, model, recommended, installed in (
            ("T2 Mac",                 "Macmini8,1",     False, False),
            ("T2 Mac, no defaults",    "Macmini8,1",     True,  False),
            ("needs root patches",     "iMac12,2",       False, False),
            ("root patches installed", "MacBookPro14,3", True,  True),
            (None,                     "MacBookPro14,3", True,  False),
        ):
            for profile, value in (
                ({"SIPValue": "0x0"}, 0x0), ({"SIPValue": "0x3"}, 0x3), ({"SIPValue": "0x800"}, 0x800), ({"SIPValue": "0x7FC"}, 0x7FC),
                ({"SIPValue": "0x803"}, 0x803), ({"SIPValue": "0xA03"}, 0xA03), ({"SIPValue": "0xFFF"}, 0xFFF),
                ({"AllowChangingSIP": False}, 0x0),
            ):
                expected = 0x803 if reason and value & 0x803 != 0x803 else value
                constants = _constants(model=model, recommended_sip_status=recommended, mdm_last_sync=0.0)
                with self.subTest(reason=reason, profile=profile), self._profile(**profile), \
                     mock.patch.object(self.mdm.utilities, "find_any_patcher_manifest", return_value="manifest" if installed else None):
                    self.assertEqual(self.mdm.managed_sip_value(constants), expected)
                    self.assertTrue(self.mdm.apply_sip_policy(constants))
                    used = int(constants.custom_sip_value, 16) if constants.custom_sip_value else (0x0 if constants.sip_status else 0x803)
                    self.assertEqual(used, expected)
                    ignored = "SIPValue" in profile and expected != value
                    self.assertEqual("is ignored" in self.mdm.sip_policy_text(constants), ignored)
                    self.assertEqual("is ignored" in self.mdm.policy_summary(constants), ignored)

    def test_sip_policy_text(self):
        mdm = self.mdm
        for profile, hint in (
            ({"SIPValue": "0xFFF"}, mdm.SIP_ALL_OFF_TEXT),
            ({"SIPValue": "0xA03"}, "set to 0xa03"),
            ({"AllowChangingSIP": False}, mdm.SIP_BLOCKED_TEXT),
        ):
            with self.subTest(profile=profile), self._profile(**profile):
                text = mdm.sip_policy_text(_constants())
                self.assertIn(hint, text)
                self.assertEqual(mdm.SIP_ALL_OFF_TEXT in text, hint == mdm.SIP_ALL_OFF_TEXT)

    def test_policy_summary_sip(self):
        for profile, text in (
            ({}, "You decide"), ({"AllowChangingSIP": False}, "Can't be changed"), ({"SIPValue": "0xFFF"}, "Set to 0xfff"),
            ({"SIPValue": "0x0"}, "Set to 0x0"), ({"SIPValue": 803}, "You decide"),
        ):
            with self.subTest(profile=profile), self._profile(**profile):
                self.assertIn(f"(SIP): {text}", self.mdm.policy_summary(_constants(mdm_last_sync=0.0)))

    def test_log_build_warning(self):
        for policy, enrolled, logged, build in (
            (None,  True,  True,  True),
            (None,  False, False, True),
            (True,  True,  False, True),
            (False, True,  True,  False),
            (False, False, True,  False),
        ):
            with self.subTest(policy=policy, enrolled=enrolled), \
                 mock.patch.object(self.mdm, "is_managed", return_value=enrolled), \
                 mock.patch.object(self.mdm, "serial_policy", return_value=policy), \
                 mock.patch.object(self.mdm.logging, "warning") as warning:
                self.assertEqual(self.mdm.log_build_warning(_constants(level="Advanced")), build)
                self.assertEqual(warning.called, logged)

    def test_policy_ignored_without_a_new_serial(self):
        with mock.patch.object(self.mdm, "serial_policy", return_value=False):
            self.assertTrue(self.mdm.log_build_warning(_constants()))

    def test_reset_only_if_blocked(self):
        both = ("C02TEST00001", "C02000000TEST0001")
        for policy, constants, reset in (
            (False, _constants(level="Advanced"), True),
            (False, _constants(level="Advanced", serials=both), True),
            (False, _constants(serials=both), True),
            (False, _constants(level="Moderate"), False),
            (False, _constants(level="Advanced", custom_model="iMac17,1"), False),
            (None,  _constants(level="Advanced", serials=both), False),
            (True,  _constants(level="Advanced", serials=both), False),
        ):
            before = vars(constants).copy()
            with self.subTest(policy=policy, before=before), \
                 mock.patch.object(self.mdm, "serial_policy", return_value=policy), \
                 mock.patch.object(self.mdm, "is_managed", return_value=True), \
                 mock.patch.object(self.mdm.global_settings, "GlobalEnviromentSettings") as settings:
                self.assertEqual(self.mdm.enforce_serial_policy(constants), reset)
                if reset:
                    settings.return_value.write_property.assert_called_once_with("GUI:serial_settings", "None")
                    self.assertEqual(constants.serial_settings, "None")
                    self.assertFalse(self.mdm.build_changes_serial(constants))
                    self.assertFalse(self.mdm.enforce_serial_policy(constants))
                else:
                    settings.assert_not_called()
                    self.assertEqual(vars(constants), before)

    def test_documented_profile(self):
        text = (platform_stubs.REPO_ROOT / "docs" / "MDM.md").read_text(encoding="utf-8")
        profile = plistlib.loads(text.split("```xml\n")[1].split("```")[0].encode())
        content = profile["PayloadContent"][0]["PayloadContent"]
        settings = content["com.bridgepatcher.bridgepatcher"]["Forced"][0]["mcx_preference_settings"]
        self.assertEqual(settings, {self.mdm.SERIAL_POLICY_KEY: False})


if __name__ == "__main__":
    unittest.main()
