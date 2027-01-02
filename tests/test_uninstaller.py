"""Unit tests for "Uninstall BridgePatcher...": the uninstaller is never opened unverified."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import types
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from bridgepatcher import constants
from bridgepatcher.support import uninstaller, updates
from ci_tooling.build_modules import package_scripts

PACKAGE   = b"uninstaller"
SHA256    = hashlib.sha256(PACKAGE).hexdigest()
CONSTANTS = types.SimpleNamespace(
    update_channels={"official": {"repo": "https://github.com/o/r/"}, "fork": {"repo": "https://github.com/f/r/"}},
    update_channel="fork", installed_update_channel="official", patcher_version="1.2.3",
    bundle_identifier="com.bridgepatcher.bridgepatcher", mdm_enrolled=False,
)


class TestOpenVerifiedUninstaller(unittest.TestCase):

    def _open(self, status: str = updates._FETCH_OK, published: tuple = (SHA256, ""), attested: tuple = (True, ""), copied: bytes = PACKAGE, stage_error: str = "") -> bool:
        def run_as_root(command: list, **_) -> subprocess.CompletedProcess:
            self.assertEqual(command[0], "/bin/cp")
            Path(command[2]).write_bytes(copied)
            return subprocess.CompletedProcess(command, 0, "", None)

        @contextmanager
        def staging_dir(*_, **__):
            if stage_error:
                raise PermissionError(stage_error)
            with tempfile.TemporaryDirectory() as directory:
                yield Path(directory)

        response = types.SimpleNamespace(content=PACKAGE)
        with mock.patch.object(updates, "_fetch_release_file", return_value=(status, response, "reason")), \
             mock.patch.object(updates, "release_asset_api_url", return_value=None), \
             mock.patch.object(updates, "published_sha256", return_value=published), \
             mock.patch.object(updates, "verify_package_attestation", return_value=attested) as self.verify, \
             mock.patch.object(uninstaller.utilities, "root_owned_staging_dir", staging_dir), \
             mock.patch.object(uninstaller.system_lock, "path_is_root_only", return_value=True), \
             mock.patch.object(uninstaller.subprocess_wrapper, "run_as_root", side_effect=run_as_root), \
             mock.patch.object(uninstaller.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as self.launch:
            return uninstaller.open_verified_uninstaller(CONSTANTS)

    def test_verified_uninstaller_is_opened(self) -> None:
        self.assertTrue(self._open())
        self.launch.assert_called_once()
        self.verify.assert_called_once_with(
            f"https://github.com/o/r/releases/download/1.2.3/{constants.UNINSTALLER_PKG_NAME}", SHA256, bundle_asset=constants.INSTALLER_PKG_NAME
        )

    def test_never_opened_unverified(self) -> None:
        cases = {
            "not on the release": {"status": updates._FETCH_ABSENT},
            "download failed":    {"status": updates._FETCH_UNREACHABLE},
            "no checksum":        {"published": (None, "no checksum")},
            "wrong checksum":     {"published": ("0" * 64, "")},
            "not attested":       {"attested": (False, "not attested")},
            "changed afterwards": {"copied": b"malware"},
            "staging failed":     {"stage_error": "not root-only"},
        }
        for name, values in cases.items():
            with self.subTest(name):
                with self.assertRaises(uninstaller.UninstallerError):
                    self._open(**values)
                self.launch.assert_not_called()

    def test_missing_uninstaller_is_told_apart(self) -> None:
        """Only a 404 asks to update first, not a failed download or verification"""
        with self.assertRaises(uninstaller.UninstallerNotAvailableError):
            self._open(status=updates._FETCH_ABSENT)
        for values in ({"status": updates._FETCH_UNREACHABLE}, {"published": (None, "no checksum")}, {"attested": (False, "not attested")}):
            with self.subTest(values):
                with self.assertRaises(uninstaller.UninstallerError) as raised:
                    self._open(**values)
                self.assertNotIsInstance(raised.exception, uninstaller.UninstallerNotAvailableError)

    def test_cancelled_administrator_prompt(self) -> None:
        self.assertFalse(self._open(stage_error="User canceled the request"))
        self.launch.assert_not_called()


class TestFindUpdate(unittest.TestCase):
    """The installed version has no uninstaller on GitHub"""

    def _find(self, update: dict | None = None, last_error: str | None = None, unsupported: dict | None = None, error: Exception | None = None, prereleases: bool = True) -> tuple[str, str]:
        checker = mock.Mock(last_error=last_error, unsupported_version=unsupported)
        checker.check_binary_updates.side_effect = error
        checker.check_binary_updates.return_value = update
        with mock.patch.object(updates, "CheckBinaryUpdates", return_value=checker), \
             mock.patch.object(updates, "unsupported_version_message", return_value="unsupported"), \
             mock.patch.object(uninstaller.mdm.global_settings, "GlobalEnviromentSettings") as settings:
            settings.return_value.read_property.return_value = prereleases
            result = uninstaller.find_update(CONSTANTS)
        # Ignores a snooze: the user is waiting for an answer
        checker.check_binary_updates.assert_called_once_with(manual=True)
        return result

    def test_update_offered(self) -> None:
        self.assertEqual(self._find({"Version": "1.2.4"}), ("1.2.4", ""))
        self.assertEqual(self._find({"Version": "1.0.0", "ChannelSwitch": True}), ("1.0.0", ""))

    def test_no_update_offered(self) -> None:
        self.assertEqual(self._find(), ("", ""))
        self.assertEqual(self._find({"Version": "1.2.3"}), ("", ""))
        self.assertEqual(self._find({"Version": "1.0.0"}), ("", ""))

    def test_prerelease_hint(self) -> None:
        self.assertIn("Include pre-releases", self._find(prereleases=False)[1])
        self.assertEqual(self._find({"Version": "1.2.4"}, prereleases=False), ("1.2.4", ""))
        self.assertEqual(self._find(last_error="offline", prereleases=False), ("", "offline"))

    def test_reason(self) -> None:
        self.assertEqual(self._find(last_error="offline"), ("", "offline"))
        self.assertEqual(self._find(last_error="no package", unsupported={"Version": "2"}), ("", "unsupported"))
        version, reason = self._find(error=ValueError("bad JSON"))
        self.assertEqual(version, "")
        self.assertIn("bad JSON", reason)


class TestVerifyCommand(unittest.TestCase):
    """"--verify_uninstaller", run by the uninstaller's own script"""

    def _verify(self, sha256: str = SHA256, published: tuple = (SHA256, ""), attested: tuple = (True, "")) -> int:
        with mock.patch.object(updates, "published_sha256", return_value=published), \
             mock.patch.object(updates, "verify_package_attestation", return_value=attested), \
             mock.patch("builtins.print") as self.printed:
            return uninstaller.verify_command(CONSTANTS, sha256)

    def test_genuine(self) -> None:
        self.assertEqual(self._verify(), 0)
        self.assertEqual(self._verify(sha256=SHA256.upper()), 0)
        self.printed.assert_not_called()

    def test_not_genuine(self) -> None:
        for values in ({"sha256": "0" * 64}, {"published": (None, "no checksum")}, {"attested": (False, "not attested")}):
            with self.subTest(values):
                self.assertEqual(self._verify(**values), 1)
                self.printed.assert_called_once()


@unittest.skipUnless(shutil.which("zsh"), "needs zsh")
class TestUninstallScriptResult(unittest.TestCase):
    """The uninstaller's script only succeeds if it uninstalled something"""

    USER_FILE = f"Users/someone/{package_scripts.USER_FILES[0]}"

    def _uninstall(self, *files: str, undeletable: str = "") -> subprocess.CompletedProcess:
        """
        Run the script on a temporary folder instead of a disk, without checking the package
        """
        script = package_scripts.GenerateScripts().uninstall()
        self.assertIn("\n_verifyPackage || exit 1\n", script)
        script = script.replace("\n_verifyPackage || exit 1\n", "\n")
        with tempfile.TemporaryDirectory() as directory:
            volume = Path(directory, "volume")
            volume.mkdir()
            # Neither root nor a second user is needed: every home belongs to user 501,
            # and rm fails for paths that contain 'undeletable'
            tools = {
                "/usr/bin/stat": "echo 501",
                "/usr/bin/sudo": 'shift 2; exec "$@"',
                "/bin/rm": f'case "$*" in *"{undeletable or "/nothing/"}"*) exit 1;; esac; exec rm "$@"',
            }
            for path, body in tools.items():
                tool = Path(directory, Path(path).name)
                tool.write_text(f"#!/bin/sh\n{body}\n")
                tool.chmod(0o755)
                script = script.replace(f"{path} ", f"{tool} ")
            for file in files:
                (volume / file).parent.mkdir(parents=True, exist_ok=True)
                (volume / file).touch()
            script_path = Path(directory, "preinstall")
            script_path.write_text(script, encoding="utf-8")
            result = subprocess.run(
                ["zsh", "--no-rcs", str(script_path), "package", "/", str(volume), "/"],
                capture_output=True, text=True, check=False, env={**os.environ, "COMMAND_LINE_INSTALL": "1"},
            )
            self.remaining = [file for file in files if (volume / file).exists()]
        self.assertEqual(result.stderr, "")
        return result

    def test_nothing_to_uninstall(self) -> None:
        result = self._uninstall()
        self.assertEqual(result.returncode, 1)
        self.assertIn("Nothing to uninstall", result.stdout)

    def test_uninstalled(self) -> None:
        # The app, a leftover setting or a legacy install alone is enough
        for file in (package_scripts.MAIN_APP_PATH, self.USER_FILE, package_scripts.LEGACY_MAIN_APP_PATH):
            with self.subTest(file):
                result = self._uninstall(file)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertEqual(self.remaining, [])

    def test_app_not_removed(self) -> None:
        result = self._uninstall(package_scripts.MAIN_APP_PATH, package_scripts.HELPER_PATH, undeletable=package_scripts.MAIN_APP_PATH)
        self.assertEqual(result.returncode, 1)
        self.assertIn("not completely uninstalled", result.stdout)
        self.assertEqual(self.remaining, [package_scripts.MAIN_APP_PATH])

    def test_user_file_not_removed(self) -> None:
        self.assertEqual(self._uninstall(package_scripts.MAIN_APP_PATH, self.USER_FILE, undeletable=self.USER_FILE).returncode, 0)
        result = self._uninstall(self.USER_FILE, undeletable=self.USER_FILE)
        self.assertEqual(result.returncode, 1)
        self.assertIn("not completely uninstalled", result.stdout)


if __name__ == "__main__":
    unittest.main()
