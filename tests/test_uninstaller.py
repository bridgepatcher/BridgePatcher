"""Unit tests for "Uninstall BridgePatcher...": the uninstaller is never opened unverified."""

from __future__ import annotations

import hashlib
import subprocess
import tempfile
import types
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from bridgepatcher import constants
from bridgepatcher.support import uninstaller, updates

PACKAGE   = b"uninstaller"
SHA256    = hashlib.sha256(PACKAGE).hexdigest()
CONSTANTS = types.SimpleNamespace(
    update_channels={"official": {"repo": "https://github.com/o/r/"}, "fork": {"repo": "https://github.com/f/r/"}},
    update_channel="fork", installed_update_channel="official", patcher_version="1.2.3",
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

    def test_cancelled_administrator_prompt(self) -> None:
        self.assertFalse(self._open(stage_error="User canceled the request"))
        self.launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
