"""Unit tests for the installer's newer version check: only verified releases are recommended."""

from __future__ import annotations

import unittest
from unittest import mock

from bridgepatcher.support import updates

SHA256 = "a" * 64
NEWEST = "https://github.com/o/r/releases/download/3.0.0/BridgePatcher.pkg"
NEWER  = "https://github.com/o/r/releases/download/2.0.0/BridgePatcher.pkg"


def _release(name: str = "BridgePatcher.pkg", digest: str | None = f"sha256:{SHA256}") -> dict:
    return {"assets": [{"name": name, "digest": digest}]}


class TestNewestVerifiedPackage(unittest.TestCase):
    """"--newest_verified_package", run by the installer's preinstall script"""

    def _run(self, newest: dict) -> tuple[int, list]:
        """
        Result and output for two packages, of which only the older one is certain to be genuine
        """
        def result(key: str, default: object) -> object:
            return lambda url, *_, **__: newest.get(key, default) if "/3.0.0" in url else default

        with mock.patch.object(updates, "_release_metadata", side_effect=result("release", _release())), \
             mock.patch.object(updates, "published_sha256", side_effect=result("published", (SHA256, ""))), \
             mock.patch.object(updates, "verify_package_attestation", side_effect=result("attested", (True, ""))), \
             mock.patch("builtins.print") as printed:
            code = updates.newest_verified_package_command([NEWEST, NEWER])
        return code, [call.args[0] for call in printed.call_args_list]

    def test_genuine(self) -> None:
        self.assertEqual(self._run({}), (0, [NEWEST]))

    def test_unverified_is_skipped(self) -> None:
        for newest in (
            {"release": None},
            {"release": _release(name="Other.pkg")},
            {"release": _release(digest=None)},
            {"published": (None, "no checksum")},
            {"attested": (False, "not attested")},
        ):
            with self.subTest(newest):
                self.assertEqual(self._run(newest), (0, [NEWER]))

    def test_none_verified(self) -> None:
        with mock.patch.object(updates, "_release_metadata", return_value=None), mock.patch("builtins.print") as printed:
            self.assertEqual(updates.newest_verified_package_command([NEWEST, NEWER]), 1)
        printed.assert_not_called()


if __name__ == "__main__":
    unittest.main()
