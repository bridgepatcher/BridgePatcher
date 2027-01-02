"""Unit tests for "Older Versions...": never a downgrade, never while updates are forced, never unverified."""

from __future__ import annotations

import types
import unittest
from unittest import mock

from packaging import version

from bridgepatcher import constants
from bridgepatcher.support import attestation, updates

PACKAGE     = constants.INSTALLER_PKG_NAME
ATTESTATION = attestation.bundle_name(PACKAGE)
CHECKSUMS   = updates.CHECKSUM_FILE_NAMES[0]
SHA256      = "a" * 64
RELEASES    = [
    {"Version": tag, "Link": f"https://github.com/o/r/releases/download/{tag}/{PACKAGE}", "Release": {"tag_name": tag}}
    for tag in ("4.0.0.2024000", "4.0.0.2023000", "4.0.0.2022000")
]


def _release(tag: str, missing: str = "", null_link: str = "", **values) -> dict:
    """GitHub API entry of a release, optionally without an asset or without its link"""
    return {
        "tag_name": tag,
        "name": f"{tag} - test",
        "assets": [
            {"name": name, "browser_download_url": None if name == null_link else f"https://github.com/o/r/releases/download/{tag}/{name}"}
            for name in (PACKAGE, ATTESTATION, CHECKSUMS) if name != missing
        ],
        **values,
    }


class TestOlderReleases(unittest.TestCase):
    """Which releases CheckBinaryUpdates._older_releases() lists"""

    def _listed(self, *releases, installed: str = "4.0.0.2021000", newest: str = "4.0.0.2025000", include_prerelease: bool = False) -> list:
        checker = updates.CheckBinaryUpdates(types.SimpleNamespace(patcher_version=installed, special_build=False))
        older = checker._older_releases(list(releases), version.parse(newest), include_prerelease)
        return [str(entry["Version"]) for entry in older]

    def test_only_versions_between_installed_and_newest(self) -> None:
        releases = [_release(f"4.0.0.20{beta}000") for beta in (20, 21, 22, 24, 23, 25, 26)]
        self.assertEqual(self._listed(*releases), ["4.0.0.2024000", "4.0.0.2023000", "4.0.0.2022000"])

    def test_nothing_in_between(self) -> None:
        releases = [_release(f"4.0.0.20{beta}000") for beta in (20, 24, 25)]
        self.assertEqual(self._listed(*releases, installed="4.0.0.2024000"), [])

    def test_unverifiable_releases_are_not_listed(self) -> None:
        for name in (PACKAGE, ATTESTATION, CHECKSUMS):
            with self.subTest(missing=name):
                self.assertEqual(self._listed(_release("4.0.0.2023000", missing=name)), [])
        for name in (PACKAGE, ATTESTATION):
            with self.subTest(null_link=name):
                self.assertEqual(self._listed(_release("4.0.0.2023000", null_link=name)), [])

    def test_drafts_and_invalid_entries_are_not_listed(self) -> None:
        self.assertEqual(self._listed(_release("4.0.0.2023000", draft=True), _release("nightly"), None), [])

    def test_prereleases_only_if_included(self) -> None:
        release = _release("4.0.0.2023000", prerelease=True)
        self.assertEqual(self._listed(release), [])
        self.assertEqual(self._listed(release, include_prerelease=True), ["4.0.0.2023000"])


class TestOlderVersionsOffered(unittest.TestCase):
    """When older_versions_offered() lets the update dialogs show the button"""

    def _offered(self, auto_update: bool = False, forced: bool = False, unpublished: tuple = (), unattested: tuple = (), **update_dict) -> list:
        def published_sha256(link: str, release: dict) -> tuple:
            self.assertIn(release["tag_name"], link)
            return (None, "no checksum") if release["tag_name"] in unpublished else (SHA256, "")

        def verify_package_attestation(link: str, sha256: str, release: dict) -> tuple:
            self.assertIn(release["tag_name"], link)
            self.assertEqual(sha256, SHA256)
            return (False, "not attested") if release["tag_name"] in unattested else (True, "")

        with mock.patch.object(updates.endpoint_health, "updates_forced", return_value=forced), \
             mock.patch.object(updates, "published_sha256", side_effect=published_sha256) as self.lookup, \
             mock.patch.object(updates, "verify_package_attestation", side_effect=verify_package_attestation):
            offered = updates.older_versions_offered(
                types.SimpleNamespace(auto_update=auto_update, bundle_identifier="com.bridgepatcher.bridgepatcher", mdm_enrolled=False), {"Older Releases": RELEASES, **update_dict}
            )
        self.assertTrue(all(entry["SHA256"] == SHA256 for entry in offered))
        return [entry["Version"] for entry in offered]

    def test_offered_with_auto_updates_off(self) -> None:
        self.assertEqual(self._offered(), ["4.0.0.2024000", "4.0.0.2023000", "4.0.0.2022000"])

    def test_not_offered_without_published_sha256(self) -> None:
        self.assertEqual(self._offered(unpublished=("4.0.0.2023000",)), ["4.0.0.2024000", "4.0.0.2022000"])
        self.assertEqual(self._offered(unpublished=tuple(entry["Version"] for entry in RELEASES)), [])

    def test_not_offered_without_valid_attestation(self) -> None:
        self.assertEqual(self._offered(unattested=("4.0.0.2023000",)), ["4.0.0.2024000", "4.0.0.2022000"])
        self.assertEqual(self._offered(unattested=tuple(entry["Version"] for entry in RELEASES)), [])

    def test_not_offered_with_auto_updates_on(self) -> None:
        self.assertEqual(self._offered(auto_update=True), [])
        self.lookup.assert_not_called()

    def test_not_offered_while_updates_are_forced(self) -> None:
        self.assertEqual(self._offered(forced=True), [])

    def test_not_offered_for_a_channel_switch(self) -> None:
        self.assertEqual(self._offered(ChannelSwitch=True), [])


if __name__ == "__main__":
    unittest.main()
