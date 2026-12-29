"""
patcher_support_pkg_data.py: SHA256 checksums of PatcherSupportPkg's Universal-Binaries.dmg

Universal-Binaries.dmg is downloaded at build time (ci_tooling/build_modules/disk_images.py)
and, for source runs, on demand at patch time (sys_patch/utilities/dmg_mount.py). Both
check the download against the checksum returned here before using it.

The checksum comes from the GitHub release itself: the releases API reports a
"digest" ("sha256:<hex>") for every asset, which GitHub computes server side from
the bytes that were uploaded. This is NOT the hand-written sha256sum.txt attached to
some releases - that file has been wrong before (PatcherSupportPkg 2.11 listed
9c276bc6..., which is not the checksum of its Universal-Binaries.dmg), so it is
never consulted.

UNIVERSAL_BINARIES_SHA256 below is an optional override. A version listed there
uses that checksum and skips the lookup, which is useful offline or to pin a release
you have audited. Versions not listed are looked up on GitHub. If the lookup fails,
or the release reports no digest for the asset, verification fails with an error
that says so, rather than skipping the check.

Set GITHUB_TOKEN in the environment to authenticate the lookup if the anonymous
API rate limit (60 requests per hour) is hit, e.g. in CI.
"""

import os
import re
import logging


UNIVERSAL_BINARIES_ASSET = "Universal-Binaries.dmg"

# Optional pinned overrides, see module docstring.
UNIVERSAL_BINARIES_SHA256 = {
    # cook0001/PatcherSupportPkg 0.0.6 (903819264 bytes), bundled with the app
    "0.0.6": "f34b6fd4c4a132cfdb1d60ae9a90d9ac1579de352423063b9c98ea25b7904a6a",
    # cook0001/PatcherSupportPkg 0.0.5 (903819776 bytes)
    "0.0.5": "1fe71de4f5e3ecc512ec084ba50e4421f4d8d2b40bda77e53914f88a1c341b12",
    # cook0001/PatcherSupportPkg 0.0.4 (903837184 bytes)
    "0.0.4": "b1b05c84816c359299a3c0618ffda7fa84dc7724ffe8e978aa75e51dbed1a0e3",
    # cook0001/PatcherSupportPkg 0.0.3 (903839744 bytes)
    "0.0.3": "a6142178eb3b14d690bee2de69f2c82c71662604ee3a82998152c628596ffd07",
    # dortania/PatcherSupportPkg 2.0.14 (903526912 bytes)
    "2.0.14": "27e22873e97628a61b0eccf90bc60b7678df5dccfb46e0e101a90e04e17adbdd",
    # dortania/PatcherSupportPkg 2.0.13 (903251456 bytes)
    "2.0.13": "e34fa13dbf84e15b527a5df7e838cf194a70375b21651acee7b4185656116988",
    # dortania/PatcherSupportPkg 2.0.12 (902978048 bytes)
    "2.0.12": "3b05c4c04d890bfad2efd5d181f20356ff1011a740de3816364e12ab8c2e837b",
    # dortania/PatcherSupportPkg 2.0.11 (902842880 bytes)
    "2.0.11": "13a841aad30719a85c6f157502a942eb16706a2d4a25ae84176af1e7e65f2bc3",
    # dortania/PatcherSupportPkg 2.0.10 (812559872 bytes)
    "2.0.10": "cef51169fc22f3311227f06513edec87b78f5616c07bb84ca94a74639f585f16",
}

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_RELEASES_URL_PATTERN = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/releases(?:/download)?/?$")
# Dortania's signed PatcherSupportPkg tags use 3-part versions starting at major >= 1
# (1.8.4, 2.0.5, 2.0.10, ...); BridgePatcher's former self-hosted PatcherSupportPkg
# releases used 2-part versions (2.5, 2.6, 2.11) signed with BridgePatcher's own
# certificate; PatchCraft's fork uses 0.x.y tags (0.0.1, 0.0.3, ...) signed with
# PatchCraft Root CA and records PatcherSupportPkgSource in the manifest.
_DORTANIA_PSP_VERSION_PATTERN = re.compile(r"^[vV]?([1-9]\d*\.\d+\.\d+)$")
_PATCHCRAFT_PSP_VERSION_PATTERN = re.compile(r"^[vV]?(0\.(?:0\.[1-9]\d*|[1-9]\d*\.\d+))$")


def is_dortania_patcher_support_pkg(releases_download_url: str) -> bool:
    """
    Return True when releases_download_url points to dortania/PatcherSupportPkg.

    AMFIPass.kext embeds Dortania's code signing CA, so AMFIPass authorizes
    root patches from dortania/PatcherSupportPkg without amfi=0x80.
    """
    if not isinstance(releases_download_url, str):
        return False
    match = _RELEASES_URL_PATTERN.match(releases_download_url.strip())
    return bool(
        match
        and match.group(1).lower() == "dortania"
        and match.group(2) == "PatcherSupportPkg"
    )


def is_patchcraft_patcher_support_pkg(releases_download_url: str) -> bool:
    """
    Return True when releases_download_url points to cook0001/PatcherSupportPkg.

    PatchCraft's PatcherSupportPkg releases are signed under PatchCraft Root CA,
    which CoreTrustAnchor.kext + PatchCraftAnchor.kext authorize without amfi=0x80.
    """
    if not isinstance(releases_download_url, str):
        return False
    match = _RELEASES_URL_PATTERN.match(releases_download_url.strip())
    return bool(
        match
        and match.group(1).lower() == "cook0001"
        and match.group(2) == "PatcherSupportPkg"
    )


def is_dortania_psp_version(version: str | None, source: str | None = None) -> bool:
    """
    Return True when a manifest's PatcherSupportPkg version (and optional source)
    identifies a Dortania release (3-part version major >= 1 such as 'v2.0.10')
    rather than a legacy BridgePatcher-signed release ('v2.5', 'v2.6', 'v2.11')
    or a PatchCraft release ('v0.0.3').
    """
    if isinstance(source, str) and source.strip():
        return is_dortania_patcher_support_pkg(source)
    if not isinstance(version, str):
        return False
    return _DORTANIA_PSP_VERSION_PATTERN.match(version.strip()) is not None


def is_patchcraft_psp_manifest(version: str | None, source: str | None = None) -> bool:
    """
    Return True when a root-patch manifest came from cook0001/PatcherSupportPkg,
    either via an explicit PatcherSupportPkgSource URL or a 0.x.y version string.
    """
    if isinstance(source, str) and source.strip():
        return is_patchcraft_patcher_support_pkg(source)
    if not isinstance(version, str):
        return False
    return _PATCHCRAFT_PSP_VERSION_PATTERN.match(version.strip()) is not None

# Lookups are cached per process, build and patch time each ask more than once.
_release_digest_cache = {}


class ChecksumLookupError(Exception):
    """
    The release's SHA256 could not be determined
    """


def _api_release_url(releases_download_url: str, version: str) -> str:
    match = _RELEASES_URL_PATTERN.match(releases_download_url.strip())
    if match is None:
        raise ChecksumLookupError(
            f"Can't derive a GitHub API URL from '{releases_download_url}', "
            "expected https://github.com/<owner>/<repo>/releases/download/"
        )
    owner, repo = match.groups()
    return f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{version}"


def release_asset_sha256(releases_download_url: str, version: str, asset: str = UNIVERSAL_BINARIES_ASSET) -> str:
    """
    SHA256 GitHub reports for `asset` of release `version`

    `releases_download_url` is constants.url_patcher_support_pkg
    (https://github.com/<owner>/<repo>/releases/download/).

    Raises ChecksumLookupError if it can't be determined.
    """
    api_url = _api_release_url(releases_download_url, str(version))
    cache_key = (api_url, asset)
    if cache_key in _release_digest_cache:
        return _release_digest_cache[cache_key]

    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    # Imported here: support.network_handler -> support.utilities imports datasets,
    # a module level import would be circular.
    from ..support import network_handler

    try:
        response = network_handler.SESSION.get(api_url, headers=headers, timeout=15)
    except Exception as error:
        raise ChecksumLookupError(f"Failed to query {api_url}: {error}") from error

    if response.status_code == 404:
        raise ChecksumLookupError(f"Release '{version}' was not found ({api_url})")
    if response.status_code in (403, 429):
        raise ChecksumLookupError(
            f"GitHub refused the checksum lookup ({response.status_code}), likely the API rate limit. "
            "Set GITHUB_TOKEN and try again, or pin the checksum in "
            "bridgepatcher/datasets/patcher_support_pkg_data.py."
        )
    if response.status_code != 200:
        raise ChecksumLookupError(f"Failed to query {api_url}: HTTP {response.status_code}")

    try:
        assets = response.json().get("assets", [])
    except ValueError as error:
        raise ChecksumLookupError(f"{api_url} did not return JSON") from error

    for entry in assets:
        if entry.get("name") != asset:
            continue
        digest = entry.get("digest") or ""
        algorithm, _, value = digest.partition(":")
        value = value.lower()
        if algorithm != "sha256" or not _SHA256_PATTERN.match(value):
            raise ChecksumLookupError(
                f"GitHub reports no SHA256 digest for {asset} of release '{version}' (got '{digest}'). "
                "Pin it in bridgepatcher/datasets/patcher_support_pkg_data.py."
            )
        _release_digest_cache[cache_key] = value
        return value

    raise ChecksumLookupError(f"Release '{version}' has no asset named {asset}")


def expected_universal_binaries_sha256(version: str, releases_download_url: str) -> str:
    """
    SHA256 Universal-Binaries.dmg of a PatcherSupportPkg version must match

    Uses the pinned override if there is one, otherwise the digest GitHub reports
    for the release asset. Raises ChecksumLookupError if neither is available.
    """
    pinned = UNIVERSAL_BINARIES_SHA256.get(str(version))
    if pinned is not None:
        return pinned

    digest = release_asset_sha256(releases_download_url, version, UNIVERSAL_BINARIES_ASSET)
    logging.info(f"- SHA256 of {UNIVERSAL_BINARIES_ASSET} for PatcherSupportPkg {version} from GitHub: {digest}")
    return digest
