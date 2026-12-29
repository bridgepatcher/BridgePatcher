"""
uninstaller.py: Download, verify and open the uninstaller of this version

The check has to happen here, in the installed app: a forged uninstaller would
simply leave out a check of its own. A genuine one that was opened by hand asks the
installed app to check it too (verify_command()).
"""

import logging
import subprocess
import tempfile
from pathlib import Path

from .. import constants
from . import subprocess_wrapper, system_lock, updates, utilities

# Not system_lock.STATE_DIRECTORY: the uninstaller removes it, and with it the package
# the macOS Installer is still working with. macOS cleans this one up itself.
_STAGING_PARENT: Path = Path("/private/tmp")


class UninstallerError(Exception):
    """
    The uninstaller couldn't be downloaded, verified or opened
    """


def uninstaller_url(global_constants: constants.Constants) -> str:
    """
    Download link of the installed version's uninstaller, from the repository the
    installed build came from (not the selected update channel)
    """
    channels = global_constants.update_channels
    channel = channels.get(global_constants.installed_update_channel) or channels["official"]
    return f"{channel['repo'].rstrip('/')}/releases/download/{global_constants.patcher_version}/{constants.UNINSTALLER_PKG_NAME}"


def _download(url: str) -> bytes:
    """
    Contents of the uninstaller package (a few MB)
    """
    status, response, reason = updates._fetch_release_file(url)
    if status == updates._FETCH_UNREACHABLE:
        api_url = updates.release_asset_api_url(url)
        if api_url:
            status, response, reason = updates._fetch_release_file(api_url, accept=updates.API_ASSET_DOWNLOAD_HEADERS["Accept"])
    if status == updates._FETCH_ABSENT:
        raise UninstallerError(
            "There is no uninstaller for this version on GitHub. Nightly builds and builds you made yourself "
            "don't have one until their version is released."
        )
    if status != updates._FETCH_OK:
        raise UninstallerError(f"The uninstaller couldn't be downloaded from GitHub ({reason}).")
    return response.content


def _verify(url: str, actual: str) -> None:
    """
    Raises UninstallerError unless 'actual' is the SHA256 the release publishes for the
    uninstaller and its build attestation verifies
    """
    published, error = updates.published_sha256(url)
    if published is None:
        raise UninstallerError(error)
    if actual != published:
        raise UninstallerError(
            "The uninstaller doesn't match the SHA256 checksum published for this release "
            f"(expected: {published}, got: {actual}). It may have been corrupted or tampered with."
        )

    attested, error = updates.verify_package_attestation(url, actual, bundle_asset=constants.INSTALLER_PKG_NAME)
    if not attested:
        raise UninstallerError(error)
    logging.info(f"Uninstaller verified: {actual}")


def verify_command(global_constants: constants.Constants, sha256: str) -> int:
    """
    "--verify_uninstaller <sha256>": run by the uninstaller's own script before it removes
    anything (ci_tooling/build_modules/package_scripts.py, generate_verify_uninstaller())

    Returns 0 if an uninstaller with this SHA256 is the genuine one of this version,
    otherwise prints the reason and returns 1.
    """
    try:
        _verify(uninstaller_url(global_constants), sha256.lower())
    except UninstallerError as e:
        print(e)
        return 1
    return 0


def open_verified_uninstaller(global_constants: constants.Constants) -> bool:
    """
    Download and verify the uninstaller, and open it in the macOS Installer

    It isn't run through the Privileged Helper Tool: the uninstaller unloads the helper
    first, which would stop an installer started by it.

    Returns:
        True if the macOS Installer was opened, False if the user cancelled the
        administrator prompt

    Raises:
        UninstallerError if the uninstaller can't be downloaded, verified or opened
    """
    url = uninstaller_url(global_constants)
    logging.info(f"Downloading uninstaller: {url}")

    opened = False
    try:
        with tempfile.TemporaryDirectory(prefix=f"{constants.APP_NAME}-uninstall-") as work_dir:
            download_path = Path(work_dir) / constants.UNINSTALLER_PKG_NAME
            download_path.write_bytes(_download(url))
            # Kept by /bin/cp below
            download_path.chmod(0o644)
            sha256 = updates.sha256_of_file(download_path)
            _verify(url, sha256)

            # Checked again once only root can change it: until then, another process of
            # this user could replace the package after it was verified
            with utilities.root_owned_staging_dir("uninstaller-pkg-", defer_cleanup=lambda: opened, parent=_STAGING_PARENT) as stage_dir:
                staged_pkg = stage_dir / constants.UNINSTALLER_PKG_NAME
                result = subprocess_wrapper.run_as_root(
                    ["/bin/cp", str(download_path), str(staged_pkg)],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                )
                if result.returncode != 0:
                    raise PermissionError(f"Failed to copy the uninstaller ({result.stdout})")
                if not system_lock.path_is_root_only(staged_pkg) or updates.sha256_of_file(staged_pkg) != sha256:
                    raise UninstallerError("The uninstaller was changed after it was verified, so it wasn't opened.")

                result = subprocess.run(["/usr/bin/open", "-a", "Installer", str(staged_pkg)], capture_output=True, check=False)
                if result.returncode != 0:
                    subprocess_wrapper.log(result)
                    raise UninstallerError("The macOS Installer couldn't be opened.")
                opened = True
    except OSError as e:
        if "user cancel" in str(e).lower():
            logging.info("User cancelled uninstalling")
            return False
        raise UninstallerError(f"The uninstaller couldn't be prepared: {e}") from e

    logging.info(f"Opened {staged_pkg} in the macOS Installer")
    return True
