"""
app_icon.py: Compile the app icon for macOS 26 Tahoe and newer (light and dark)

The icon macOS shows while the app is not running comes from the bundle. Only an asset
catalog compiled from an Icon Composer document (BridgePatcher.icon) can hold a dark
variant, and macOS only reads it if Info.plist names the icon in CFBundleIconName.
Older macOS versions keep using the .icns.

Update the committed catalog after changing the icon (needs macOS 26 and Xcode 26+):

    python3 -m ci_tooling.build_modules.app_icon

Without such a Mac, take it from the "Compile app icon" workflow (compile-app-icon.yml).
"""

import os
import re
import sys
import shutil
import plistlib
import tempfile
import subprocess

from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]

# actool names the icon in the catalog after the document, so this is also CFBundleIconName
ICON_SOURCE = REPOSITORY_ROOT / "ci_tooling/app_icon/BridgePatcher.icon"
ICON_NAME   = ICON_SOURCE.stem

COMMITTED_CATALOG = REPOSITORY_ROOT / "payloads/Resources/AppIcons/Assets.car"

XCRUN = "/usr/bin/xcrun"


def catalog_has_icon(catalog: Path) -> bool:
    """
    Whether a catalog was compiled from ICON_SOURCE

    Names are stored uncompressed. The light-only catalog used before calls its icon "AppIcon".
    """
    return catalog.is_file() and ICON_NAME.encode("ascii") in catalog.read_bytes()


def _actool_environments() -> list:
    """
    Environments to run actool in: the selected Xcode first, then the other installed ones
    """
    environments = [dict(os.environ)]
    for xcode in sorted(Path("/Applications").glob("Xcode*.app"), reverse=True):
        environments.append({**os.environ, "DEVELOPER_DIR": str(xcode / "Contents/Developer")})
    return environments


def _find_actool() -> dict:
    """
    Environment of the first actool that can read Icon Composer documents (Xcode 26+)
    """
    if Path(XCRUN).is_file():
        for environment in _actool_environments():
            result = subprocess.run([XCRUN, "actool", "--version"], env=environment, capture_output=True, check=False)
            if result.returncode != 0:
                continue
            try:
                version = plistlib.loads(result.stdout)["com.apple.actool.version"]["short-bundle-version"]
            except (plistlib.InvalidFileException, KeyError, ValueError):
                continue
            match = re.match(r"\d+", str(version))
            if match and int(match.group()) >= 26:
                return environment
    raise RuntimeError("Xcode 26 or newer is needed to compile the app icon")


def compile_catalog(destination: Path) -> None:
    """
    Compile ICON_SOURCE and write the catalog to destination

    destination is only replaced after actool delivered a catalog with the icon in it.
    """
    environment = _find_actool()

    with tempfile.TemporaryDirectory() as temporary_directory:
        output = Path(temporary_directory)
        result = subprocess.run([
            XCRUN, "actool", str(ICON_SOURCE),
            "--compile", str(output),
            "--output-format", "human-readable-text",
            "--errors", "--warnings", "--notices",
            "--output-partial-info-plist", str(output / "partial.plist"),
            "--app-icon", ICON_NAME,
            "--include-all-app-icons",
            "--enable-on-demand-resources", "NO",
            "--development-region", "en",
            "--target-device", "mac",
            "--minimum-deployment-target", "26.0",
            "--platform", "macosx",
        ], env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)

        catalog = output / "Assets.car"
        if result.returncode != 0 or not catalog_has_icon(catalog):
            raise RuntimeError(f"actool failed to compile {ICON_SOURCE.name} (exit code {result.returncode}):\n{result.stdout.strip()}")

        shutil.copyfile(catalog, destination)


if __name__ == "__main__":
    try:
        compile_catalog(COMMITTED_CATALOG)
    except RuntimeError as error:
        sys.exit(f"Error: {error}")
    print(f"Updated {COMMITTED_CATALOG}")
