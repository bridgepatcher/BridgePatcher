# -*- mode: python ; coding: utf-8 -*-

import os
import sys
import time
import subprocess
import importlib.util
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files

# Fix: Use PyInstaller's built-in global 'SPECPATH' instead of '__file__'
try:
    SPEC_DIR = Path(SPECPATH).resolve()
except NameError:
    SPEC_DIR = Path(os.getcwd()).resolve()

sys.path.append(str(SPEC_DIR))

from bridgepatcher import constants

block_cipher = None


def _local_intel_build() -> bool:
    """
    Local build on a Mac running natively on Intel

    pip installs x86_64-only wheels (or builds packages from source) on Intel Macs, and a
    universal2 build refuses those ("is not a fat binary"). Builds on GitHub Actions stay
    universal2, the Intel fallback runner of build-release.yml included: releases must run
    on both architectures.
    """
    if os.environ.get("GITHUB_ACTIONS") == "true":
        return False
    if os.uname().machine != "x86_64":
        return False
    # Under Rosetta on Apple Silicon the machine reports x86_64 as well. Native Intel Macs
    # don't have the key: sysctl fails and prints nothing.
    result = subprocess.run(["/usr/sbin/sysctl", "-n", "sysctl.proc_translated"],
                            capture_output=True, text=True, check=False)
    return result.stdout.strip() != "1"


TARGET_ARCH = "x86_64" if _local_intel_build() else "universal2"
print(f"Building {constants.APP_NAME} for {TARGET_ARCH}")

# Fix: Use the corrected SPEC_DIR absolute variable
datas = [
   (str(SPEC_DIR / 'payloads.dmg'), '.'),
   (str(SPEC_DIR / 'Universal-Binaries.dmg'), '.'),
]

# Fix: Use the corrected SPEC_DIR absolute variable
if (SPEC_DIR / "DortaniaInternalResources.dmg").exists():
   datas.append((str(SPEC_DIR / 'DortaniaInternalResources.dmg'), '.'))

# Include the complete upstream and fork license terms in binary distributions.
datas.append((str(SPEC_DIR / "LICENSE.txt"), "."))
# License notices of the bundled open-source kexts (checked by .github/scripts/check_kext_licenses.py)
datas.append((str(SPEC_DIR / "THIRD-PARTY-NOTICES.txt"), "."))
# The readable version name ("4.0.0 alpha 20.6.2") comes from the version's heading in the changelog (constants.py)
datas.append((str(SPEC_DIR / "CHANGELOG.md"), "."))

# sigstore checks the build attestation of updates (bridgepatcher/support/attestation.py)
# and reads its bundled Sigstore trust root from data files, which PyInstaller doesn't
# collect on its own. A build without sigstore could never install an update, so it's
# refused.
if importlib.util.find_spec("sigstore") is None:
   raise SystemExit("sigstore is not installed (requirements.txt): this build could never verify or install an update")
datas += collect_data_files("sigstore")

# certifi provides the CA bundle used by requests and sigstore's TUF trust-root
# refresh (bridgepatcher/support/attestation.py) in frozen macOS builds.
if importlib.util.find_spec("certifi") is None:
   raise SystemExit("certifi is not installed (installed via requests in requirements.txt): frozen builds need its CA bundle for TLS verification")
datas += collect_data_files("certifi")


# wxPython 4.4.0 declares numpy as a dependency solely for wx.lib.plot and
# wx.lib.floatcanvas, neither of which BridgePatcher imports. Exclude it so
# PyInstaller never pulls ~71 MB of unused X86_V2-baseline (SSE4.2/POPCNT)
# binaries into BridgePatcher.app.
a = Analysis([str(SPEC_DIR / 'BridgePatcher-GUI.command')],
             pathex=[],
             binaries=[],
             datas=datas,
             hiddenimports=[],
             hookspath=[],
             hooksconfig={},
             runtime_hooks=[],
             excludes=['_curses', 'curses', 'numpy'],
             win_no_prefer_redirects=False,
             win_private_assemblies=False,
             cipher=block_cipher,
             noarchive=False)

pyz = PYZ(a.pure,
          a.zipped_data,
          cipher=block_cipher)

exe = EXE(pyz,
          a.scripts,
          [],
          exclude_binaries=True,
          name=constants.APP_EXECUTABLE_NAME,
          debug=False,
          bootloader_ignore_signals=False,
          strip=False,
          upx=True,
          console=False,
          disable_windowed_traceback=False,
          target_arch=TARGET_ARCH,
          codesign_identity=None,
          entitlements_file=None)

coll = COLLECT(exe,
               a.binaries,
               a.zipfiles,
               a.datas,
               strip=False,
               upx=True,
               upx_exclude=[],
               name=constants.APP_NAME)

app = BUNDLE(coll,
             name=constants.APP_BUNDLE_NAME,
             icon=str(SPEC_DIR / "payloads/Resources/AppIcons/OC-Patcher.icns"), # Fix: Use the corrected SPEC_DIR variable and Resources path
             bundle_identifier=constants.Constants().bundle_identifier,
             info_plist={
                "CFBundleName": constants.APP_NAME,
                "LSApplicationCategoryType": "public.app-category.utilities",
                "CFBundleDisplayName": constants.APP_NAME,
                "CFBundleVersion": constants.Constants().patcher_version,
                "CFBundleShortVersionString": constants.Constants().patcher_version,
                "NSHumanReadableCopyright": constants.Constants().copyright_date,
                "LSMinimumSystemVersion": "10.13.6",
                "NSRequiresAquaSystemAppearance": False,
                "NSHighResolutionCapable": True,
                "NSRemovableVolumesUsageDescription": "BridgePatcher needs access to removable volumes to create bootable macOS installers and install OpenCore.",
                "Build Date": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
                "BuildMachineOSBuild": subprocess.run(["/usr/bin/sw_vers", "-buildVersion"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.decode().strip(),
                "NSPrincipalClass": "NSApplication",
             })
