"""
support.py: Kernel Cache support functions
"""

import logging
import plistlib
import shutil
import subprocess
import tempfile

from pathlib  import Path
from datetime import datetime

from ...patchsets import PatchType

from ....datasets import os_data
from ....support  import subprocess_wrapper, utilities


class KernelCacheSupport:

    def __init__(self, mount_location_data: str, detected_os: int, skip_root_kmutil_requirement: bool) -> None:
        self.mount_location_data = mount_location_data
        self.detected_os = detected_os
        self.skip_root_kmutil_requirement = skip_root_kmutil_requirement


    def check_kexts_needs_authentication(self, kext_name: str) -> bool:
        """
        Verify whether the user needs to authenticate in System Preferences
        Sets 'needs_to_open_preferences' to True if the kext is not in the AuxKC

        Logic:
            Under 'private/var/db/KernelManagement/AuxKC/CurrentAuxKC/com.apple.kcgen.instructions.plist'
                ["kextsToBuild"][i]:
                ["bundlePathMainOS"] = /Library/Extensions/Test.kext
                ["cdHash"] =           Bundle's CDHash (random on ad-hoc signed, static on dev signed)
                ["teamID"] =           Team ID (blank on ad-hoc signed)
            To grab the CDHash of a kext, run 'codesign -dvvv <kext_path>'
        """
        if not kext_name.endswith(".kext"):
            return False

        try:
            aux_cache_path = Path(
                f"{self.mount_location_data}/private/var/db/KernelExtensionManagement/AuxKC/CurrentAuxKC/com.apple.kcgen.instructions.plist"
            )
            if aux_cache_path.exists():
                with aux_cache_path.open("rb") as f:
                    aux_cache_data = plistlib.load(f)
                kexts_to_build = aux_cache_data.get("kextsToBuild") if isinstance(aux_cache_data, dict) else None
                if isinstance(kexts_to_build, dict):
                    for kext in kexts_to_build.values():
                        if isinstance(kext, dict) and kext.get("bundlePathMainOS") == f"/Library/Extensions/{kext_name}":
                            return False
        except (OSError, plistlib.InvalidFileException, KeyError, TypeError):
            pass

        logging.info(f"  - {kext_name} requires authentication in System Preferences")

        return True


    def add_auxkc_support(self, install_file: str, source_folder_path: str, install_patch_directory: str, destination_folder_path: str) -> str:
        """
        Patch provided Kext to support Auxiliary Kernel Collection

        Logic:
            In macOS Ventura, KDKs are required to build new Boot and System KCs
            However for some patch sets, we're able to use the Auxiliary KCs with '/Library/Extensions'

            kernelmanagerd determines which kext is installed by their 'OSBundleRequired' entry
            If a kext is labeled as 'OSBundleRequired: Root' or 'OSBundleRequired: Safe Boot',
            kernelmanagerd will require the kext to be installed in the Boot/SysKC

            Additionally, kexts starting with 'com.apple.' are not natively allowed to be installed
            in the AuxKC. So we need to explicitly set our 'OSBundleRequired' to 'Auxiliary'

        Parameters:
            install_file            (str): Kext file name
            source_folder_path      (str): Source folder path
            install_patch_directory (str): Patch directory
            destination_folder_path (str): Destination folder path

        Returns:
            str: Updated destination folder path
        """

        if self.skip_root_kmutil_requirement is False:
            return destination_folder_path
        if not install_file.endswith(".kext"):
            return destination_folder_path
        if install_patch_directory != "/System/Library/Extensions":
            return destination_folder_path
        if self.detected_os < os_data.os_data.ventura:
            return destination_folder_path

        updated_install_location = str(self.mount_location_data) + "/Library/Extensions"

        logging.info(f"  - Adding AuxKC support to {install_file}")
        plist_path = Path(Path(source_folder_path) / Path(install_file) / Path("Contents/Info.plist"))
        with plist_path.open("rb") as f:
            plist_data = plistlib.load(f)

        # The Tahoe AppleHDA stub carries only its HAL plugin and .xml.zlib resources
        # (no kernel executable) and must stay in /System/Library/Extensions.
        if install_file == "AppleHDA.kext" and self.detected_os >= os_data.os_data.tahoe and "CFBundleExecutable" not in plist_data:
            return destination_folder_path

        # Check if we need to update the 'OSBundleRequired' entry
        if not plist_data["CFBundleIdentifier"].startswith("com.apple."):
            return updated_install_location
        if "OSBundleRequired" in plist_data:
            if plist_data["OSBundleRequired"] == "Auxiliary":
                return updated_install_location

        plist_data["OSBundleRequired"] = "Auxiliary"
        plist_bytes = plistlib.dumps(plist_data)
        try:
            with plist_path.open("wb") as f:
                f.write(plist_bytes)
        except PermissionError:
            # Universal-Binaries.dmg can attach as root via mount_dmg()'s elevated retry;
            # stage the updated plist in a private temp dir and copy it into place as root.
            temp_dir = tempfile.mkdtemp(prefix="bridgepatcher-auxkc-plist-")
            try:
                staged_path = Path(temp_dir) / "Info.plist"
                staged_path.write_bytes(plist_bytes)
                subprocess_wrapper.run_as_root_and_verify(
                    ["/bin/cp", str(staged_path), str(plist_path)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                )
            finally:
                shutil.rmtree(temp_dir, ignore_errors=True)

        return updated_install_location


    def clean_auxiliary_kc(self) -> list[str]:
        """
        Clean the Auxiliary Kernel Collection

        Logic:
            When reverting root volume patches, the AuxKC will still retain the UUID
            it was built against. Thus when Boot/SysKC are reverted, Aux will break
            To resolve this, delete all installed kexts in /L*/E* and rebuild the AuxKC
            We can verify our binaries based off the root patch manifest

        Returns:
            list[str]: Bundle names removed from /Library/Extensions
        """
        removed: list[str] = []

        if self.detected_os < os_data.os_data.big_sur:
            return removed

        extensions_dir = Path(f"{self.mount_location_data}/Library/Extensions")

        logging.info("- Cleaning Auxiliary Kernel Collection")
        manifest_path = utilities.root_patch_manifest_path()
        failed_removals: list[str] = []
        if manifest_path is not None:
            with manifest_path.open("rb") as f:
                manifest = plistlib.load(f)
            for key in manifest:
                if not isinstance(manifest[key], dict):
                    continue
                for install_type in [PatchType.OVERWRITE_SYSTEM_VOLUME, PatchType.OVERWRITE_DATA_VOLUME, PatchType.MERGE_SYSTEM_VOLUME, PatchType.MERGE_DATA_VOLUME]:
                    if install_type not in manifest[key]:
                        continue
                    for location in manifest[key][install_type]:
                        if not location.endswith("Extensions"):
                            continue
                        for file in manifest[key][install_type][location]:
                            if not file.endswith(".kext"):
                                continue
                            kext_path = extensions_dir / file
                            if not (kext_path.exists() or kext_path.is_symlink()):
                                continue
                            logging.info(f"  - Removing {file}")
                            result = subprocess_wrapper.run_as_root(
                                ["/bin/rm", "-Rf", str(kext_path)],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT,
                            )
                            if result.returncode != 0:
                                logging.error(f"  - Failed to remove {kext_path} (exit {result.returncode})")
                                subprocess_wrapper.log(result)
                                failed_removals.append(file)
                                continue
                            removed.append(file)

        if failed_removals:
            raise RuntimeError(
                f"Failed to remove {', '.join(failed_removals)} from {extensions_dir}"
            )

        # Handle situations where users migrated from older OSes with a lot of garbage in /L*/E*
        # ex. Nvidia Web Drivers, NetUSB, dosdude1's patches, etc.
        # Move if file's age is older than October 2021 (year before Ventura)
        if self.detected_os < os_data.os_data.ventura:
            return removed

        relocation_path = Path(f"{self.mount_location_data}/Library/Relocated Extensions")
        if not relocation_path.exists():
            subprocess_wrapper.run_as_root(["/bin/mkdir", "-p", str(relocation_path)])

        if extensions_dir.exists():
            for file in extensions_dir.glob("*.kext"):
                try:
                    if datetime.fromtimestamp(file.stat().st_mtime) < datetime(2021, 10, 1):
                        logging.info(f"  - Relocating {file.name} kext to {relocation_path}")
                        relocated_target = relocation_path / file.name
                        if relocated_target.exists() or relocated_target.is_symlink():
                            subprocess_wrapper.run_as_root(["/bin/rm", "-Rf", str(relocated_target)])
                        subprocess_wrapper.run_as_root(["/bin/mv", str(file), str(relocation_path)])
                except Exception:
                    # Some users have the most cursed /L*/E* folders
                    # ex. Symlinks pointing to symlinks pointing to dead files
                    pass

        return removed
