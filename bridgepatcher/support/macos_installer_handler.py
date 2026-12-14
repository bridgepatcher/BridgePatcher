"""
macos_installer_handler.py: Handler for local macOS installers
"""

import logging
import shutil
import plistlib
import tempfile
import subprocess
import re
import os

from pathlib import Path

from ..datasets import os_data

from . import (
    utilities,
    subprocess_wrapper
)

from ..volume import (
    can_copy_on_write,
    generate_copy_arguments
)


APPLICATION_SEARCH_PATH:  str = "/Applications"

# Minimum size of the target disk/partition for createinstallmedia
# createinstallmedia isn't great at detecting if a disk has enough space
MIN_INSTALLER_SIZE:       int = 15032385536   # 14 GB (14 GiB)
MIN_INSTALLER_SIZE_TAHOE: int = 20000000000   # 20 GB (as shown in Finder/Disk Utility), macOS 26 Tahoe and newer


def min_installer_size(installer_os: int) -> tuple:
    """
    Minimum target size for an installer of the given macOS (kernel major)

    Returns:
        tuple: (size in bytes, label for the UI)
    """
    if installer_os >= os_data.os_data.tahoe:
        return MIN_INSTALLER_SIZE_TAHOE, "20 GB"
    return MIN_INSTALLER_SIZE, "14 GB"

tmp_dir = tempfile.TemporaryDirectory()


class InstallerCreation():

    def __init__(self) -> None:
        pass


    def _install_via_manual_extraction(self, pkg_path: str) -> bool:
        """
        Fallback installer using xar + tar to bypass the macOS restriction that
        prevents /usr/sbin/installer from installing an InstallAssistant.pkg whose
        version matches the running OS (returns 'The upgrade failed').

        Unpacks the PKG with xar, locates the sub-package Payload, and extracts
        it directly into /Applications.

        Parameters:
            pkg_path (str): Absolute path to InstallAssistant.pkg

        Returns:
            bool: True if successful, False otherwise
        """
        import tempfile

        logging.info("Trying manual extraction fallback (xar + tar) for InstallAssistant.pkg")

        work_dir = tempfile.mkdtemp()
        try:
            # Step 1: expand the flat PKG with xar
            xar_result = subprocess_wrapper.run_as_root(
                ["/usr/bin/xar", "-xf", pkg_path, "-C", work_dir],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            if xar_result.returncode != 0:
                logging.error(f"xar extraction failed: {xar_result.stderr.decode(errors='replace').strip()}")
                return False

            # Step 2: find the Payload file (may be nested inside a sub-package dir)
            payload_path = None
            import os as _os
            for root, dirs, files in _os.walk(work_dir):
                for name in files:
                    if name == "Payload":
                        payload_path = Path(root) / name
                        break
                if payload_path:
                    break

            if payload_path is None:
                logging.error("No Payload file found in expanded InstallAssistant.pkg")
                return False

            logging.info(f"Found Payload at: {payload_path}")

            # Step 3: extract Payload into /Applications using tar
            tar_result = subprocess_wrapper.run_as_root(
                ["/usr/bin/tar", "-xf", str(payload_path), "-C", "/Applications"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            if tar_result.returncode != 0:
                logging.error(f"tar extraction failed: {tar_result.stderr.decode(errors='replace').strip()}")
                return False

        finally:
            # Clean up the temp directory as root, since the files inside are root-owned
            subprocess_wrapper.run_as_root(["/bin/rm", "-rf", work_dir])

        logging.info("InstallAssistant manually extracted to /Applications")
        return True


    def install_macOS_installer(self, download_path: str) -> bool:
        """
        Installs InstallAssistant.pkg

        Parameters:
            download_path (str): Path to InstallAssistant.pkg

        Returns:
            bool: True if successful, False otherwise
        """

        pkg_file = Path(download_path) / "InstallAssistant.pkg"
        if not pkg_file.is_file():
            logging.error(f"InstallAssistant.pkg not found at {pkg_file}")
            return False

        try:
            required_space = pkg_file.stat().st_size
            free = shutil.disk_usage("/").free
            if free < required_space:
                logging.error(
                    f"Not enough free disk space to extract InstallAssistant.pkg: "
                    f"{utilities.human_fmt(free)} available, "
                    f"{utilities.human_fmt(required_space)} required. "
                    f"Please free up some storage space and try again"
                )
                return False
        except OSError as e:
            logging.error(f"Could not check free disk space: {e}")
            return False

        logging.info("Extracting macOS installer from InstallAssistant.pkg")
        pkg_path = str(pkg_file)
        result = subprocess_wrapper.run_as_root(
            ["/usr/sbin/installer", "-pkg", pkg_path, "-target", "/"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        if result.returncode != 0:
            stderr_text = result.stderr.decode(errors="replace").strip() if result.stderr else ""
            logging.warning(
                f"installer failed (exit {result.returncode}): {stderr_text or '(empty)'}. "
                f"Trying manual extraction fallback..."
            )
            # On macOS 26 Tahoe (and when the running OS matches the installer version),
            # /usr/sbin/installer returns 'The upgrade failed'. Fall back to manual extraction.
            return self._install_via_manual_extraction(pkg_path)

        logging.info("InstallAssistant installed")
        return True



    def generate_installer_creation_script(self, tmp_location: str, installer_path: str, disk: str, partition: dict = None) -> bool:
        """
        Creates installer.sh to be piped to the elevated helper and run as admin

        Script includes:
        - Format provided disk as HFS+ GPT (or only the selected partition)
        - Run createinstallmedia on the resulting volume

        Implementing this into a single installer.sh script allows us to only call
        the elevated helper once to avoid nagging the user about permissions

        Parameters:
            tmp_location (str): Path to temporary directory
            installer_path (str): Path to InstallAssistant.pkg
            disk (str): Disk to install to (ex. /dev/disk4)
            partition (dict): Optional partition entry from list_disk_to_format().
                              When set, only this partition is erased and the
                              rest of the disk is left untouched.

        Returns:
            bool: True if successful, False otherwise
        """

        erase_command = self._generate_erase_command(disk, partition)
        if erase_command is None:
            return False

        script_location = Path(tmp_location) / Path("Installer.sh")

        prepared = self._prepare_createinstallmedia(installer_path)
        if prepared is None:
            return False
        createinstallmedia_path, extra_args = prepared

        additional_args = ""
        if extra_args:
            additional_args = f" --applicationpath '{extra_args[1]}'"

        if script_location.exists():
            script_location.unlink()
        script_location.touch()

        with script_location.open("w") as script:
            script.write(f'''#!/bin/bash
erase_disk='{erase_command}'
if $erase_disk; then
    "{createinstallmedia_path}" --volume /Volumes/BridgePatcher-Installer --nointeraction{additional_args}
fi
            ''')
        if Path(script_location).exists():
            return True
        return False


    def _prepare_createinstallmedia(self, installer_path: str):
        """
        Copy the installer into our temp directory and verify createinstallmedia

        Shared by USB installer creation (Installer.sh) and installer image (ISO) creation

        Parameters:
            installer_path (str): Path to 'Install macOS *.app'

        Returns:
            tuple: (path to createinstallmedia, list of extra createinstallmedia arguments), None on failure
        """

        extra_args = []

        # Due to a bug in createinstallmedia, running from '/Applications' may sometimes error:
        #   'Failed to extract AssetData/boot/Firmware/Manifests/InstallerBoot/*'
        # This affects native Macs as well even when manually invoking createinstallmedia

        # To resolve, we'll copy into our temp directory and run from there

        # Create a new tmp directory
        # Our current one is a disk image, thus CoW will not work
        ia_tmp = tmp_dir.name

        logging.info(f"Creating temporary directory at {ia_tmp}")
        # Delete all files in tmp_dir
        for file in Path(ia_tmp).glob("*"):
            subprocess.run(["/bin/rm", "-rf", str(file)])

        # Copy installer to tmp
        if can_copy_on_write(installer_path, ia_tmp) is False:
            # Ensure we have enough space for the duplication when CoW is not supported
            space_available = utilities.get_free_space()
            space_needed = Path(ia_tmp).stat().st_size
            if space_available < space_needed:
                logging.info("Not enough free space to create installer.sh")
                logging.info(f"{utilities.human_fmt(space_available)} available, {utilities.human_fmt(space_needed)} required")
                return None

        subprocess.run(generate_copy_arguments(installer_path, ia_tmp))

        # Adjust installer_path to point to the copied installer
        installer_path = Path(ia_tmp) / Path(Path(installer_path).name)
        if not Path(installer_path).exists():
            logging.info(f"Failed to copy installer to {ia_tmp}")
            return None

        # Verify code signature before executing
        createinstallmedia_path = str(Path(installer_path) / Path("Contents/Resources/createinstallmedia"))
        if subprocess.run(["/usr/bin/codesign", "-v", "-R=anchor apple", createinstallmedia_path]).returncode != 0:
            logging.info("Installer has broken code signature")
            return None

        plist_path = str(Path(installer_path) / Path("Contents/Info.plist"))
        if Path(plist_path).exists():
            plist = plistlib.load(Path(plist_path).open("rb"))
            if "DTPlatformVersion" in plist:
                platform_version = plist["DTPlatformVersion"]
                platform_version = platform_version.split(".")[0]
                if platform_version[0] == "10":
                    if int(platform_version[1]) < 13:
                        extra_args = ["--applicationpath", str(installer_path)]

        return createinstallmedia_path, extra_args


    def _generate_erase_command(self, disk: str, partition: dict = None):
        """
        Build the diskutil command used to prepare the target for createinstallmedia

        - Whole disk: eraseDisk (new GPT + ESP + HFS+ volume)
        - Partition:  eraseVolume, or deleteContainer for APFS physical stores
                      (eraseVolume refuses to reformat an APFS container's backing partition)

        Identifiers are validated strictly as the script is executed as root.
        """
        if partition is None:
            if not re.fullmatch(r"/dev/disk[0-9]+", disk):
                logging.error(f"Refusing to erase unexpected disk identifier: {disk}")
                return None
            return f"/usr/sbin/diskutil eraseDisk HFS+ BridgePatcher-Installer {disk}"

        identifier = partition.get("identifier", "")
        if not re.fullmatch(r"disk[0-9]+s[0-9]+", identifier) or not identifier.startswith(disk[5:] + "s"):
            logging.error(f"Refusing to erase unexpected partition identifier: {identifier}")
            return None

        if partition.get("content") == "Apple_APFS":
            return f"/usr/sbin/diskutil apfs deleteContainer /dev/{identifier} BridgePatcher-Installer"
        return f"/usr/sbin/diskutil eraseVolume HFS+ BridgePatcher-Installer /dev/{identifier}"


    def _booted_physical_partitions(self) -> set:
        """
        Partitions backing the currently booted root volume (ex. {"disk4s2"})
        Used to avoid offering the boot drive when booting from an external disk
        """
        partitions = set()
        try:
            root_info = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", "/"], stdout=subprocess.PIPE).stdout)
        except Exception:
            return partitions

        for store in root_info.get("APFSPhysicalStores", []):
            if "APFSPhysicalStore" in store:
                partitions.add(store["APFSPhysicalStore"])
        if not partitions and "DeviceIdentifier" in root_info:
            partitions.add(root_info["DeviceIdentifier"])
        return partitions


    def list_disk_to_format(self, installer_os: int = 0) -> dict:
        """
        List applicable disks for macOS installer creation
        Only lists disks that are:
        - 14GB or larger (20GB or larger for macOS 26 Tahoe and newer)
        - External

        Current limitations:
        - Does not support PCIe based SD cards readers

        Returns:
            dict: Dictionary of disks
        """

        all_disks:  dict = {}
        list_disks: dict = {}

        min_size, _ = min_installer_size(installer_os)

        # Partitions that can never be used as installer target, they are not listed at all
        # (EFI is where OpenCore goes, never the macOS installer)
        skip_content = ["EFI", "Apple_Boot", "Microsoft Reserved", "Apple_KernelCoreDump"]
        booted_partitions = self._booted_physical_partitions()

        # TODO: AllDisksAndPartitions is not supported in Snow Leopard and older
        try:
            # High Sierra and newer
            disks = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "list", "-plist", "physical"], stdout=subprocess.PIPE).stdout.decode().strip().encode())
        except ValueError:
            # Sierra and older
            disks = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "list", "-plist"], stdout=subprocess.PIPE).stdout.decode().strip().encode())

        for disk in disks["AllDisksAndPartitions"]:
            try:
                disk_info = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", disk["DeviceIdentifier"]], stdout=subprocess.PIPE).stdout.decode().strip().encode())
            except:
                # Chinesium USB can have garbage data in MediaName
                diskutil_output = subprocess.run(["/usr/sbin/diskutil", "info", "-plist", disk["DeviceIdentifier"]], stdout=subprocess.PIPE).stdout.decode().strip()
                ungarbafied_output = re.sub(r'(<key>MediaName</key>\s*<string>).*?(</string>)', r'\1\2', diskutil_output).encode()
                disk_info = plistlib.loads(ungarbafied_output)
            try:
                all_disks[disk["DeviceIdentifier"]] = {"identifier": disk_info["DeviceNode"], "name": disk_info.get("MediaName", "Disk"), "size": disk_info["TotalSize"], "removable": disk_info["Internal"], "partitions": {}}
            except KeyError:
                # Avoid crashing with CDs installed
                continue

            all_disks[disk["DeviceIdentifier"]]["scheme"] = disk.get("Content", "")
            all_disks[disk["DeviceIdentifier"]]["booted"] = any(p.startswith(disk["DeviceIdentifier"] + "s") for p in booted_partitions)

            for partition in disk.get("Partitions", []):
                identifier = partition.get("DeviceIdentifier", "")
                if not identifier or identifier in booted_partitions:
                    continue
                entry = {
                    "identifier": identifier,
                    "name":       partition.get("VolumeName", "") or ("APFS Container" if partition.get("Content", "") == "Apple_APFS" else "Untitled"),
                    "content":    partition.get("Content", ""),
                    "size":       partition.get("Size", 0),
                }
                if partition.get("Content", "") in skip_content:
                    continue
                # Same minimum as for whole disks
                if partition.get("Size", 0) < min_size:
                    continue
                all_disks[disk["DeviceIdentifier"]]["partitions"][identifier] = entry

        for disk in all_disks:
            # Strip disks that are under the minimum size (14GB, 20GB for Tahoe and newer)
            # createinstallmedia isn't great at detecting if a disk has enough space
            if not any(all_disks[disk]['size'] >= min_size for partition in all_disks[disk]):
                continue
            # Strip internal disks as well (avoid user formatting their SSD/HDD)
            # Ensure user doesn't format their boot drive
            if not any(all_disks[disk]['removable'] is False for partition in all_disks[disk]):
                continue
            # Never offer the disk macOS is currently booted from (ex. external boot SSD)
            if all_disks[disk]["booted"] is True:
                continue

            list_disks.update({
                disk: {
                    "identifier": all_disks[disk]["identifier"],
                    "name": all_disks[disk]["name"],
                    "size": all_disks[disk]["size"],
                    "scheme": all_disks[disk]["scheme"],
                    "partitions": all_disks[disk]["partitions"],
                }
            })

        return list_disks


class InstallerImageCreation:
    """
    Create a macOS installer image (.iso) instead of flashing a USB drive

    Steps:
    - Create and attach an empty sparse disk image (GPT, HFS+), no root needed
    - Run createinstallmedia on the attached volume (root)
    - Caller may add extra packages (AutoPkg, KDK, Metallib) while it is attached
    - Detach, shrink and convert to a raw disk image (UDTO), saved as .iso

    The resulting .iso is a raw GPT disk image (what 'hdiutil convert -format UDTO' writes),
    not an ISO 9660 / El Torito image. Virtual machines boot it and it can be written to a USB drive.

    No disk of the user is ever erased: createinstallmedia only touches the attached image.
    """

    # Extra room on top of the createinstallmedia minimum for AutoPkg, KDK and Metallib
    EXTRA_IMAGE_SIZE: int = 3 * 1024 * 1024 * 1024  # 3 GiB

    def __init__(self, installer: dict, output_path: str) -> None:
        self.installer: dict = installer
        self.output_path: Path = Path(output_path)

        self.work_dir:     Path = None
        self.sparse_image: Path = None
        self.whole_disk:   str  = None   # ex. disk6
        self.partition:    str  = None   # ex. disk6s1, volume createinstallmedia writes to
        self.mount_point:  str  = None

        self.error_msg: str = ""


    @staticmethod
    def default_file_name(installer: dict) -> str:
        """
        File name for the installer image, ex. 'Install macOS Tahoe 26.1 (25B78).iso'
        Only keeps characters that are safe in a file name
        """
        name = f"{installer['Short Name']} {installer['Version']} ({installer['Build']})"
        name = re.sub(r"[^A-Za-z0-9 ._()-]", "", name).strip(" .")
        if not re.search(r"[A-Za-z0-9]", name):
            name = "macOS Installer"
        return name + ".iso"


    def image_size(self) -> int:
        min_size, _ = min_installer_size(self.installer["OS"])
        return min_size + self.EXTRA_IMAGE_SIZE


    def space_needed(self) -> int:
        """
        Free space needed next to the output file:
        the filled sparse image while building, plus the shrunk .iso next to it
        Both are roughly the size of the installer plus the extra packages
        """
        installer_size = 0
        try:
            for file in Path(self.installer["Path"]).rglob("*"):
                if file.is_file() and not file.is_symlink():
                    installer_size += file.stat().st_size
        except OSError as e:
            logging.warning(f"Could not determine installer size, assuming the maximum image size: {e}")
            installer_size = 0

        if installer_size == 0:
            return self.image_size() * 2
        return min(installer_size + self.EXTRA_IMAGE_SIZE, self.image_size()) * 2


    def has_enough_space(self) -> bool:
        space_available = utilities.get_free_space(str(self.output_path.parent))
        if space_available < self.space_needed():
            self.error_msg = f"Not enough free space at '{self.output_path.parent}': {utilities.human_fmt(space_available)} available, {utilities.human_fmt(self.space_needed())} required"
            logging.error(self.error_msg)
            return False
        return True


    def create_and_attach(self) -> bool:
        """
        Create an empty sparse image next to the output file and attach it

        Returns:
            bool: True if successful, False otherwise
        """
        if not self.has_enough_space():
            return False

        # Same volume as the output, so the final conversion doesn't cross volumes
        self.work_dir = Path(tempfile.mkdtemp(prefix=".BridgePatcher-ISO-", dir=str(self.output_path.parent)))
        self.sparse_image = self.work_dir / "Installer.sparseimage"

        size_mb = self.image_size() // (1024 * 1024)
        logging.info(f"Creating {size_mb} MB sparse image at {self.sparse_image}")
        result = subprocess.run(
            [
                "/usr/bin/hdiutil", "create",
                "-size", f"{size_mb}m",
                "-type", "SPARSE",
                "-fs", "HFS+J",
                "-layout", "GPTSPUD",
                "-volname", "BridgePatcher-Installer",
                str(self.sparse_image)
            ],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False
        )
        if result.returncode != 0:
            self.error_msg = "Failed to create disk image"
            logging.error(self.error_msg)
            subprocess_wrapper.log(result)
            return False

        logging.info("Attaching disk image")
        result = subprocess.run(
            ["/usr/bin/hdiutil", "attach", str(self.sparse_image), "-nobrowse", "-noverify", "-noautoopen", "-owners", "off", "-plist"],
            capture_output=True, check=False
        )
        if result.returncode != 0:
            self.error_msg = "Failed to attach disk image"
            logging.error(self.error_msg)
            subprocess_wrapper.log(result)
            return False

        try:
            entities = plistlib.loads(result.stdout)["system-entities"]
        except (plistlib.InvalidFileException, KeyError, ValueError) as e:
            self.error_msg = f"Failed to parse hdiutil attach output: {e}"
            logging.error(self.error_msg)
            return False

        return self._parse_attached_entities(entities)


    def _parse_attached_entities(self, entities: list) -> bool:
        """
        Find the whole disk and the mounted HFS+ partition of the attached image
        """
        for entity in entities:
            dev_entry = entity.get("dev-entry", "")
            match = re.fullmatch(r"/dev/(disk[0-9]+)", dev_entry)
            if match:
                self.whole_disk = match.group(1)
            match = re.fullmatch(r"/dev/(disk[0-9]+s[0-9]+)", dev_entry)
            if match and entity.get("mount-point"):
                self.partition = match.group(1)
                self.mount_point = entity["mount-point"]

        if self.whole_disk is None or self.partition is None or not self.partition.startswith(self.whole_disk + "s"):
            self.error_msg = "Could not find the attached disk image volume"
            logging.error(self.error_msg)
            return False

        logging.info(f"Disk image attached as {self.whole_disk}, volume {self.partition} at {self.mount_point}")
        return True


    def run_createinstallmedia(self) -> tuple:
        """
        Run createinstallmedia on the attached image volume

        Returns:
            tuple: (success, output)
        """
        prepared = InstallerCreation()._prepare_createinstallmedia(self.installer["Path"])
        if prepared is None:
            self.error_msg = "Failed to prepare the macOS installer (copy or code signature check failed)"
            return False, ""
        createinstallmedia_path, extra_args = prepared

        args = [createinstallmedia_path, "--volume", self.mount_point, "--nointeraction"] + extra_args
        logging.info(f"Running createinstallmedia on {self.mount_point}")
        result = subprocess_wrapper.run_as_root(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        output = result.stdout if isinstance(result.stdout, str) else (result.stdout or b"").decode("utf-8", errors="replace")

        if "Install media now available at" not in output:
            self.error_msg = "createinstallmedia failed"
            logging.error(self.error_msg)
            logging.error(output)
            return False, output

        logging.info("Install media created in disk image")
        return True, output


    def detach(self) -> bool:
        if self.whole_disk is None:
            return True
        for args in (["/usr/bin/hdiutil", "detach", f"/dev/{self.whole_disk}"], ["/usr/bin/hdiutil", "detach", f"/dev/{self.whole_disk}", "-force"]):
            result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
            if result.returncode == 0:
                self.whole_disk = None
                return True
            logging.warning(f"Failed to detach {self.whole_disk}")
            subprocess_wrapper.log(result)
        self.error_msg = f"Failed to detach disk image ({self.whole_disk})"
        return False


    def finalize(self) -> bool:
        """
        Detach, shrink and convert the sparse image into the output .iso
        """
        if not self.detach():
            return False

        # Shrinking is optional, the image is only larger without it
        logging.info("Shrinking disk image")
        result = subprocess.run(["/usr/bin/hdiutil", "resize", "-sectors", "min", str(self.sparse_image)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        if result.returncode != 0:
            logging.warning("Failed to shrink disk image, continuing with full size image")
            subprocess_wrapper.log(result)

        cdr_path = self.work_dir / "Installer.cdr"
        logging.info("Converting disk image to .iso")
        result = subprocess.run(
            ["/usr/bin/hdiutil", "convert", str(self.sparse_image), "-format", "UDTO", "-o", str(cdr_path)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False
        )
        if result.returncode != 0 or not cdr_path.exists():
            self.error_msg = "Failed to convert disk image"
            logging.error(self.error_msg)
            subprocess_wrapper.log(result)
            return False

        os.replace(cdr_path, self.output_path)
        os.chmod(self.output_path, 0o644)
        logging.info(f"Installer image saved to {self.output_path}")
        return True


    def cleanup(self) -> None:
        """
        Detach (if still attached) and remove the working directory
        Safe to call on both success and failure
        """
        if self.whole_disk is not None:
            self.detach()
        if self.work_dir is not None and self.work_dir.exists():
            try:
                shutil.rmtree(self.work_dir)
            except OSError as e:
                logging.warning(f"Failed to remove {self.work_dir}: {e}")
                return
            self.work_dir = None


class LocalInstallerCatalog:
    """
    Finds all macOS installers on the local machine.
    """

    def __init__(self) -> None:
        self.available_apps: dict = self._list_local_macOS_installers()


    def _list_local_macOS_installers(self) -> dict:
        """
        Searches for macOS installers in /Applications

        Returns:
            dict: A dictionary of macOS installers found on the local machine.

            Example:
                "Install macOS Big Sur Beta.app": {
                    "Short Name": "Big Sur Beta",
                    "Version": "11.0",
                    "Build": "20A5343i",
                    "Path": "/Applications/Install macOS Big Sur Beta.app",
                },
                etc...
        """

        application_list: dict = {}

        for application in Path(APPLICATION_SEARCH_PATH).iterdir():
            # Certain Microsoft Applications have strange permissions disabling us from reading them
            try:
                if not (Path(APPLICATION_SEARCH_PATH) / Path(application) / Path("Contents/Resources/createinstallmedia")).exists():
                    continue

                if not (Path(APPLICATION_SEARCH_PATH) / Path(application) / Path("Contents/Info.plist")).exists():
                    continue
            except PermissionError:
                continue

            try:
                application_info_plist = plistlib.load((Path(APPLICATION_SEARCH_PATH) / Path(application) / Path("Contents/Info.plist")).open("rb"))
            except (PermissionError, TypeError, plistlib.InvalidFileException):
                continue

            if "DTPlatformVersion" not in application_info_plist:
                continue
            if "CFBundleDisplayName" not in application_info_plist:
                continue

            app_version:  str = application_info_plist["DTPlatformVersion"]
            clean_name:   str = application_info_plist["CFBundleDisplayName"]
            app_sdk:      str = application_info_plist["DTSDKBuild"] if "DTSDKBuild" in application_info_plist else "Unknown"
            min_required: str = application_info_plist["LSMinimumSystemVersion"] if "LSMinimumSystemVersion" in application_info_plist else "Unknown"

            kernel:       int = 0
            try:
                kernel = int(app_sdk[:2])
            except ValueError:
                pass

            min_required = os_data.os_conversion.os_to_kernel(min_required) if min_required != "Unknown" else 0

            if min_required == os_data.os_data.sierra and kernel == os_data.os_data.ventura:
                # Ventura's installer requires El Capitan minimum
                # Ref: https://github.com/dortania/OpenCore-Legacy-Patcher/discussions/1038
                min_required = os_data.os_data.el_capitan

            # app_version can sometimes report GM instead of the actual version
            # This is a workaround to get the actual version
            if app_version.startswith("GM"):
                if kernel == 0:
                    app_version = "Unknown"
                else:
                    app_version = os_data.os_conversion.kernel_to_os(kernel)

            # Check if App Version is High Sierra or newer
            if kernel < os_data.os_data.high_sierra:
                continue

            results = self._parse_sharedsupport_version(Path(APPLICATION_SEARCH_PATH) / Path(application)/ Path("Contents/SharedSupport/SharedSupport.dmg"))
            if results[0] is not None:
                app_sdk = results[0]
            if results[1] is not None:
                app_version = results[1]

            application_list.update({
                application: {
                    "Short Name": clean_name,
                    "Version": app_version,
                    "Build": app_sdk,
                    "Path": application,
                    "Minimum Host OS": min_required,
                    "OS": kernel
                }
            })

        # Sort Applications by version
        application_list = {k: v for k, v in sorted(application_list.items(), key=lambda item: item[1]["Version"])}
        return application_list


    def _parse_sharedsupport_version(self, sharedsupport_path: Path) -> tuple:
        """
        Determine true version of macOS installer by parsing SharedSupport.dmg
        This is required due to Info.plist reporting the application version, not the OS version

        Parameters:
            sharedsupport_path (Path): Path to SharedSupport.dmg

        Returns:
            tuple: Tuple containing the build and OS version
        """

        detected_build: str = None
        detected_os:    str = None

        if not sharedsupport_path.exists():
            return (detected_build, detected_os)

        if not sharedsupport_path.name.endswith(".dmg"):
            return (detected_build, detected_os)


        # Create temporary directory to extract SharedSupport.dmg to
        with tempfile.TemporaryDirectory() as tmpdir:

            output = subprocess.run(
                [
                    "/usr/bin/hdiutil", "attach", "-noverify", sharedsupport_path,
                    "-mountpoint", tmpdir,
                    "-nobrowse",
                ],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT
            )

            if output.returncode != 0:
                return (detected_build, detected_os)


            ss_info_files = [
                Path("SFR/com_apple_MobileAsset_SFRSoftwareUpdate/com_apple_MobileAsset_SFRSoftwareUpdate.xml"),
                Path("com_apple_MobileAsset_MacSoftwareUpdate/com_apple_MobileAsset_MacSoftwareUpdate.xml")
            ]

            for ss_info in ss_info_files:
                if not Path(tmpdir / ss_info).exists():
                    continue
                plist = plistlib.load((tmpdir / ss_info).open("rb"))
                if "Assets" in plist:
                    if "Build" in plist["Assets"][0]:
                        detected_build = plist["Assets"][0]["Build"]
                    if "OSVersion" in plist["Assets"][0]:
                        detected_os = plist["Assets"][0]["OSVersion"]

            # Unmount SharedSupport.dmg
            subprocess.run(["/usr/bin/hdiutil", "detach", tmpdir], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

        return (detected_build, detected_os)
