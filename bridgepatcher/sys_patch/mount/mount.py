"""
mount.py: Handling macOS root volume mounting and unmounting
"""

import logging
import plistlib
import re
import subprocess

from pathlib import Path
from typing  import Optional

from .snapshot import APFSSnapshot

from ...datasets import os_data
from ...support  import subprocess_wrapper


class RootVolumeMount:

    def __init__(self, xnu_major: int) -> None:
        self.xnu_major = xnu_major
        self.root_volume_identifier = self._fetch_root_volume_identifier()

        self.mount_path = None


    def _fetch_root_volume_identifier(self) -> Optional[str]:
        """
        Resolve path to disk identifier

        ex. / -> disk1s1
        """
        try:
            content = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", "/"], capture_output=True).stdout)
        except (plistlib.InvalidFileException, OSError, subprocess.SubprocessError):
            logging.error("Failed to parse diskutil output")
            logging.exception("Stack Trace")
            return None

        disk = content.get("DeviceIdentifier")
        if not disk:
            logging.error("Failed to determine root DeviceIdentifier from diskutil output")
            return None

        if content.get("APFSSnapshot") is True:
            # Remove snapshot suffix (handles multi-digit suffixes such as disk3s1s10)
            disk = re.sub(r"^(disk\d+s\d+)s\d+$", r"\1", disk)

        return disk


    def _mount_root_volume(self) -> Optional[str]:
        """
        Mount the root volume.

        Returns the path to the root volume, or None on failure.
        """
        # Root volume same as data volume
        if self.xnu_major < os_data.os_data.catalina.value:
            return "/"

        # Catalina implemented a read-only root volume
        if self.xnu_major == os_data.os_data.catalina.value:
            try:
                result = subprocess_wrapper.run_as_root(["/sbin/mount", "-uw", "/"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                if result.returncode != 0:
                    logging.error("Failed to mount root volume")
                    subprocess_wrapper.log(result)
                    return None
                return "/"
            except Exception:
                logging.error("We face a critical, unexpected error mounting the root volume")
                logging.exception("Stack Trace:")
                return None

        # Big Sur and newer implemented APFS snapshots for the root volume
        if self.xnu_major >= os_data.os_data.big_sur.value:
            if not self.root_volume_identifier:
                logging.error("Failed to determine root volume identifier")
                return None
            try:
                if Path("/System/Volumes/Update/mnt1/System/Library/CoreServices/SystemVersion.plist").exists():
                    return "/System/Volumes/Update/mnt1"
                result = subprocess_wrapper.run_as_root(["/sbin/mount", "-o", "nobrowse", "-t", "apfs", f"/dev/{self.root_volume_identifier}", "/System/Volumes/Update/mnt1"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                if result.returncode != 0:
                    logging.error("Failed to mount root volume")
                    subprocess_wrapper.log(result)
                    return None
                return "/System/Volumes/Update/mnt1"
            except Exception:
                logging.error("We face an unexpected, critical error while trying to mount the root volume.")
                logging.exception("Stack Trace:")
                return None

        return None


    def _unmount_root_volume(self, ignore_errors: bool = True) -> bool:
        """
        Unmount the root volume.
        """
        if self.xnu_major < os_data.os_data.catalina.value:
            return True
        if not self.mount_path:
            return True

        args = ["/sbin/umount"]

        if self.xnu_major == os_data.os_data.catalina.value:
            args += ["-uw", self.mount_path]

        if self.xnu_major >= os_data.os_data.big_sur.value:
            args += [self.mount_path]

        result = subprocess_wrapper.run_as_root(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if result.returncode != 0:
            if ignore_errors is False:
                logging.error("Failed to unmount root volume")
                subprocess_wrapper.log(result)
            return False

        return True


    def mount(self) -> Optional[str]:
        """
        Mount the root volume.

        Returns the path to the root volume.

        If none, failed to mount.
        """
        result = self._mount_root_volume()
        if result is None:
            logging.error("Failed to mount root volume")
            return None
        if not Path(result).exists():
            logging.error(f"Attempted to mount root volume, but failed: {result}")
            return None

        self.mount_path = result

        return result


    def unmount(self, ignore_errors: bool = True) -> bool:
        """
        Unmount the root volume.

        Returns True if successful, False otherwise.

        Note for Big Sur and newer, a snapshot is created before unmounting.
        And that unmounting is not critical to the process.
        """
        return self._unmount_root_volume(ignore_errors=ignore_errors)


    def create_snapshot(self) -> bool:
        """
        Create APFS snapshot of the root volume.
        """
        return APFSSnapshot(self.xnu_major, self.mount_path).create_snapshot()


    def revert_snapshot(self) -> bool:
        """
        Revert APFS snapshot of the root volume.
        """
        return APFSSnapshot(self.xnu_major, self.mount_path).revert_snapshot()
