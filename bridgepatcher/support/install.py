"""
install.py: Installation of OpenCore files to ESP
"""

import logging
import os
import plistlib
import subprocess
import re
import stat
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import utilities, subprocess_wrapper, system_lock
from .. import constants
from ..datasets import model_array


# diskutil umount right after copying OpenCore, see install_opencore()
UMOUNT_ATTEMPTS    = 4
UMOUNT_RETRY_DELAY = 2  # seconds

# Per-user backup folder for the previous working ESP OpenCore install before overwrite,
# mirroring logging_handler.py's ~/Library/Logs/albert-mueller/BridgePatcher layout.
_APP_NAME: str = getattr(constants, "APP_NAME", "BridgePatcher")
_NVRAM_GUID: str = getattr(constants, "NVRAM_GUID", "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102")
_NVRAM_PREFIX: str = getattr(constants, "NVRAM_PREFIX", f"{_APP_NAME}-")
_LEGACY_NVRAM_PREFIX: str = getattr(constants, "LEGACY_NVRAM_PREFIX", "OCLP-")  # branding: legacy
EFI_BACKUP_DIRECTORY: Path = Path(f"~/Library/Application Support/albert-mueller/{_APP_NAME}/EFI-Backups")
EFI_BACKUP_PREFIX: str = "EFI-Backup_"
EFI_BACKUP_KEEP_COUNT: int = 5
EFI_BACKUP_MAX_TOTAL: int = 15
EFI_BACKUP_MAX_BYTES: int = 128 * 1024 * 1024  # 128 MB safety cap
_BACKUP_PLIST_MAX_BYTES: int = 1024 * 1024
_ESP_BACKUP_TARGETS: tuple = ("EFI/OC", "System", "boot.efi", "BridgeVersion.bin")
_BACKUP_CONFIG_ARCNAME: str = "EFI/OC/config.plist"
_BACKUP_ORIGINAL_CONFIG_ARCNAME: str = "EFI/OC/config.original.plist"
_EFI_BACKUP_NAME_RE = re.compile(
    r"^EFI-Backup_(?P<disk>[^_]+)_(?P<model>.+?)_v(?P<version>.+?)"
    r"_(?:\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(?:_\d+)?|[^_]+)\.zip$"
)


# GPT partition type GUID of the EFI System Partition (diskutil may report either the name or the GUID)
_ESP_TYPE_GUID = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"

_LINUX_CONTENT_TYPES = {
    "0fc63daf-8483-4772-8e79-3d69d8477de4",  # Linux filesystem data
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f",  # Linux swap
    "e6d6d379-f507-44c2-a23c-238f2a3df928",  # Linux LVM
    "a19d880f-05fc-4d3b-a006-743f0f84911e",  # Linux RAID
    "4f68bce3-e8cd-4db1-96e7-fbcaf984b709",  # Linux root (x86-64)
    "933ac7e1-2eb4-4f13-b844-0e14e2aef915",  # Linux /home
    "bc13c2ff-59e6-4262-a352-b275fd6f7172",  # Linux /boot (XBOOTLDR)
    "ca7d7ccb-63ed-4c53-861c-1742536059cc",  # LUKS (encrypted Linux)
}
_LINUX_FILESYSTEMS = {"ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs", "reiserfs", "jfs"}

# Boot loader folders Linux distributions put on the ESP (EFI/<name>). EFI/BOOT (generic fallback
# path) and EFI/APPLE / EFI/OC are deliberately not listed. Windows (EFI/Microsoft) may share the ESP
# with OpenCore on T2 Macs since ProtectSecureBoot is off there (#1173).
_LINUX_ESP_FOLDERS = {
    "ubuntu", "debian", "fedora", "redhat", "centos", "rocky", "almalinux", "opensuse", "sles",
    "arch", "manjaro", "endeavouros", "linuxmint", "pop", "elementary", "kali", "gentoo", "void",
    "nixos", "grub", "systemd", "refind", "linux", "t2linux",
}


def _foreign_os_from_partitions(partitions) -> list:
    """
    Return the operating systems ("Linux") found in an iterable of
    (filesystem, content) or (filesystem, content, volume name) tuples
    """
    found = []
    for entry in partitions:
        fs, content = entry[0], entry[1]
        fs = (fs or "").lower()
        content = (content or "").lower()
        if fs in _LINUX_FILESYSTEMS or content in _LINUX_CONTENT_TYPES or content.startswith("linux"):
            if "Linux" not in found:
                found.append("Linux")
    return found


def _foreign_os_from_esp(mount_path: Path):
    """
    Return the operating systems (Linux) whose boot loaders live in EFI/ of a mounted ESP

    Returns None if EFI/ exists but can't be read: callers must treat that as "unknown" and refuse,
    not as "nothing found" (which used to let OpenCore onto a shared ESP).
    """
    found = []
    efi_folder = mount_path / "EFI"
    if not efi_folder.exists():
        return found
    try:
        folders = {entry.name.lower() for entry in efi_folder.iterdir() if entry.is_dir()}
    except Exception as e:
        # The ESP was mounted as root; retry the listing with the same privileges
        logging.warning(f"Could not list {efi_folder} ({e}), retrying as root")
        try:
            result = subprocess_wrapper.run_as_root(["/bin/ls", "-1", str(efi_folder)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if result.returncode != 0:
                return None
            folders = {line.strip().lower() for line in result.stdout.decode(errors="ignore").splitlines() if line.strip()}
        except Exception:
            return None
    if folders & _LINUX_ESP_FOLDERS:
        found.append("Linux")
    return found


def _esp_has_windows_boot_manager(mount_path: Path) -> bool:
    """
    Return True if Windows Boot Manager (EFI/Microsoft/Boot/bootmgfw.efi) is
    present on the mounted EFI partition.
    """
    current = mount_path
    for segment in ("efi", "microsoft", "boot", "bootmgfw.efi"):
        expect_dir = segment != "bootmgfw.efi"
        matched = None
        try:
            for entry in current.iterdir():
                if entry.name.lower() == segment:
                    if entry.is_dir() if expect_dir else entry.is_file():
                        matched = entry
                        break
        except PermissionError:
            try:
                result = subprocess_wrapper.run_as_root(
                    ["/bin/ls", "-1p", str(current)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            except Exception:
                return False
            if result.returncode != 0:
                return False
            for line in result.stdout.decode(errors="ignore").splitlines():
                name = line.strip()
                if expect_dir:
                    if name.endswith("/") and name[:-1].lower() == segment:
                        matched = current / name[:-1]
                        break
                elif not name.endswith("/") and name.lower() == segment:
                    matched = current / name
                    break
        except OSError:
            return False
        if matched is None:
            return False
        current = matched
    return True


def is_esp(content: str) -> bool:
    return (content or "").upper() in ("EFI", _ESP_TYPE_GUID)


def _sanitize_backup_token(value: str, fallback: str = "unknown") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", (value or "").strip().replace(",", ".")).strip("._-")
    return cleaned[:48] if cleaned else fallback


def _read_existing_esp_metadata(mount_path: Path) -> tuple[str, str]:
    """
    Read the previous patcher version and model from an existing EFI/OC/config.plist
    without following symlinks. Returns (model, version) with 'unknown' fallbacks.
    """
    plist_path = mount_path / "EFI" / "OC" / "config.plist"
    try:
        st = os.lstat(plist_path)
    except OSError:
        return "unknown", "unknown"
    if not stat.S_ISREG(st.st_mode) or st.st_size > _BACKUP_PLIST_MAX_BYTES:
        return "unknown", "unknown"
    try:
        cfg = plistlib.loads(plist_path.read_bytes())
    except Exception:
        return "unknown", "unknown"
    if not isinstance(cfg, dict):
        return "unknown", "unknown"

    nvram_add = cfg.get("NVRAM", {}).get("Add", {})
    patcher_nvram = nvram_add.get(_NVRAM_GUID, {}) if isinstance(nvram_add, dict) else {}
    if not isinstance(patcher_nvram, dict):
        patcher_nvram = {}
    rev = cfg.get("#Revision", {})
    if not isinstance(rev, dict):
        rev = {}

    version_val = (
        patcher_nvram.get(f"{_NVRAM_PREFIX}Version")
        or patcher_nvram.get(f"{_LEGACY_NVRAM_PREFIX}Version")  # branding: legacy
        or ""
    )
    if not version_val and isinstance(rev.get("Build-Version"), str):
        version_val = rev["Build-Version"].split(" - ", 1)[0].strip()

    model_val = (
        patcher_nvram.get(f"{_NVRAM_PREFIX}Model")
        or patcher_nvram.get(f"{_LEGACY_NVRAM_PREFIX}Model")  # branding: legacy
        or rev.get("Original-Model")
        or ""
    )
    return (
        _sanitize_backup_token(str(model_val)),
        _sanitize_backup_token(str(version_val)),
    )


def _make_usb_safe_config_bytes(raw_bytes: bytes) -> Optional[bytes]:
    """
    Return a copy of an OpenCore config.plist adjusted for safe USB recovery:
      - Misc -> Boot -> LauncherOption = "Disabled"
      - NVRAM -> WriteFlash = False

    Returns None if the plist cannot be parsed or expected sections are not dicts.
    """
    if len(raw_bytes) > _BACKUP_PLIST_MAX_BYTES:
        return None
    try:
        cfg = plistlib.loads(raw_bytes)
    except Exception:
        return None
    if not isinstance(cfg, dict):
        return None

    nvram = cfg.get("NVRAM")
    if nvram is None:
        nvram = {}
        cfg["NVRAM"] = nvram
    elif not isinstance(nvram, dict):
        return None
    nvram["WriteFlash"] = False

    misc = cfg.get("Misc")
    if misc is None:
        misc = {}
        cfg["Misc"] = misc
    elif not isinstance(misc, dict):
        return None

    boot = misc.get("Boot")
    if boot is None:
        boot = {}
        misc["Boot"] = boot
    elif not isinstance(boot, dict):
        return None
    boot["LauncherOption"] = "Disabled"

    try:
        return plistlib.dumps(cfg, sort_keys=True)
    except Exception:
        return None


def _parse_backup_filename(name: str) -> tuple[str, str, str]:
    match = _EFI_BACKUP_NAME_RE.match(name)
    if match:
        return match.group("disk"), match.group("model"), match.group("version")
    return "_other", "", name


def _select_backups_to_keep(items: list[tuple], limit: int, key_fn) -> list[tuple]:
    """
    Keep up to 'limit' newest backups, prioritizing one representative per distinct
    key_fn(item) before filling remaining slots with newer duplicates.
    """
    representatives = []
    duplicates = []
    seen = set()
    for item in items:
        key = key_fn(item)
        if key not in seen:
            seen.add(key)
            representatives.append(item)
        else:
            duplicates.append(item)
    return representatives[:limit] + duplicates[: max(0, limit - len(representatives))]


def _prune_old_efi_backups(
    backup_dir: Path,
    keep: int = EFI_BACKUP_KEEP_COUNT,
    max_total: int = EFI_BACKUP_MAX_TOTAL,
) -> None:
    """
    Keep up to 'keep' regular EFI-Backup_*.zip archives per target disk (bounded by
    'max_total' overall), pruning older duplicate (model, version) archives before
    evicting the sole remaining backup of an earlier working version.
    """
    if keep < 1 or not backup_dir.is_dir():
        return
    backups = []
    try:
        entries = list(backup_dir.iterdir())
    except OSError:
        return
    for entry in entries:
        if not (entry.name.startswith(EFI_BACKUP_PREFIX) and entry.name.endswith(".zip")):
            continue
        try:
            st = entry.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        disk, model, version = _parse_backup_filename(entry.name)
        backups.append((st.st_mtime, entry.name, entry, disk, model, version))

    by_disk: dict[str, list[tuple]] = {}
    for item in backups:
        by_disk.setdefault(item[3], []).append(item)

    survivors: list[tuple] = []
    for disk_items in by_disk.values():
        disk_items.sort(key=lambda item: (item[0], item[1]), reverse=True)
        survivors.extend(_select_backups_to_keep(disk_items, keep, lambda item: (item[4], item[5])))

    if max_total > 0:
        effective_max_total = max(keep, max_total)
        if len(survivors) > effective_max_total:
            survivors.sort(key=lambda item: (item[0], item[1]), reverse=True)
            survivors = _select_backups_to_keep(survivors, effective_max_total, lambda item: (item[3], item[4], item[5]))

    keep_paths = {item[2] for item in survivors}
    for item in backups:
        old_path = item[2]
        if old_path in keep_paths:
            continue
        try:
            old_path.unlink(missing_ok=True)
        except OSError as exc:
            logging.warning(f"Could not prune old EFI backup {old_path.name}: {exc}")


def _format_user_relative_path(path: Path) -> str:
    try:
        return f"~/{path.relative_to(Path.home())}"
    except ValueError:
        return str(path)


SHARED_ESP_HELP = (
    "On T2 Macs OpenCore must not share the EFI partition with Linux, because its boot "
    "loader and OpenCore would interfere with each other there.\n\n"
    "Create a separate partition for OpenCore instead: in Disk Utility select the disk, click "
    "\"Partition\", add a new partition of about 300 MB, format it as \"MS-DOS (FAT)\" and name it "
    "\"OPENCORE\". Then search for disks again and select that partition."
)

WINDOWS_SHARED_ESP_NOTE = (
    "Note: Windows Boot Manager is on this same EFI partition, so Apple's Option-key "
    "Startup Manager will label this entry \"Windows\" (with the BridgePatcher icon). "
    "Selecting it still boots OpenCore, where you can choose macOS or Windows. "
    "To see the \"BridgePatcher\" label instead, install OpenCore onto a separate FAT32 partition."
)


class tui_disk_installation:
    def __init__(self, versions):
        self.constants: constants.Constants = versions
        self.last_install_shared_windows_esp: bool = False
        self.last_install_backup_path: Optional[Path] = None

    def list_disks(self):
        all_disks = {}
        # TODO: AllDisksAndPartitions wird in Snow Leopard und älter nicht unterstützt
        try:
            # High Sierra und neuer
            disks = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "list", "-plist", "physical"], stdout=subprocess.PIPE).stdout.decode().strip().encode())
        except ValueError:
            # Sierra und älter
            disks = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "list", "-plist"], stdout=subprocess.PIPE).stdout.decode().strip().encode())

        for disk in disks["AllDisksAndPartitions"]:
            try:
                disk_info = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", disk["DeviceIdentifier"]], stdout=subprocess.PIPE).stdout.decode().strip().encode())
            except Exception:
                # "Chinesium" USB-Sticks können korrupte Daten im MediaName Feld haben
                diskutil_output = subprocess.run(["/usr/sbin/diskutil", "info", "-plist", disk["DeviceIdentifier"]], stdout=subprocess.PIPE).stdout.decode().strip()
                # FIX: flags=re.DOTALL hinzugefügt, damit Zeilenumbrüche im XML mitgematcht werden
                ungarbafied_output = re.sub(r'(<key>MediaName</key>\s*<string>).*?(</string>)', r'\1\2', diskutil_output, flags=re.DOTALL).encode()
                try:
                    disk_info = plistlib.loads(ungarbafied_output)
                except Exception:
                    # Falls das Laden immer noch fehlschlägt, überspringen wir die Disk, um Abstürze zu verhindern
                    continue

            try:
                all_disks[disk["DeviceIdentifier"]] = {"identifier": disk_info["DeviceNode"], "name": disk_info.get("MediaName", "Disk"), "size": disk_info["TotalSize"], "partitions": {}}
                for partition in disk["Partitions"]:
                    partition_info = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", partition["DeviceIdentifier"]], stdout=subprocess.PIPE).stdout.decode().strip().encode())
                    all_disks[disk["DeviceIdentifier"]]["partitions"][partition["DeviceIdentifier"]] = {
                        "fs": partition_info.get("FilesystemType", partition_info["Content"]),
                        "type": partition_info["Content"],
                        "name": partition_info.get("VolumeName", ""),
                        "size": partition_info["TotalSize"],
                    }
            except KeyError:
                # Verhindert Abstürze, wenn z. B. CDs/DVDs eingelegt sind
                continue

        supported_disks = {}
        for disk in all_disks:
            if not any(all_disks[disk]["partitions"][partition]["fs"] in ("msdos", "EFI") for partition in all_disks[disk]["partitions"]):
                continue
            supported_disks.update({
                disk: {
                    "disk": disk,
                    "name": all_disks[disk]["name"],
                    "size": utilities.human_fmt(all_disks[disk]['size']),
                    "partitions": all_disks[disk]["partitions"]
                }
            })
        return supported_disks

    def target_is_t2(self) -> bool:
        """
        True if OpenCore is being installed for a T2 Mac (build target, not necessarily the host)
        """
        return (self.constants.custom_model or self.constants.computer.real_model) in model_array.T2Macs

    def host_is_t2(self) -> bool:
        """
        True if the Mac this is running on is a T2 Mac, regardless of the selected build target
        """
        computer = getattr(self.constants, "computer", None)
        if computer is None:
            return False
        return getattr(computer, "real_model", None) in model_array.T2Macs or getattr(computer, "t2_chip", False) is True

    def _shared_esp_check_enabled(self) -> bool:
        # Checking only the build target let a T2 Mac with a non-T2 model selected (Model change)
        # install OpenCore onto its own internal ESP next to Linux. The host's internal ESP
        # is just as much at risk in that case, so the check runs if either one is a T2 Mac.
        if not (self.target_is_t2() or self.host_is_t2()):
            return False
        if getattr(self.constants, "allow_oc_on_shared_t2_esp", False) is True:
            logging.warning("allow_oc_on_shared_t2_esp is set: skipping the Linux EFI partition check for T2 Macs")
            return False
        return True

    def foreign_os_on_disk(self, disk_identifier: str, supported_disks: dict) -> list:
        """
        Linux installations found on a disk from list_disks()
        """
        disk = supported_disks.get(disk_identifier) or {}
        partitions = disk.get("partitions", {})
        return _foreign_os_from_partitions((partitions[p].get("fs"), partitions[p].get("type"), partitions[p].get("name")) for p in partitions)

    def _foreign_os_on_parent_disk(self, parent_disk: str) -> list:
        """
        Same as foreign_os_on_disk(), but queries diskutil directly (used right before installing)
        """
        pairs = []
        try:
            disk_list = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "list", "-plist", parent_disk], stdout=subprocess.PIPE).stdout)
        except Exception as e:
            logging.warning(f"Could not list partitions of {parent_disk}: {e}")
            return []
        for disk in disk_list.get("AllDisksAndPartitions", []):
            for partition in disk.get("Partitions", []):
                content = partition.get("Content", "")
                name = partition.get("VolumeName", "")
                fs = ""
                try:
                    info = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", partition["DeviceIdentifier"]], stdout=subprocess.PIPE).stdout)
                    fs = info.get("FilesystemType", "")
                    content = info.get("Content", content)
                    name = info.get("VolumeName", name)
                except Exception:
                    pass
                pairs.append((fs, content, name))
        return _foreign_os_from_partitions(pairs)

    def list_partitions(self, disk_response, supported_disks):
        disk_identifier = disk_response

        # FIX: Sicherheitsprüfung, falls die Festplatte nicht (mehr) existiert
        selected_disk = supported_disks.get(disk_identifier)
        if not selected_disk:
            logging.error(f"The selected disk {disk_identifier} wasn't found.")
            return {}

        # T2 Macs: if Linux is installed on this disk, the EFI partition is off limits and
        # OpenCore has to go to a separate FAT32 partition (see SHARED_ESP_HELP).
        foreign_os = self.foreign_os_on_disk(disk_identifier, supported_disks) if self._shared_esp_check_enabled() else []
        if foreign_os:
            logging.info(f"{' and '.join(foreign_os)} detected on {disk_identifier}: the EFI partition can't be used for OpenCore on T2 Macs")

        supported_partitions = {}
        for partition in selected_disk["partitions"]:
            if selected_disk["partitions"][partition]["fs"] not in ("msdos", "EFI"):
                continue
            blocked_reason = None
            if foreign_os and is_esp(selected_disk["partitions"][partition]["type"]):
                blocked_reason = f"{' and '.join(foreign_os)} installed on this disk"
            supported_partitions.update({
                partition: {
                    "partition": partition,
                    "name": selected_disk["partitions"][partition]["name"],
                    "size": utilities.human_fmt(selected_disk["partitions"][partition]["size"]),
                    "blocked_reason": blocked_reason,
                }
            })
        return supported_partitions

    def _determine_sd_card(self, media_name: str):
        if any(x in media_name for x in ("SD Card", "SD/MMC", "SDXC Reader", "SD Reader", "Card Reader")):
            logging.info("You're using an SD card, MMC, SDXC Reader or Card Reader")
            return True
        else:
            return False

    @staticmethod
    def _validate_copy_source(source: Path) -> None:
        """
        Refuse sources that could make a copy read files other than the ones we built

        The build folder and payloads are writable by the current user. A symlink or hard
        link placed there would make a privileged copy read any root-only file and write
        it to the (permission-less) FAT partition. Only plain directories and regular files
        with a single link are accepted.

        Raises:
            ValueError: if 'source' or anything below it is not acceptable
        """
        def _check(path: Path) -> bool:
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"{path} is a symbolic link")
            if stat.S_ISDIR(st.st_mode):
                return True
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"{path} is not a regular file")
            if st.st_nlink != 1:
                raise ValueError(f"{path} has {st.st_nlink} hard links")
            return False

        if _check(source):
            for root, dirs, files in os.walk(source, followlinks=False):
                for name in dirs + files:
                    _check(Path(root) / name)


    def _run_on_esp(self, command: list) -> None:
        """
        Run a file operation on the mounted ESP as the current user, like Dortania does

        Root is only used if that fails (ex. an ESP mounted with ownership). Only for
        commands whose sources are on the ESP itself or were checked with
        _validate_copy_source(): never run a payload binary through this.

        Raises on failure.
        """
        command = [str(argument) for argument in command]
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if result.returncode == 0:
            return
        logging.warning(f"{' '.join(command[:2])} failed as the current user, retrying as root")
        subprocess_wrapper.log(result)
        subprocess_wrapper.run_as_root_and_verify(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


    def _copy_to_esp(self, source: Path, destination: Path) -> None:
        """
        Copy a file or folder from the build folder/payloads to 'destination' on the ESP

        "cp -RP" never follows symbolic links (neither the source argument nor anything
        below it); "cp -r" follows them on macOS.

        Raises on failure.
        """
        source = Path(source)
        destination = Path(destination)
        self._validate_copy_source(source)
        command = ["/bin/cp", "-RP", str(source), str(destination)]
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if result.returncode == 0:
            return

        logging.warning(f"Copying {source.name} failed as the current user, retrying as root")
        subprocess_wrapper.log(result)
        # A partial copy would make "cp -R" copy into destination/<name> instead
        if destination.exists() or destination.is_symlink():
            subprocess_wrapper.run_as_root_and_verify(["/bin/rm", "-rf", str(destination)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        # Checked again right before root reads it
        self._validate_copy_source(source)
        subprocess_wrapper.run_as_root_and_verify(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


    def _write_disk_label(self, label: str, core_services: Path) -> None:
        """
        Generate the boot picker label with disklabel and copy it to the ESP

        disklabel lives in the payloads, which the current user can replace, so it is
        never run as root (as in Dortania's install.py). It writes into a private
        temporary folder; only the generated files are copied (see _copy_to_esp()).

        Raises on failure.
        """
        with tempfile.TemporaryDirectory(prefix="bridgepatcher-disklabel-") as temporary_folder:
            outputs = [Path(temporary_folder) / ".disk_label", Path(temporary_folder) / ".disk_label_2x"]
            result = subprocess.run(
                [str(self.constants.disklabel_path), "-e", label] + [str(output) for output in outputs],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False
            )
            if result.returncode != 0:
                subprocess_wrapper.log(result)
                raise RuntimeError(f"disklabel exited with {result.returncode}")
            for output in outputs:
                self._copy_to_esp(output, core_services / output.name)


    def _resolve_efi_backup_directory(self) -> Optional[Path]:
        """
        Return the per-user EFI backup folder when running in a normal user session,
        or None in Recovery / root-only environments where no user Application Support
        folder is safely writable.
        """
        if getattr(self.constants, "recovery_status", False):
            return None
        if os.geteuid() == 0:
            return None
        app_support = Path("~/Library/Application Support").expanduser()
        if not app_support.exists() or str(app_support).startswith("/var/root/"):
            return None
        backup_dir = EFI_BACKUP_DIRECTORY.expanduser()
        # Refuse any symlink along the BridgePatcher subdirectory chain.
        check = app_support
        try:
            rel_parts = backup_dir.relative_to(app_support).parts
        except ValueError:
            return None
        for part in rel_parts:
            check = check / part
            if check.is_symlink():
                logging.warning(f"Refusing EFI backup path with symlink component: {check}")
                return None
        try:
            backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(backup_dir, 0o700)
        except OSError as exc:
            logging.warning(f"Could not create EFI backup directory {backup_dir}: {exc}")
            return None
        return backup_dir

    def _backup_existing_esp(self, mount_path: Path, full_disk_identifier: str) -> Optional[Path]:
        """
        Archive any existing OpenCore installation on 'mount_path' before overwriting it.

        Runs strictly as the current user without following symlinks and enforces a
        total size cap. Failures are logged as warnings and never block installation.
        """
        oc_dir = mount_path / "EFI" / "OC"
        try:
            oc_stat = os.lstat(oc_dir)
        except OSError:
            return None
        if not stat.S_ISDIR(oc_stat.st_mode):
            return None

        backup_dir = self._resolve_efi_backup_directory()
        if backup_dir is None:
            logging.info("Skipping automatic EFI backup (Recovery or root-only environment)")
            return None

        model_token, version_token = _read_existing_esp_metadata(mount_path)
        disk_token = _sanitize_backup_token(full_disk_identifier, fallback="esp")
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        backup_name = f"{EFI_BACKUP_PREFIX}{disk_token}_{model_token}_v{version_token}_{timestamp}.zip"
        backup_path = backup_dir / backup_name
        # Avoid colliding if two installs happen within the same second.
        if backup_path.exists():
            backup_name = f"{EFI_BACKUP_PREFIX}{disk_token}_{model_token}_v{version_token}_{timestamp}_{os.getpid()}.zip"
            backup_path = backup_dir / backup_name

        files_to_archive: list[tuple[Path, str]] = []
        total_bytes = 0
        walk_errors: list[OSError] = []

        def _on_walk_error(exc: OSError) -> None:
            walk_errors.append(exc)

        for rel_target in _ESP_BACKUP_TARGETS:
            target = mount_path / rel_target
            try:
                st = os.lstat(target)
            except FileNotFoundError:
                continue
            except OSError as exc:
                logging.warning(f"Skipping automatic EFI backup: could not read {rel_target}: {exc}")
                return None
            if stat.S_ISLNK(st.st_mode):
                logging.warning(f"Skipping symlink on ESP during backup: {rel_target}")
                continue
            if stat.S_ISREG(st.st_mode):
                total_bytes += st.st_size
                if total_bytes > EFI_BACKUP_MAX_BYTES:
                    logging.warning(f"Skipping automatic EFI backup: existing files exceed {EFI_BACKUP_MAX_BYTES // (1024 * 1024)} MB limit")
                    return None
                files_to_archive.append((target, rel_target))
            elif stat.S_ISDIR(st.st_mode):
                for root, dirs, files in os.walk(target, followlinks=False, onerror=_on_walk_error):
                    if walk_errors:
                        logging.warning(f"Skipping automatic EFI backup: unreadable directory during scan: {walk_errors[0]}")
                        return None
                    root_path = Path(root)
                    safe_dirs = []
                    for d in sorted(dirs):
                        d_path = root_path / d
                        try:
                            d_st = os.lstat(d_path)
                        except OSError as exc:
                            logging.warning(f"Skipping automatic EFI backup: could not stat directory {d_path}: {exc}")
                            return None
                        if stat.S_ISLNK(d_st.st_mode):
                            logging.warning(f"Skipping symlink directory on ESP during backup: {d_path.relative_to(mount_path).as_posix()}")
                            continue
                        if stat.S_ISDIR(d_st.st_mode):
                            safe_dirs.append(d)
                    dirs[:] = safe_dirs
                    for fname in sorted(files):
                        f_path = root_path / fname
                        try:
                            f_st = os.lstat(f_path)
                        except OSError as exc:
                            logging.warning(f"Skipping automatic EFI backup: could not stat file {f_path}: {exc}")
                            return None
                        if stat.S_ISLNK(f_st.st_mode):
                            logging.warning(f"Skipping symlink on ESP during backup: {f_path.relative_to(mount_path).as_posix()}")
                            continue
                        if not stat.S_ISREG(f_st.st_mode):
                            continue
                        total_bytes += f_st.st_size
                        if total_bytes > EFI_BACKUP_MAX_BYTES:
                            logging.warning(f"Skipping automatic EFI backup: existing files exceed {EFI_BACKUP_MAX_BYTES // (1024 * 1024)} MB limit")
                            return None
                        files_to_archive.append((f_path, f_path.relative_to(mount_path).as_posix()))
                if walk_errors:
                    logging.warning(f"Skipping automatic EFI backup: unreadable directory during scan: {walk_errors[0]}")
                    return None

        if not files_to_archive:
            return None

        tmp_path: Optional[Path] = None
        try:
            config_src = next((src for src, arc in files_to_archive if arc == _BACKUP_CONFIG_ARCNAME), None)
            original_config_bytes: Optional[bytes] = None
            usb_safe_config_bytes: Optional[bytes] = None
            if config_src is not None:
                original_config_bytes = config_src.read_bytes()
                usb_safe_config_bytes = _make_usb_safe_config_bytes(original_config_bytes)
                if usb_safe_config_bytes is not None and total_bytes + len(usb_safe_config_bytes) > EFI_BACKUP_MAX_BYTES:
                    logging.warning(f"Skipping automatic EFI backup: existing files exceed {EFI_BACKUP_MAX_BYTES // (1024 * 1024)} MB limit")
                    return None

            usb_safe_rewritten = usb_safe_config_bytes is not None
            if usb_safe_rewritten:
                usb_note = (
                    "USB recovery safety:\n"
                    "  EFI/OC/config.plist in this archive has been adjusted with\n"
                    "  Misc -> Boot -> LauncherOption = Disabled and NVRAM -> WriteFlash = false\n"
                    "  so booting it from a USB drive will not register the USB drive as the\n"
                    "  top firmware boot entry and will not persist NVRAM -> Add entries to\n"
                    "  flash (NVRAM -> Delete entries still clear listed variables on boot).\n"
                    "  The unmodified original config is preserved as EFI/OC/config.original.plist.\n\n"
                    "How to boot from a FAT32 USB drive for recovery:\n"
                    "  1. Extract this archive.\n"
                    "  2. Copy EFI and System (plus boot.efi and BridgeVersion.bin if present)\n"
                    "     to the root of a FAT32 USB flash drive.\n"
                    "  3. Hold Option (Alt) at startup and choose EFI Boot for the USB drive.\n"
                    "  4. Once booted back into macOS, rebuild and reinstall OpenCore onto your\n"
                    "     internal EFI partition with BridgePatcher.\n\n"
                    "How to restore directly to your internal EFI partition:\n"
                    "  Copy EFI and System (plus boot.efi and BridgeVersion.bin if present) back\n"
                    "  onto the mounted internal EFI partition. The archived EFI/OC/config.plist\n"
                    "  boots normally; rename EFI/OC/config.original.plist to EFI/OC/config.plist\n"
                    "  only if you also want the original LauncherOption and WriteFlash values.\n"
                )
            else:
                usb_note = (
                    "WARNING - Manual adjustment required before booting from USB:\n"
                    "  EFI/OC/config.plist could not be parsed automatically and was archived\n"
                    "  verbatim. Before booting this backup from a USB drive, edit\n"
                    "  EFI/OC/config.plist to set Misc -> Boot -> LauncherOption to Disabled and\n"
                    "  NVRAM -> WriteFlash to false (otherwise OpenCore may register the USB\n"
                    "  drive as the primary boot entry and write added NVRAM variables to flash),\n"
                    "  or restore the files directly back onto the original internal EFI partition.\n"
                )

            fd, tmp_name = tempfile.mkstemp(prefix=".EFI-Backup-", suffix=".tmp", dir=str(backup_dir))
            os.close(fd)
            tmp_path = Path(tmp_name)
            with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                info_text = (
                    f"BridgePatcher Automatic OpenCore EFI Backup\n"
                    f"===========================================\n\n"
                    f"Created (UTC):    {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}\n"
                    f"Source partition: {full_disk_identifier}\n"
                    f"Detected model:   {model_token}\n"
                    f"Detected version: {version_token}\n\n"
                    f"{usb_note}"
                )
                zf.writestr("BACKUP-INFO.txt", info_text)
                for src_path, arcname in files_to_archive:
                    if usb_safe_rewritten and arcname == _BACKUP_CONFIG_ARCNAME:
                        zf.writestr(_BACKUP_CONFIG_ARCNAME, usb_safe_config_bytes)
                        zf.writestr(_BACKUP_ORIGINAL_CONFIG_ARCNAME, original_config_bytes)
                    elif usb_safe_rewritten and arcname == _BACKUP_ORIGINAL_CONFIG_ARCNAME:
                        # Replaced with the active config.plist snapshot above to avoid duplicate ZIP members.
                        continue
                    else:
                        zf.write(src_path, arcname)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, backup_path)
            tmp_path = None
        except Exception as exc:
            logging.warning(f"Could not create automatic EFI backup (not critical): {exc}")
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            return None

        _prune_old_efi_backups(backup_dir)
        logging.info(f"Backed up previous OpenCore EFI to {_format_user_relative_path(backup_path)}")
        return backup_path


    def install_opencore(self, full_disk_identifier: str):
        """
        Install the built OpenCore to an EFI partition, see '_install_opencore()'

        Only one process changes the system at a time (system_lock.py): the GUI and
        the automatic OpenCore update must not write to an EFI partition together.

        Returns:
            bool: True on success
        """
        with system_lock.hold("Installing OpenCore") as locked:
            if not locked:
                return False
            return self._install_opencore(full_disk_identifier)


    def _install_opencore(self, full_disk_identifier: str):
        self.last_install_shared_windows_esp = False
        self.last_install_backup_path = None
        # TODO: Apple Script schlägt in Yosemite und älter fehl
        logging.info(f"Mounte Partition: {full_disk_identifier}")
        logging.info(f"Mounting partition: {full_disk_identifier}")

        # Mount-Versuch als Root
        result = subprocess_wrapper.run_as_root(["/usr/sbin/diskutil", "mount", full_disk_identifier], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        # FIX 1: Wenn der Mount fehlschlägt (z.B. weil Root-Rechte verweigert wurden)
        if result.returncode != 0:
            logging.error("Failed to mount the drive due to not enought rights or locked partition.")
            subprocess_wrapper.log(result)
            return False  # Gibt False zurück. Der Aufrufer (die TUI) MUSS dies abfangen!

        # Festplatten-Infos nach erfolgreichem Mount auslesen
        partition_info = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", full_disk_identifier], stdout=subprocess.PIPE).stdout.decode().strip().encode())
        parent_disk = partition_info["ParentWholeDisk"]
        drive_host_info = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", parent_disk], stdout=subprocess.PIPE).stdout.decode().strip().encode())
        sd_type = drive_host_info.get("MediaName", "Disk")

        try:
            logging.info("Checking hard disk type")
            ssd_type = drive_host_info["SolidState"]
        except KeyError:
            ssd_type = False

        # FIX: Ziel validieren, BEVOR als Root "rm -rf" darauf losgelassen wird.
        # install_opencore() wird mit einer Partitionskennung aufgerufen; wird eine falsche
        # (z. B. APFS-Datenvolume) übergeben, löschte der Code dort als Root EFI/OC und System.
        # Ein leerer/fehlender MountPoint wurde zu Path("") == aktuelles Verzeichnis.
        mount_point = partition_info.get("MountPoint", "")
        partition_fs = partition_info.get("FilesystemType", partition_info.get("Content", ""))
        if partition_fs not in ("msdos", "EFI"):
            logging.error(f"Refusing to install OpenCore to {full_disk_identifier}: not a FAT/EFI partition ({partition_fs}).")
            return False
        if not mount_point:
            logging.error(f"Refusing to install OpenCore to {full_disk_identifier}: no mount point reported.")
            return False

        mount_path = Path(mount_point)
        disk_type = partition_info.get("BusProtocol", "")

        # FIX 2: Absicherung, falls diskutil Erfolg meldet, der Pfad aber trotzdem nicht existiert
        if not mount_path.exists():
            logging.error("The EFI couldn't be mounted because the directory doesn't exist.")
            return False

        # Der Mountpunkt darf beliebig liegen (die ESP muss nicht unter /Volumes/EFI gemountet
        # sein, z. B. bei eigenem Mountpunkt oder bereits anderweitig gemounteter ESP). Statt eines
        # festen Pfads wird geprüft, dass der Pfad wirklich ein Mountpunkt ist und genau DIESE
        # Partition dort gemountet ist - sonst würde "rm -rf" auf einem fremden Dateisystem landen.
        if not mount_path.is_absolute() or mount_path.resolve() == Path("/") or not os.path.ismount(mount_path):
            logging.error(f"Refusing to install OpenCore to unexpected mount point: {mount_path}")
            return False
        try:
            mounted_info = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", str(mount_path)], stdout=subprocess.PIPE).stdout)
        except Exception:
            mounted_info = {}
        if mounted_info.get("DeviceIdentifier") != partition_info.get("DeviceIdentifier"):
            logging.error(f"Refusing to install OpenCore: {mount_path} does not belong to {full_disk_identifier}.")
            return False

        # T2 Macs: never install to an EFI partition that is shared with Linux. The GUI already
        # disables these partitions; this is the backstop for every other caller and also catches boot
        # loaders on the ESP itself (e.g. Linux on another disk using this ESP). Windows may share the
        # ESP since ProtectSecureBoot is off on T2 Macs (#1173).
        if self._shared_esp_check_enabled() and is_esp(partition_info.get("Content", "")):
            foreign_os = self._foreign_os_on_parent_disk(parent_disk)
            esp_os = _foreign_os_from_esp(mount_path)
            if esp_os is None:
                logging.error(f"Could not read the EFI folder on {full_disk_identifier}, so it can't be verified that Linux doesn't boot from it.")
                foreign_os.append("an unverifiable boot loader")
                esp_os = []
            for os_name in esp_os:
                if os_name not in foreign_os:
                    foreign_os.append(os_name)
            if foreign_os:
                logging.error(f"Refusing to install OpenCore to the EFI partition {full_disk_identifier}: {' and '.join(foreign_os)} detected.")
                logging.error(SHARED_ESP_HELP)
                if not self.constants.recovery_status:
                    subprocess_wrapper.run_as_root(["/usr/sbin/diskutil", "umount", mount_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                return False

        # Back up any existing working OpenCore install before wiping it so the user
        # has a known-good rollback archive if the new build fails to boot.
        try:
            self.last_install_backup_path = self._backup_existing_esp(mount_path, full_disk_identifier)
        except Exception as backup_error:
            logging.warning(f"Automatic EFI backup failed (not critical): {backup_error}")
            self.last_install_backup_path = None

        # Start der Dateioperationen
        # Like Dortania's install.py, every file operation on the mounted ESP runs as the current
        # user: DiskArbitration mounts FAT volumes without ownership, so no root is needed. The
        # sources (build folder, payloads) are writable by that user, so running "cp -r" and
        # disklabel as root here let any process of the user read root-only files onto the ESP
        # (symlinks are followed by "cp -r") or run its own code as root (replaced disklabel).
        # Root is only a fallback for an ESP the user can't write to, see _run_on_esp().
        try:
            for leftover in ("EFI/OC", "System", "boot.efi", "BridgeVersion.bin"):
                if (mount_path / leftover).exists():
                    logging.info(f"Removing existing {leftover}")
                    self._run_on_esp(["/bin/rm", "-rf", str(mount_path / leftover)])

            # FIX 6: failures of the critical file operations raise (see _run_on_esp()) and are caught
            # by the except-block below (sys.exit(3)) instead of being silently swallowed, which used
            # to end in "OpenCore Transfer complete" with nothing copied.
            self._run_on_esp(["/bin/mkdir", "-p", str(mount_path / "EFI")])
            logging.info("Copying OpenCore to the EFI partition")
            self._copy_to_esp(self.constants.opencore_release_folder / "EFI/OC", mount_path / "EFI/OC")
            self._copy_to_esp(self.constants.opencore_release_folder / "System", mount_path / "System")

            # FIX 7: belt-and-braces check in case the privileged helper ever reports success (exit 0)
            # without the copy having actually landed on disk (seen with some external/USB edge cases).
            if not (mount_path / "EFI/OC").exists() or not (mount_path / "System").exists():
                logging.error("Copying OpenCore to the EFI partition failed: EFI/OC or System is missing on the target after copy.")
                logging.error(f"Target partition bus protocol: {disk_type}")
                sys.exit(3)

            if (self.constants.opencore_release_folder / "boot.efi").exists():
                logging.info("Copying boot.efi to the EFI partition")
                self._copy_to_esp(self.constants.opencore_release_folder / "boot.efi", mount_path / "boot.efi")

            if (self.constants.opencore_release_folder / "BridgeVersion.bin").exists():
                logging.info("Copying BridgeVersion.bin to the EFI partition")
                self._copy_to_esp(self.constants.opencore_release_folder / "BridgeVersion.bin", mount_path / "BridgeVersion.bin")

            if self.constants.boot_efi is True:
                logging.info("Converting Bootstrap to BOOTx64.efi")
                if (mount_path / "EFI/BOOT").exists():
                    self._run_on_esp(["/bin/rm", "-rf", str(mount_path / "EFI/BOOT")])

                self._run_on_esp(["/bin/mkdir", "-p", str(mount_path / "EFI/BOOT")])
                self._run_on_esp(["/bin/mv", str(mount_path / "System/Library/CoreServices/boot.efi"), str(mount_path / "EFI/BOOT/BOOTx64.efi")])
                if (mount_path / "System/Library/CoreServices/BridgeVersion.bin").exists():
                    self._run_on_esp(["/bin/mv", str(mount_path / "System/Library/CoreServices/BridgeVersion.bin"), str(mount_path / "EFI/BOOT/BridgeVersion.bin")])
                self._run_on_esp(["/bin/rm", "-rf", str(mount_path / "System")])

        except Exception as e:
            logging.error(f"File operation failed during installation: {e}")
            logging.exception("Stack Trace:")
            logging.info("Please try again later.")
            sys.exit(3)

        # Volume-Icons setzen (not critical)
        try:
            if self._determine_sd_card(sd_type) is True:
                logging.info("Adding SD Card icon")
                icon_path = self.constants.icon_path_sd
            elif ssd_type is True:
                logging.info("Adding SSD icon")
                icon_path = self.constants.icon_path_ssd
            elif disk_type == "USB":
                logging.info("Adding USB stick icon")
                icon_path = self.constants.icon_path_external
            else:
                logging.info("Adding internal hard disk icon")
                icon_path = self.constants.icon_path_internal
            # Full destination path, never the mount point itself: the root fallback removes the
            # destination before retrying
            self._copy_to_esp(Path(icon_path), mount_path / Path(icon_path).name)
        except Exception as icon_error:
            logging.warning(f"Copying the icons failed (not critical): {icon_error}")

        # BOOTx64.efi installs remove System/Library/CoreServices, so there is nothing to label
        if (mount_path / Path("System/Library/CoreServices")).exists():
            logging.info("Adding boot picker label")
            label = f"BridgePatcher ({'SSD' if ssd_type else 'USB' if disk_type == 'USB' else 'SD Card' if self._determine_sd_card(sd_type) else 'HDD'})"
            try:
                self._write_disk_label(label, mount_path / Path("System/Library/CoreServices"))
            except Exception as label_error:
                logging.warning(f"Adding the boot picker label failed (not critical): {label_error}")

        self.last_install_shared_windows_esp = _esp_has_windows_boot_manager(mount_path)
        if self.last_install_shared_windows_esp:
            logging.info(
                "Windows Boot Manager detected on this EFI partition: Apple's Option-key "
                "Startup Manager will label this entry \"Windows\" instead of \"BridgePatcher\", "
                "but selecting it still boots OpenCore."
            )

        # Bereinigung & Unmount
        # FIX: Hier stand vorher ein Flag "OpenCore_EFI_Konfiguration_abgeschlossen", das nur beim
        # Unmount gesetzt wurde. Durch die Zuweisung in der Funktion war es eine lokale Variable:
        # im Recovery-Modus (kein Unmount) führte das Lesen zu UnboundLocalError, also zu einem
        # Absturz NACH erfolgreicher Installation. Erfolg/Misserfolg der Kopie wird bereits oben
        # über run_as_root_and_verify() + Existenzprüfung abgesichert; hier wird nur noch der
        # Unmount sauber behandelt.
        logging.info("Cleaning up installation site")
        if not self.constants.recovery_status:
            # Spotlight (mds/mds_stores) indexes the EFI partition like any other volume and
            # keeps its index in .Spotlight-V100 open there, so "diskutil umount" keeps failing
            # ("failed to unmount") until it's ejected by hand. Turn indexing off for this
            # volume first; the setting is stored on the partition, so it also stays off
            # on later mounts. Not critical if it fails, the unmount below is retried anyway.
            logging.info("Turning off Spotlight indexing on the EFI partition")
            mdutil_result = subprocess_wrapper.run_as_root(["/usr/bin/mdutil", "-i", "off", str(mount_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if mdutil_result.returncode != 0:
                logging.warning("Turning off Spotlight indexing failed (not critical):")
                subprocess_wrapper.log(mdutil_result)

            logging.info("Unmounting the EFI partition")
            # FIX 4: Auch unmount als Root ausführen, da wir es als Root gemountet haben
            # Right after the copy the volume is often still busy for a moment (e.g. Spotlight
            # indexing the new files), and "diskutil umount" fails with "failed to unmount".
            # Try a few times before giving up; never force it, a forced unmount of a FAT
            # volume that is still being written to can corrupt it.
            for attempt in range(UMOUNT_ATTEMPTS):
                umount_result = subprocess_wrapper.run_as_root(["/usr/sbin/diskutil", "umount", mount_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                if umount_result.returncode == 0 or attempt == UMOUNT_ATTEMPTS - 1:
                    break
                logging.info(f"- EFI partition still busy, retrying unmount ({attempt + 2}/{UMOUNT_ATTEMPTS})")
                time.sleep(UMOUNT_RETRY_DELAY)
            if umount_result.returncode != 0:
                logging.warning("Unmounting the EFI partition failed (not critical, OpenCore was installed):")
                subprocess_wrapper.log(umount_result)

        logging.info("OpenCore Transfer complete")
        return True
