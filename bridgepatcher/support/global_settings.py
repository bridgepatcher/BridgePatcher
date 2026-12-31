"""
global_settings.py: Library for querying and writing global environment settings

Alternative to Apple's 'defaults' tool
Store data in '/Users/Shared'
This is to ensure compatibility when running without a user
ie. during automated patching
"""

import grp
import logging
import os
import plistlib
import pwd
import stat
from collections.abc import Callable
from pathlib import Path


# Location of the settings file, exposed so callers can name it in user facing errors
# (ie. "run 'sudo rm <path>'") without hardcoding a second copy of the path.
SETTINGS_FILE_NAME:  str = ".com.bridgepatcher.bridgepatcher.plist"
SETTINGS_FOLDER:     str = "/Users/Shared"
SETTINGS_PLIST_PATH: str = f"{SETTINGS_FOLDER}/{SETTINGS_FILE_NAME}"

# Serial numbers and system UUID of this Mac's last Advanced SMBIOS build, see
# efi_builder/smbios.py. No "GUI:" prefix, so they aren't loaded (and logged) at launch.
SMBIOS_IDENTITY_KEY: str = "SMBIOSIdentity"

# Root-only state written by sys_patch/auto_patcher/auto_update.py before a
# pre-login boot daemon runs; checked via lstat to recover the settings owner
# UID while /dev/console is still owned by root.
_AUTO_UPDATE_STATE_DIR:  str = "/var/db/com.bridgepatcher.bridgepatcher"
_AUTO_UPDATE_STATE_FILE: str = f"{_AUTO_UPDATE_STATE_DIR}/auto-root-patch-update.plist"

# Settings file of legacy installs, which used Dortania's file name (and so shared
# the file with Dortania's app). Only read once, to carry the settings over into
# SETTINGS_PLIST_PATH; it is left in place because Dortania's app may still use it.
LEGACY_SETTINGS_PLIST_PATH: str = f"{SETTINGS_FOLDER}/.com.dortania.opencore-legacy-patcher.plist"
# Preferences of even older installs, also Dortania's and only read once
LEGACY_DEFAULTS_PATH:       str = "~/Library/Preferences/com.dortania.opencore-legacy-patcher.plist"

# Marker file of Developer Mode (Settings > "Enable Experimental Features")
DEVELOPER_MARKER_PATH:         str = "~/.bridgepatcher_developer"
# Marker file of legacy installs, which is Dortania's own. Only read once, see
# migrate_legacy_developer_marker()
LEGACY_DEVELOPER_MARKER_PATH:  str = "~/.dortania_developer"
DEVELOPER_MARKER_MIGRATED_KEY: str = "DeveloperMarkerMigrated"

# FeatureUnlock defaults to off in BridgePatcher; avoid carrying over a legacy
# Dortania OCLP preference that silently enables it and can crash Control Center.
LEGACY_MIGRATION_SKIP_KEYS: tuple[str, ...] = (
    "GUI:fu_status",
    "GUI:fu_arguments",
)


def developer_marker() -> Path:
    """
    Developer Mode's marker file for the current user: the mode is on while it exists
    """
    return Path(DEVELOPER_MARKER_PATH).expanduser()


class GlobalEnviromentSettings:
    """
    Library for querying and writing global environment settings
    """

    # A fresh instance of this class is created on every read/write call
    # throughout the app. If the settings file is stuck in a state we
    # can't recover from, we still want to warn the user - but only once
    # per process, instead of on every single property access.
    _warned_inaccessible: bool = False

    def __init__(self) -> None:
        self.file_name:              str = SETTINGS_FILE_NAME
        self.global_settings_folder: str = SETTINGS_FOLDER
        self.global_settings_plist:  str = SETTINGS_PLIST_PATH

        self._generate_settings_file()


    @staticmethod
    def _path_is_root_only(path: Path) -> bool:
        try:
            info = path.lstat()
        except OSError:
            return False
        if stat.S_ISLNK(info.st_mode):
            return False
        return info.st_uid == 0 and (info.st_mode & 0o022) == 0


    @classmethod
    def _staged_settings_owner_uid(cls) -> int:
        """
        Settings owner UID recorded by auto_update.py in its root-only state file,
        or 0 when no valid staged state exists.
        """
        state_dir = Path(_AUTO_UPDATE_STATE_DIR)
        state_file = Path(_AUTO_UPDATE_STATE_FILE)
        if not (cls._path_is_root_only(state_dir) and cls._path_is_root_only(state_file)):
            return 0
        try:
            state = plistlib.loads(state_file.read_bytes())
        except Exception:
            return 0
        if not isinstance(state, dict):
            return 0
        uid = state.get("Settings Owner UID")
        if isinstance(uid, int) and not isinstance(uid, bool) and uid > 0:
            return uid
        return 0


    @staticmethod
    def _is_admin_uid(uid: int) -> bool:
        """
        Whether 'uid' is a non-root local administrator (member of the macOS 'admin' group).
        """
        if uid <= 0:
            return False
        try:
            pw = pwd.getpwuid(uid)
            admin_group = grp.getgrnam("admin")
        except KeyError:
            return False
        if pw.pw_gid == admin_group.gr_gid or pw.pw_name in admin_group.gr_mem:
            return True
        if hasattr(os, "getgrouplist"):
            try:
                return admin_group.gr_gid in os.getgrouplist(pw.pw_name, pw.pw_gid)
            except OSError:
                return False
        return False


    def _existing_admin_owner_uid(self) -> int:
        """
        Owner UID of an existing non-symlink, non-group/world-writable settings file
        when owned by a local administrator, or 0 otherwise.
        """
        try:
            info = os.lstat(self.global_settings_plist)
        except OSError:
            return 0
        if not stat.S_ISREG(info.st_mode):
            return 0
        if (info.st_mode & 0o022) != 0:
            return 0
        if self._is_admin_uid(info.st_uid):
            return info.st_uid
        return 0


    def _owning_uid(self) -> int:
        """
        UID the settings file is supposed to belong to.

        Unprivileged runs: ourselves.

        Elevated runs (the macos-update / os-caching LaunchDaemons, the
        auto-patcher, or the app started from source via sudo) have no
        settings of their own - they act on behalf of the GUI user, so the
        file has to keep belonging to that user. SUDO_UID covers the sudo
        case, /dev/console covers LaunchDaemons while a user is logged in,
        and before login (when /dev/console is still UID 0) we fall back to
        the root-only auto-update state or an existing admin-owned settings
        file so pre-login daemons never wipe the user's preferences.
        """
        if os.geteuid() != 0:
            return os.getuid()

        sudo_uid = os.environ.get("SUDO_UID", "")
        if sudo_uid.isdigit() and int(sudo_uid) != 0:
            return int(sudo_uid)

        try:
            console_uid = os.stat("/dev/console").st_uid
            if console_uid != 0:
                return console_uid
        except Exception:
            pass

        staged_uid = self._staged_settings_owner_uid()
        if staged_uid != 0:
            return staged_uid

        existing_admin_uid = self._existing_admin_owner_uid()
        if existing_admin_uid != 0:
            return existing_admin_uid

        return 0


    def _trusted_uids(self) -> list:
        """
        Owners we accept for the settings file.

        The GUI user is trusted even while we run as root: rejecting it there
        made every elevated run treat the user's own settings file as hostile,
        delete it, and hand back an empty one - wiping every "GUI:*" key the
        user had saved.
        """
        return list({0, os.getuid(), self._owning_uid()})


    def _finalize_permissions(self) -> None:
        """
        Keep the file private (0600) *and* owned by the GUI user.

        Without the chown, an elevated write leaves a root-owned 0600 file
        behind that no later unprivileged run can read or write, so settings
        silently stop persisting until it is removed by hand.
        """
        try:
            os.chmod(self.global_settings_plist, 0o600)
            owner = self._owning_uid()
            if os.geteuid() == 0 and owner != 0:
                os.chown(self.global_settings_plist, owner, -1)
        except Exception as e:
            logging.error(f"Unable to set permissions on global settings file: {e}")


    def _file_is_accessible(self) -> bool:
        """
        True if the current process can actually read AND write the
        settings file, regardless of who nominally owns it.

        Ownership alone ('owned by root or by us') isn't enough: a file
        can be 'trusted' by that check and still be unusable. The most
        common case is a settings file that was created (or last written)
        by a prior *root* invocation of this same code - eg. running the
        patcher via sudo while testing root-patching logic from source,
        or the auto-patcher's LaunchDaemon running as root - which leaves
        it owned by root with mode 0600. A later unprivileged run then
        passes the ownership check (uid 0 is explicitly trusted) but
        every open() call still raises PermissionError, since only root
        can read/write a 0600 file it doesn't own.
        """
        return os.access(self.global_settings_plist, os.R_OK | os.W_OK)


    def _warn_inaccessible_once(self) -> None:
        """
        Emits a single, actionable warning instead of letting every
        read_property/write_property/delete_property call (each of
        which constructs its own instance of this class) print its own
        copy of the same PermissionError.
        """
        if GlobalEnviromentSettings._warned_inaccessible:
            return
        GlobalEnviromentSettings._warned_inaccessible = True

        logging.error("CRITICAL: Global settings file exists but cannot be read or written by this user.")
        logging.error("This usually happens after the patcher was previously run as root (eg. via sudo).")
        logging.error("Please run the following command in Terminal, then restart the app:")
        logging.error(f"    sudo rm '{self.global_settings_plist}'")


    def read_property(self, property_name: str) -> str:
        """
        Reads a property from the global settings file
        """
        if Path(self.global_settings_plist).is_symlink():
            logging.warning("Security Alert: Symlink detected during read. Ignoring.")
            return None

        if Path(self.global_settings_plist).exists():
            # Security: Verify ownership before loading data
            try:
                file_info = os.lstat(self.global_settings_plist)
            except OSError:
                return None
            if not stat.S_ISREG(file_info.st_mode) or file_info.st_uid not in self._trusted_uids():
                logging.error("Security Error: Settings file is owned by an untrusted user.")
                return None

            if not self._file_is_accessible():
                self._warn_inaccessible_once()
                return None

            try:
                with Path(self.global_settings_plist).open("rb") as f:
                    plist = plistlib.load(f)
                if property_name in plist:
                    return plist[property_name]
            except Exception as e:
                logging.error("Error: Unable to read global settings file")
                logging.error(e)
                return None
        return None


    def delete_property(self, property_name: str) -> bool:
        """
        Deletes a property from the global settings file

        Returns whether the settings file is known to no longer hold the property.
        Callers that need the removal to stick (ie. a choice made in the GUI) can act
        on a False instead of assuming it was stored - a failure here is silent
        otherwise, and the setting simply reappears on the next read.
        """
        return self._delete_matching(lambda name: name == property_name)


    def reset_user_settings(self, property_names: tuple) -> bool:
        """
        Deletes the given properties and every stored "GUI:*" setting in one write

        Everything else stays: the file also holds state that is no user setting
        (ie. the installed update channel, or which OpenCore update was installed).

        Returns whether the settings file is known to no longer hold them, same as
        delete_property().
        """
        return self._delete_matching(lambda name: name.startswith("GUI:") or name in property_names)


    def _delete_matching(self, matches: Callable[[str], bool]) -> bool:
        """
        Deletes every property whose name 'matches' accepts, see delete_property()
        """
        if not Path(self.global_settings_plist).exists():
            # Nothing to delete from, and _generate_settings_file() already reported
            # why the file could not be created
            return False

        # Security: Verify ownership
        try:
            file_info = os.lstat(self.global_settings_plist)
        except OSError:
            return False
        if not stat.S_ISREG(file_info.st_mode) or file_info.st_uid not in self._trusted_uids():
            logging.error("Security Error: Settings file is owned by an untrusted user.")
            return False

        if not self._file_is_accessible():
            self._warn_inaccessible_once()
            return False

        try:
            with Path(self.global_settings_plist).open("rb") as f:
                plist = plistlib.load(f)
            names = [name for name in plist if matches(name)]
            if not names:
                return True
            for name in names:
                del plist[name]
            with Path(self.global_settings_plist).open("wb") as f:
                plistlib.dump(plist, f)
            self._finalize_permissions()
            return True
        except Exception as e:
            logging.error("Error: Unable to modify global settings file")
            logging.error(e)
            return False


    def write_property(self, property_name: str, property_value) -> bool:
        """
        Writes a property to the global environment settings

        Returns whether the value actually reached the settings file. Every failure
        path here is recoverable-looking to the caller but not to the user: the write
        is dropped, the next read returns the old value, and whatever they just chose
        in the GUI quietly reverts. Callers that surface a result to the user should
        check this rather than assume the write succeeded.
        """
        # Security: Destroy symlinks
        if Path(self.global_settings_plist).is_symlink():
            logging.warning("Security Alert: Symlink detected. Unlinking.")
            Path(self.global_settings_plist).unlink()

        if not Path(self.global_settings_plist).exists():
            # _generate_settings_file() runs in __init__ and already logged why it
            # could not create the file
            logging.error("Failed to write to global settings file: file is missing")
            return False

        # Security: Verify ownership
        try:
            file_info = os.lstat(self.global_settings_plist)
        except OSError:
            return False
        if not stat.S_ISREG(file_info.st_mode) or file_info.st_uid not in self._trusted_uids():
            logging.error("Security Error: Settings file is owned by an untrusted user.")
            return False

        if not self._file_is_accessible():
            self._warn_inaccessible_once()
            return False

        try:
            with Path(self.global_settings_plist).open("rb") as f:
                plist = plistlib.load(f)
            plist[property_name] = property_value

            with Path(self.global_settings_plist).open("wb") as f:
                plistlib.dump(plist, f)
            self._finalize_permissions()
            return True
        except Exception as e:
            logging.error("Failed to write to global settings file")
            logging.error(e)
            return False


    def _generate_settings_file(self) -> None:
        """
        Initializes the settings file and handles ownership/permission conflicts
        """
        path = Path(self.global_settings_plist)

        # 1. Clear Symlinks
        if path.is_symlink():
            path.unlink()

        # 2. Ownership/Permission Conflict Resolution (Self-Healing)
        if path.exists():
            file_info = os.lstat(self.global_settings_plist)
            owner_untrusted = (not stat.S_ISREG(file_info.st_mode)) or (file_info.st_uid not in self._trusted_uids())

            # A "trusted" owner (root, or ourselves) doesn't guarantee this
            # process can actually open the file - eg. a root-owned 0600
            # file left behind by a prior elevated run. Treat that the
            # same way as an untrusted owner: attempt to self-heal.
            if owner_untrusted or not self._file_is_accessible():
                # Only log the first time we hit this in the process - a fresh
                # instance of this class is created on every read/write call,
                # so without this guard every single property access would
                # print its own copy of the same warning.
                if not GlobalEnviromentSettings._warned_inaccessible:
                    if owner_untrusted:
                        logging.warning("Untrusted settings file detected. Attempting to remove...")
                    else:
                        logging.warning("Settings file is inaccessible to the current user (likely owned by root from a prior elevated run). Attempting to remove...")
                try:
                    # Attempt to remove the file if we have directory write access.
                    # Retried on every call (cheap) so we self-heal immediately if
                    # the underlying permissions get fixed while the app is running.
                    path.unlink()
                except PermissionError:
                    # If we fail, tell the user to use sudo. /Users/Shared has
                    # the sticky bit set, so only the file's owner or root can
                    # remove it, regardless of directory write permissions.
                    self._warn_inaccessible_once()
                    return

        # 3. Create file if missing, starting from a legacy install's settings.
        # Before login (root daemon with no known user UID), avoid creating a
        # root-owned 0600 stub in sticky /Users/Shared that would lock out the
        # GUI user on their next login.
        if not path.exists():
            if os.geteuid() == 0 and self._owning_uid() == 0:
                return
            try:
                Path(self.global_settings_folder).mkdir(parents=True, exist_ok=True)
                with path.open("wb") as f:
                    plistlib.dump(self._legacy_settings() or {"Developed by Dortania": True}, f)
                self._finalize_permissions()
            except (PermissionError, OSError) as e:
                logging.info(f"Unable to initialize global settings file: {e}")


    def _legacy_settings(self) -> dict:
        """
        Settings of a legacy install (LEGACY_DEFAULTS_PATH, LEGACY_SETTINGS_PLIST_PATH)

        Only read, never changed or removed: both files also belong to Dortania's app.
        The newer settings file wins over the older preferences.
        """
        settings = {}
        for legacy_path in (Path(LEGACY_DEFAULTS_PATH).expanduser(), Path(LEGACY_SETTINGS_PLIST_PATH)):
            settings.update(self._read_legacy_plist(legacy_path))
        for key in LEGACY_MIGRATION_SKIP_KEYS:
            if key in settings:
                logging.info(f"Skipping legacy setting during migration: {key}")
                settings.pop(key, None)
        return settings


    def _read_legacy_plist(self, legacy_path: Path) -> dict:
        """
        Contents of a legacy install's plist, or an empty dict

        Same checks as for our own file: no symlinks, and only a file owned by
        root or the GUI user is trusted.
        """
        try:
            if legacy_path.is_symlink() or not legacy_path.is_file():
                return {}
            if legacy_path.stat().st_uid not in self._trusted_uids():
                logging.warning(f"Not migrating settings from {legacy_path}: owned by an untrusted user")
                return {}
            with legacy_path.open("rb") as f:
                settings = plistlib.load(f)
        except Exception as e:
            logging.info(f"Unable to read legacy settings file {legacy_path}: {e}")
            return {}
        if not isinstance(settings, dict):
            return {}
        logging.info(f"Migrating settings from {legacy_path} to {self.global_settings_plist}")
        return settings


def migrate_legacy_developer_marker() -> None:
    """
    Takes over Developer Mode from a legacy install, once

    Legacy installs used Dortania's marker file, so toggling the mode also toggled
    it in Dortania's app. Theirs is left in place, as we can't tell who created it.
    """
    # A root process has another home folder, and would mark the user's as done
    if os.geteuid() == 0 or GlobalEnviromentSettings().read_property(DEVELOPER_MARKER_MIGRATED_KEY) is True:
        return
    # Stored first: if it can't be, the mode would come back on every launch
    if GlobalEnviromentSettings().write_property(DEVELOPER_MARKER_MIGRATED_KEY, True) is not True:
        return
    if not Path(LEGACY_DEVELOPER_MARKER_PATH).expanduser().exists():
        return
    try:
        developer_marker().touch(exist_ok=True)
        logging.info(f"Migrated Developer Mode from {LEGACY_DEVELOPER_MARKER_PATH} to {DEVELOPER_MARKER_PATH}")
    except OSError as e:
        logging.error(f"Unable to migrate Developer Mode marker file: {e}")
