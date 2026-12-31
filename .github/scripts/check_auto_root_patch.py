#!/usr/bin/env python3
"""
check_auto_root_patch.py: find bugs that keep root patches from updating
automatically after BridgePatcher was updated.

The automatic update (bridgepatcher/sys_patch/auto_patcher/) spans two logins, a
root boot daemon and two restarts, and most of its failures are silent: the old
root patches simply stay, or the Mac ends up without any. This script runs the
real code of all those steps on a simulated Mac, through the real command line
arguments and the real launch service plists. Only macOS itself is simulated:
the commands (diskutil, launchctl, osascript, ...), the snapshots, the network,
the clock and the KDK / MetallibSupportPkg downloads. Writing to the mounted
system volume is covered by check_root_patching.py and only recorded here.

  wiring            the auto-patch LaunchAgent runs the installed app at login with
                    an argument the app knows, root patching installs it, the PKG
                    of an update doesn't remove it or the state of an update in
                    progress, an in-app update starts the auto patcher, and the
                    setting is on unless it was turned off
  outdated          root patches of an older build / PatcherSupportPkg / commit
                    (also of installs from before the rename) are recognized as
                    outdated, those of this build or a newer one aren't
  update            every sample Mac that needs root patches, on every macOS with
                    sealed volumes: login -> boot daemon -> login ends with this
                    build's root patches and nothing left behind, also for the
                    next update, and with no KDK for exactly this macOS build
  not-blocked       leftovers that must not stop an update: state files and
                    daemons of an earlier one, old notices, the Update.plist of a
                    macOS update that is already installed
  retry             something temporary (offline, full disk, failed download, ...)
                    only delays the update until a later login
  boot-failure      patching fails or the Mac loses power in the boot daemon: no
                    restart loop, the user is told, the next update works again
  later             "Later" keeps the update, asks again, and the restart deadline
                    finishes it
  opencore          the update works together with an outdated OpenCore, also when
                    installing OpenCore fails at first
  macos-update      root patches are installed again after a macOS update (only on
                    trees that have this feature)

Usage:
  check_auto_root_patch.py --root DIR [--baseline DIR] --json OUT [--summary OUT.md]

Options and exit codes are those of check_root_patching.py, whose simulator and
command line this script shares. No command is ever executed for real, and
nothing outside a temporary directory is written.

It can't show that an update works on a real Mac: launchd, APFS snapshots, the
privileged helper and macOS itself are simulated.
"""

import json
import os
import re
import sys
import tempfile
from pathlib import Path

import check_root_patching as shared

CASES = [
    "wiring",
    "outdated",
    "update",
    "not-blocked",
    "retry",
    "boot-failure",
    "later",
    "opencore",
    "macos-update",
]

# XNU major -> macOS version. Sealed system volumes start with Big Sur.
OSES = {20: "11.7.10", 21: "12.7.6", 22: "13.7.8", 23: "14.8.3", 24: "15.7.3", 25: "26.7.5"}
VENTURA = 22

# Scenarios that don't depend on the hardware run on these (example_data class, name, XNU major)
MAIN_HOST = ("MacBookPro", "MacBookPro111_Stock", 25)

GIB = 1024 ** 3


class PowerLoss(BaseException):
    """The simulated Mac was switched off"""


class ScenarioProblem(Exception):
    """The automatic update did something it must not do, or didn't do what it must"""


class Simulator(shared.CommandSimulator):
    """
    check_root_patching.py's command simulator, plus the commands that ask or change
    the state of the simulated Mac
    """

    def __init__(self, mac):
        super().__init__(mac.dir)
        self.mac = mac

    def handle(self, argv, *args, **kwargs):
        result = super().handle(argv, *args, **kwargs)
        # Callers index into stderr / stdout of the real thing
        result.args = argv
        return result

    def _apply(self, argv):
        import plistlib

        mac, tool, rest = self.mac, os.path.basename(argv[0]), argv[1:]
        if tool == "osascript" or "/usr/bin/osascript" in rest:
            return self._osascript(argv[-1])
        if tool == "diskutil":
            if rest[:2] == ["apfs", "list"]:
                return f"Snapshot Sealed:           {'No' if mac.booted else 'Yes'}\n".encode()
            if rest[:1] == ["info"]:
                if rest[-1] == "/":
                    return plistlib.dumps({"Sealed": "Broken" if mac.booted else "Yes", "APFSSnapshot": True,
                                           "DeviceIdentifier": "disk1s1s1", "ParentWholeDisk": "disk1",
                                           "APFSPhysicalStores": [{"APFSPhysicalStore": "disk0s2"}]})
                return plistlib.dumps({"MountPoint": str(mac.esp), "Ejectable": False,
                                       "APFSPhysicalStores": [{"APFSPhysicalStore": "disk0s2"}]})
        if tool == "sysctl":
            return f"{{ sec = {int(mac.boot_time.timestamp())}, usec = 0 }}\n".encode()
        if tool == "fdesetup":
            return b"FileVault is On.\n" if mac.filevault else b"FileVault is Off.\n"
        if tool == "shutdown":
            mac.restart_requested = True
        if tool == "launchctl" and rest[:1] == ["bootstrap"]:
            mac.loaded.add(Path(rest[-1]).stem)
        if tool == "launchctl" and rest[:1] == ["bootout"]:
            mac.loaded.discard(rest[-1].rsplit("/", 1)[-1])
        if tool == "chown" and rest[0].split(":")[0] == "root":
            mac.root_owned.update(self._inodes(rest[1:]))
        if tool == "chmod":
            for path in rest[1:]:
                if self._inside(path):
                    os.chmod(path, int(rest[0], 8))
        if tool == "rm":
            # The next file can get the same inode
            mac.root_owned -= self._inodes(rest)
        if tool == "touch":
            for path in rest:
                if self._inside(path):
                    Path(path).touch()
        return super()._apply(argv)

    def _inodes(self, paths):
        return {os.lstat(p).st_ino for p in paths if self._inside(p) and os.path.lexists(p)}

    def _osascript(self, script):
        mac = self.mac
        if "aevtrrst" in script:
            mac.restart_requested = True
            return b""
        mac.dialogs.append(script)
        # Every other question (open the root patcher, install OpenCore, ...) is a
        # fallback to doing it by hand: declined, so it can't hide a failure
        if 'cancel button "' not in script and "buttons" in script:
            return b""
        if "Restart Now" in script and mac.restart_when_asked:
            return b""
        raise RuntimeError("execution error: User canceled. (-128)")


class SimulatedMac:
    """
    A Mac with a system volume (Apple's sealed snapshot or a patched one), an EFI
    partition, settings and a clock

    'booted' and 'next' are root patch manifests as sys_patch_helpers.py writes them,
    or None for Apple's sealed snapshot.
    """

    def __init__(self, computer, xnu):
        from datetime import datetime

        self.dir = Path(tempfile.mkdtemp(prefix="bridgepatcher-auto-root-patch-")).resolve()
        self.computer, self.xnu = computer, xnu
        self.os_version, self.os_build = OSES[xnu], f"{xnu}X500"
        self.now = datetime.now()
        self.boot_time = self.now

        self.booted = self.next = None
        self.legacy_manifest = False
        self.settings = {}
        self.root_owned, self.foreign, self.loaded = set(), set(), set()
        self.euid = 501

        self.online = True
        self.filevault = False
        self.free_space = 100 * GIB
        self.restart_when_asked = True
        self.fail = set()             # names of steps that fail
        self.catalog = [(self.os_version, self.os_build)]   # KDKs / metallibs that can be downloaded

        self.app_version = None       # set by install_app()
        self.opencore = self.esp_opencore = None
        self.anchor = self.esp_anchor = True   # OpenCore with CoreTrustAnchor booted / on the EFI partition

        self.restart_requested = False
        self.dialogs, self.log, self.root_patcher_runs = [], [], 0
        self.agents = {}
        self.sim = Simulator(self)

        for name in ("state", "daemons", "app", "esp/EFI/OC", "KDKs", "metallibs", "update", "payloads/Kexts",
                     "manifest", "build", "tmp"):
            (self.dir / name).mkdir(parents=True)
        self.esp = self.dir / "esp"
        self.binary = self.dir / "app/BridgePatcher.app/Contents/MacOS/BridgePatcher"
        self.binary.parent.mkdir(parents=True)
        self.binary.touch()
        # As a new Mac: created as root on first use
        (self.dir / "state").rmdir()

    @property
    def state_files(self):
        return [p for p in ((self.dir / "state/auto-root-patch-update.plist"), *sorted((self.dir / "daemons").iterdir())) if p.exists()]

    def update_plist(self, version, build):
        import plistlib
        (self.dir / "update/Update.plist").write_bytes(plistlib.dumps(
            {"update-asset-attributes": {"Build": build, "OSVersion": version}}))


class Harness:
    """
    Connects the tree's real modules to the current SimulatedMac ('self.mac')
    """

    def __init__(self):
        import logging

        self.mac = None
        self._connect()

        harness = self

        class Recorder(logging.Handler):
            def emit(self, record):
                if harness.mac is not None:
                    harness.mac.log.append(record.getMessage())

        root = logging.getLogger()
        root.handlers[:] = [Recorder()]
        root.setLevel(logging.INFO)

    # ------------------------------------------------------------------
    # Connecting the real code to the simulator
    # ------------------------------------------------------------------

    def _connect(self):
        import copy
        import datetime as datetime_module
        import importlib
        import plistlib
        import subprocess
        import threading
        import time
        from types import SimpleNamespace

        import py_sip_xnu
        import requests

        # Real classes where the app subclasses them, so its methods stay callable
        import wx
        for name in ("Frame", "Dialog", "App", "Panel"):
            setattr(wx, name, type(name, (), {}))

        load = lambda name: importlib.import_module(f"bridgepatcher.{name}")
        self.constants_module = load("constants")
        self.example_data = load("datasets.example_data")
        self.smbios = load("datasets.smbios_data").smbios_dictionary
        sip_data = load("datasets.sip_data")
        utilities = self.utilities = load("support.utilities")
        wrapper = load("support.subprocess_wrapper")
        settings = load("support.global_settings")
        lock = load("support.system_lock")
        kdk, metallib = load("support.kdk_handler"), load("support.metallib_handler")
        updates, notifications = load("support.updates"), load("support.notifications")
        network, payloads, mdm = load("support.network_handler"), load("support.reroute_payloads"), load("support.mdm")
        efi_install, efi_build = load("support.install"), load("efi_builder.build")
        gui_support, gui_entry = load("wx_gui.gui_support"), load("wx_gui.gui_entry")
        self.detect = load("sys_patch.patchsets.detect")
        sys_patch = self.sys_patch = load("sys_patch.sys_patch")
        self.helpers = load("sys_patch.sys_patch_helpers")
        update = self.auto_update = load("sys_patch.auto_patcher.auto_update")
        services = self.services = load("sys_patch.auto_patcher.install")
        self.arguments = load("support.arguments")
        self.kdk, self.metallib = kdk, metallib

        harness = self
        done = lambda *a, **k: None

        # --- Commands and processes ---
        run = lambda *a, **k: harness.mac.sim.handle(*a, **k)
        subprocess.run = wrapper.run = wrapper.run_as_root = wrapper.run_as_root_without_prompt = run

        def no_process(argv, *a, **k):
            raise OSError(f"simulator: starting {argv!r} isn't supported")
        subprocess.Popen = no_process
        time.sleep = done
        os.geteuid = lambda: harness.mac.euid
        load("volume.copy").can_copy_on_write = lambda *a, **k: False

        # --- Clock ---
        class Clock(datetime_module.datetime):
            @classmethod
            def now(cls, tz=None):
                now = harness.mac.now
                return cls(now.year, now.month, now.day, now.hour, now.minute, now.second)
        update.datetime = Clock

        # --- System volume, macOS and security settings ---
        class Redirected(type(Path())):
            """'/System/Volumes/Update' is a directory of the simulated Mac"""
            def __init__(self, *parts):
                path = os.path.join(*map(str, parts)) if parts else "."
                super().__init__(redirect(path))

        def redirect(path):
            prefix = "/System/Volumes/Update"
            return str(harness.mac.dir / "update") + path[len(prefix):] if harness.mac and path.startswith(prefix) else path

        utilities.Path = Redirected
        utilities.open = lambda file, *a, **k: open(redirect(str(file)), *a, **k)  # noqa: SIM115 - the caller closes it

        def manifest_path(root_path=""):
            mac = harness.mac
            if mac.booted is None:
                return None
            path = mac.dir / "manifest/booted.plist"
            path.write_bytes(mac.booted)
            return path
        utilities.root_patch_manifest_path = manifest_path
        utilities.check_if_root_is_apfs_snapshot = lambda *a, **k: True
        utilities.get_free_space = lambda *a, **k: harness.mac.free_space
        utilities.get_nvram = done
        utilities.check_secure_boot_level = lambda *a, **k: False
        utilities.disable_sleep_while_running = utilities.enable_sleep_after_running = done
        utilities.check_coretrust_anchor_loaded = lambda *a, **k: harness.mac.anchor
        utilities.check_kext_loaded = lambda name, *a, **k: (
            harness.constants_module.Constants().coretrust_anchor_compatibility_version
            if name.endswith("CoreTrustAnchor") and harness.mac.anchor else None)

        class Sip:
            def get_sip_status(self):
                csr = sip_data.system_integrity_protection.csr_values
                for key in csr:               # csr_decode() caches set bits in this global
                    csr[key] = False
                return SimpleNamespace(value=0xFFF)
        py_sip_xnu.SipXnu = Sip

        class Amfi:
            """AMFI is on, as in every default build: only the trust anchor kext makes patching possible"""
            def check_config(self, level):
                return level == update.amfi_detect.AmfiConfigDetectLevel.NO_CHECK
        update.amfi_detect.AmfiConfigurationDetection = Amfi

        # --- Settings and root-only files ---
        class Settings:
            def read_property(self, key):
                return copy.deepcopy(harness.mac.settings.get(key))

            def write_property(self, key, value):
                plistlib.dumps({key: value})  # refuses what the real settings file can't hold
                harness.mac.settings[key] = value
                return True

            def delete_property(self, key):
                return harness.mac.settings.pop(key, None) is not None
        settings.GlobalEnviromentSettings = Settings

        def root_only(path):
            mac, path = harness.mac, Path(path)
            if path.is_symlink() or not path.exists():
                return False
            info = path.lstat()
            # The boot daemon's own files are root's as well, but not those it found
            owned = info.st_ino in mac.root_owned or (mac.euid == 0 and info.st_ino not in mac.foreign)
            return owned and not info.st_mode & 0o022
        lock.path_is_root_only = root_only

        # --- Network and downloads ---
        network.NetworkUtilities.verify_network_connection = lambda self, *a, **k: harness.mac.online

        def get(self, url, *a, **k):
            mac = harness.mac
            if not mac.online or url not in (kdk.KDK_API_LINK, *metallib.METALLIB_API_LINKS):
                raise requests.exceptions.ConnectionError("simulator: offline")
            prefix = metallib._ALLOWED_METALLIB_URL_PREFIXES[0]
            entries = [{"version": version, "build": build, "url": f"{prefix}{version}-{build}.pkg", "fileSize": 1,
                        "date": "2026-01-01"} for version, build in mac.catalog]
            return SimpleNamespace(status_code=200, json=lambda: entries)
        network.NetworkUtilities.get = get

        class Download:
            def __init__(self, url, path, *a, **k):
                self.download_complete, self.error_msg = False, ""

            def download(self, *a, **k):
                self.download_complete = harness.mac.online and "download" not in harness.mac.fail
        network.DownloadObject = Download

        def install_kdk(self, *a, **k):
            mac = harness.mac
            version, build = mac.catalog[0]
            folder = mac.dir / f"KDKs/KDK_{version}_{build}.kdk/System/Library/CoreServices"
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "SystemVersion.plist").write_bytes(plistlib.dumps({"ProductBuildVersion": build}))
            return True
        kdk.KernelDebugKitObject.validate_kdk_checksum = lambda self, *a, **k: True
        kdk.KernelDebugKitUtilities.install_kdk_dmg = install_kdk

        def install_metallib(self, *a, **k):
            version, build = harness.mac.catalog[0]
            (harness.mac.dir / f"metallibs/{version}-{build}").mkdir(exist_ok=True)
            return True
        metallib.MetalLibraryObject.install_metallib = install_metallib

        class NoAppUpdate:
            """No newer BridgePatcher: this is about what happens after it was updated"""
            unsupported_version, last_error = None, ""

            def __init__(self, *a, **k):
                pass

            def check_binary_updates(self):
                return None

            def check_if_newer(self, version):
                return False
        updates.CheckBinaryUpdates = NoAppUpdate
        notifications.post = done

        # --- Root patcher: the real checks, without touching a system volume ---
        payloads.ensure_payloads_mounted = lambda c: SimpleNamespace(is_alive=lambda: False, join=done)
        sys_patch.PatcherSupportPkgMount = lambda c: SimpleNamespace(mount=lambda: True)

        class RootPatcher(sys_patch.PatchSysVolume):
            def _mount_root_vol(self):
                return "mount" not in harness.mac.fail

            def _unmount_root_vol(self, *a, **k):
                return True

            def _run_sanity_checks(self):
                return True

            def _patch_root_vol(self):
                mac = harness.mac
                mac.root_patcher_runs += 1
                if "power" in mac.fail:
                    raise PowerLoss()
                if "patch-exit" in mac.fail:
                    sys.exit(3)
                if "patch" in mac.fail:
                    raise RuntimeError("simulated root patching failure")
                mac.next = harness.manifest(self.constants, self.patch_set_dictionary)
                self.constants.root_patcher_succeeded = True

            def _unpatch_root_vol(self):
                if "revert-exit" in harness.mac.fail:
                    sys.exit(3)
                if "revert" not in harness.mac.fail:
                    harness.mac.next = None
                    self.constants.root_patcher_succeeded = True
        sys_patch.PatchSysVolume = RootPatcher

        # --- OpenCore ---
        class Builder:
            def __init__(self, model, c):
                (Path(c.opencore_release_folder) / "EFI/OC").mkdir(parents=True, exist_ok=True)
        efi_build.BuildOpenCore = Builder

        def install_opencore(self, *a, **k):
            if "opencore" in harness.mac.fail:
                return False
            harness.write_esp(self.constants.patcher_version, anchor=True)
            return True
        efi_install.tui_disk_installation.install_opencore = install_opencore
        mdm.enforce_serial_policy = lambda *a, **k: False
        mdm.log_build_warning = done
        gui_support.CheckProperties = lambda c: SimpleNamespace(host_can_build=lambda: True)
        update.AutomaticUpdates._unmount_when_idle = done
        gui_entry.EntryPoint = lambda c: SimpleNamespace(start=done)

        # Not started in the background: nothing may outlive its scenario
        self.threads = threading

        install_real = services.InstallAutomaticPatchingServices._install_service

        def install_service(self, destination, content):
            if not str(destination).startswith(str(harness.mac.dir)):
                harness.mac.agents[str(destination)] = content   # /Library/Launch*: only recorded
                return
            if "stage" in harness.mac.fail:
                raise RuntimeError("simulated failure to install a file as root")
            install_real(self, destination, content)
        services.InstallAutomaticPatchingServices._install_service = install_service

    # ------------------------------------------------------------------
    # The simulated Mac
    # ------------------------------------------------------------------

    def new_mac(self, host=MAIN_HOST, catalog=None):
        import copy
        import shutil

        family, name, xnu = host
        if self.mac is not None:
            shutil.rmtree(self.mac.dir, ignore_errors=True)
        tempfile.tempdir = None
        mac = SimulatedMac(copy.deepcopy(getattr(getattr(self.example_data, family), name)), xnu)
        # Files staged for a copy as root have to be in the simulator's reach
        tempfile.tempdir = str(mac.dir / "tmp")
        if catalog:
            mac.catalog = catalog
        self.mac = mac

        update = self.auto_update
        directory = str(mac.dir / "state")
        update.STATE_DIRECTORY = self._lock().STATE_DIRECTORY = directory
        update.STATE_FILE = f"{directory}/auto-root-patch-update.plist"
        self._lock().LOCK_FILE = f"{directory}/system-change.lock"
        update.DAEMON_PATH = f"{mac.dir}/daemons/{update.DAEMON_LABEL}.plist"
        update.DEADLINE_PATH = f"{mac.dir}/daemons/{update.DEADLINE_LABEL}.plist"
        self.kdk.KDK_INSTALL_PATH = str(mac.dir / "KDKs")
        for name in ("METALLIB_INSTALL_PATH", "METALLIB_INSTALL_PATH_LEGACY", "METALLIB_INSTALL_PATH_HACKDOC"):
            setattr(self.metallib, name, str(mac.dir / ("metallibs" if name == "METALLIB_INSTALL_PATH" else "none")))
        self.services.InstallAutomaticPatchingServices._PATCHER_INSTALL_DIRECTORY = str(mac.dir / "app")
        sys.executable = str(mac.binary)

        self.install_app(self.versions()[1])
        self.write_esp(mac.app_version, anchor=True)
        mac.opencore = mac.app_version
        return mac

    def _lock(self):
        return self.auto_update.system_lock

    def versions(self):
        """(an older build, this build, a newer one)"""
        this = self.constants_module.Constants().patcher_version
        head, _, last = this.rpartition(".")
        if not last.isdigit() or int(last) < 1:
            raise RuntimeError(f"can't derive an older version from {this!r}")
        return f"{head}.{max(int(last) - 1000, 0)}", this, f"{head}.{int(last) + 1000}"

    def install_app(self, version):
        """What the PKG does as far as this is concerned: replace the app"""
        self.mac.app_version = version

    def write_esp(self, version, anchor):
        import plistlib
        mac = self.mac
        mac.esp_opencore, mac.esp_anchor = version, anchor
        kexts = ["CoreTrustAnchor.kext", "PatchCraftAnchor.kext"] if anchor else []
        (mac.esp / "EFI/OC/config.plist").write_bytes(plistlib.dumps({
            "#Revision": {"Build-Version": f"{version} - simulated"},
            "Kernel": {"Add": [{"BundlePath": kext, "Enabled": True} for kext in kexts]},
        }))

    def constants(self, version=None):
        """The constants of a freshly started, compiled app"""
        mac = self.mac
        # Every process reads the catalogs again
        self.kdk.KDK_ASSET_LIST = self.metallib.METALLIB_ASSET_LIST = None
        c = self.constants_module.Constants()
        c.patcher_version = version or mac.app_version
        c.commit_info = ("main", "simulated", f"https://github.com/bridgepatcher/BridgePatcher/commit/{c.patcher_version}")
        c.wxpython_variant, c.launcher_script, c.gui_mode = True, None, False
        c.computer = mac.computer
        c.computer.booted_patcher_version = mac.opencore
        c.booted_oc_disk = "disk0s1"
        c.detected_os, c.detected_os_minor = mac.xnu, 6
        c.detected_os_build, c.detected_os_version = mac.os_build, mac.os_version
        c.current_path, c.payload_path = mac.dir / "build", mac.dir / "payloads"
        c.original_path = mac.dir / "app"
        return c

    def manifest(self, c, patches):
        """A root patch manifest as this tree writes it"""
        name = self.constants_module.ROOT_PATCH_MANIFEST_NAME
        if self.helpers.SysPatchHelpers(c).generate_patchset_plist(patches, name, None, None) is not True:
            raise RuntimeError("generate_patchset_plist() failed")
        return (Path(c.payload_path) / name).read_bytes()

    def patches(self):
        """The root patches of this Mac on Apple's sealed snapshot, {} if it can't be patched"""
        booted, self.mac.booted = self.mac.booted, None
        try:
            detection = self.detect.HardwarePatchsetDetection(self.constants())
            blockers = [k for k, v in detection.device_properties.items() if k.startswith("Validation:") and v is True
                        and k != self.detect.HardwarePatchsetValidation.PATCHING_NOT_POSSIBLE
                        and k != self.detect.HardwarePatchsetValidation.MISSING_NETWORK_CONNECTION]
            return {} if blockers else detection.patches
        finally:
            self.mac.booted = booted

    def root_patch(self, version):
        """Boot this Mac with the root patches of 'version' (installed by hand)"""
        self.mac.booted = self.mac.next = self.manifest(self.constants(version), self.patches())

    def installed_version(self, manifest):
        import plistlib
        if manifest is None:
            return None
        return str(self.utilities.manifest_patcher_version(plistlib.loads(manifest))).removeprefix("v")

    def start_app(self, *arguments):
        """Run the app's real command line handling"""
        previous, sys.argv = sys.argv, [str(self.mac.binary), *arguments]
        try:
            self.arguments.arguments(self.constants())
        except SystemExit as e:
            if e.code not in (None, 0):
                raise ScenarioProblem(f"BridgePatcher exits with code {e.code} when it's started with {' '.join(arguments)}") from e
        finally:
            sys.argv = previous

    def login(self):
        """A user logs in, the LaunchAgent starts the auto patcher"""
        from datetime import timedelta
        self.mac.now += timedelta(minutes=2)
        self.mac.euid = 501
        self.mac.dialogs, self.mac.log = [], []
        self.mac.restart_requested = False
        self.start_app("--auto_patch")

    def restart(self, login=True):
        """
        Restart until nothing asks for another one, running the boot daemon like
        launchd does (root, before login, offline)
        """
        from datetime import timedelta
        mac = self.mac
        for boot in range(5):
            mac.now += timedelta(minutes=2)
            mac.boot_time = mac.now
            mac.booted = mac.next
            mac.legacy_manifest = False
            mac.opencore, mac.anchor = mac.esp_opencore, mac.esp_anchor
            mac.loaded = set()
            mac.restart_requested = False
            mac.log = [] if boot == 0 else mac.log
            self._run_boot_daemons()
            if not mac.restart_requested:
                break
        else:
            raise ScenarioProblem("The Mac restarts over and over: the boot daemon asks for a restart at every boot")
        if login:
            self.login()

    def _run_boot_daemons(self):
        import plistlib
        mac = self.mac
        online, mac.online, mac.euid = mac.online, False, 0
        try:
            for path in sorted((mac.dir / "daemons").iterdir()):
                if not self._lock().path_is_root_only(path):
                    raise ScenarioProblem(f"{path.name} isn't owned by root or is writable by others, launchd refuses to load it")
                service = plistlib.loads(path.read_bytes())
                if service.get("Label") != path.stem:
                    raise ScenarioProblem(f"{path.name} has the label {service.get('Label')!r}")
                arguments = service.get("ProgramArguments") or [""]
                if not Path(arguments[0]).is_file():
                    raise ScenarioProblem(f"{path.name} starts {arguments[0]!r}, which doesn't exist")
                if service.get("RunAtLoad") is not True or service.get("Disabled"):
                    continue
                state = Path(self.auto_update.STATE_FILE)
                mac.foreign = {p.lstat().st_ino for p in (state.parent, state) if p.exists()} - mac.root_owned
                saved = {}
                patch = self.sys_patch.PatchSysVolume._patch_root_vol

                def patch_and_save(patcher, saved=saved, patch=patch):
                    # What is on the disk when the power goes
                    saved.update({p: p.read_bytes() for p in mac.state_files})
                    return patch(patcher)
                self.sys_patch.PatchSysVolume._patch_root_vol = patch_and_save
                try:
                    self.start_app(*arguments[1:])
                except PowerLoss:
                    pass
                finally:
                    self.sys_patch.PatchSysVolume._patch_root_vol = patch
                if "power" in mac.fail and saved:
                    mac.fail.discard("power")
                    for p in mac.state_files:
                        p.unlink()
                    for p, content in saved.items():
                        p.write_bytes(content)
                    mac.next, mac.restart_requested = None, True
                mac.root_owned |= {p.lstat().st_ino for p in mac.state_files if p.lstat().st_ino not in mac.foreign}
        finally:
            mac.online, mac.euid = online, 501

    # ------------------------------------------------------------------
    # Expectations
    # ------------------------------------------------------------------

    def why(self):
        """The updater's own explanation, for the report"""
        pattern = re.compile(r"not updating|not possible|failed|could not|couldn't|can't|error|waiting|turned off|refus|ignoring|"
                             r"is not|leaving", re.IGNORECASE)
        # Expected in every run, never the reason
        noise = ("unpatching is required", "from another build", "not needed", "waiting for a restart")
        lines = [line.strip("- ") for line in self.mac.log if pattern.search(line) and not any(n in line for n in noise)]
        lines = list(dict.fromkeys(" ".join(line.split())[:300] for line in lines if line.strip()))
        return f" Log: {' / '.join(lines[-3:])}" if lines else ""

    def prepared(self):
        """Whether the old root patches were reverted and the boot daemon is ready"""
        return self.mac.next is None and Path(self.auto_update.DAEMON_PATH).exists() and Path(self.auto_update.STATE_FILE).exists()

    def expect_prepared(self, when="at login"):
        if not self.prepared():
            raise ScenarioProblem(f"The root patches aren't updated {when}, the old ones stay installed.{self.why()}")

    def expect_updated(self, version=None):
        mac, version = self.mac, version or self.mac.app_version
        found = self.installed_version(mac.booted)
        if found != version:
            raise ScenarioProblem(
                f"After the update the Mac runs {'without root patches' if found is None else f'with the root patches of {found}'} "
                f"instead of those of {version}.{self.why()}")
        if mac.state_files:
            raise ScenarioProblem(f"The finished update leaves {', '.join(p.name for p in mac.state_files)} behind, which blocks the next one")

    def update_completely(self):
        self.login()
        self.expect_prepared()
        if not self.mac.restart_requested:
            raise ScenarioProblem(f"The update is prepared, but no restart is offered, so it isn't finished.{self.why()}")
        self.restart()
        self.expect_updated()


# ----------------------------------------------------------------------------
# Cases - each yields (subject, function), run() reports what they raise
# ----------------------------------------------------------------------------

def _outdated_mac(h, **kwargs):
    """BridgePatcher was just updated, the root patches are still the previous build's"""
    mac = h.new_mac(**kwargs)
    h.root_patch(h.versions()[0])
    return mac


def _case_wiring(h):
    import plistlib

    def agent():
        mac = h.new_mac()
        services = h.services.InstallAutomaticPatchingServices(h.constants())
        c = h.constants_module.Constants()
        installed = {}
        for name in ("_remove_legacy_launch_services", "_remove_legacy_app_bundle"):
            if hasattr(services, name):
                setattr(services, name, lambda: None)
        services._create_rsr_monitor_daemon = lambda: None
        services.constants.payload_path = c.payload_path      # the tree's real plists
        # The plists name the real install directory, which decides whether they're ours
        type(services)._PATCHER_INSTALL_DIRECTORY = h.constants_module.APP_INSTALL_DIRECTORY
        services._resolve_patcher_binary = lambda: str(mac.binary)
        services.install_auto_patcher_launch_agent()
        installed.update(mac.agents)
        found = {path: plistlib.loads(data) for path, data in installed.items() if path.startswith("/Library/LaunchAgents/")}
        found = {path: plist for path, plist in found.items() if "--auto_patch" in plist.get("ProgramArguments", [])}
        if not found:
            raise ScenarioProblem("Root patching installs no LaunchAgent that starts the auto patcher at login (--auto_patch)")
        for path, plist in found.items():
            if plist.get("Label") != Path(path).stem:
                raise ScenarioProblem(f"{path} has the label {plist.get('Label')!r}")
            if plist.get("RunAtLoad") is not True or plist.get("Disabled"):
                raise ScenarioProblem(f"{path} doesn't start the auto patcher at login (RunAtLoad)")
            if plist["ProgramArguments"][0] != str(mac.binary):
                raise ScenarioProblem(f"{path} starts {plist['ProgramArguments'][0]}, not the installed app")
        return found
    yield "auto-patch LaunchAgent", agent

    def package():
        from ci_tooling.build_modules import package_scripts
        label = [Path(path).name for path in agent()]
        state = "com.bridgepatcher.bridgepatcher/"
        scripts = package_scripts.GenerateScripts()
        for name in ("preinstall_pkg", "postinstall_pkg"):
            text = getattr(scripts, name)()
            called = text.split("function _main()", 1)[-1]
            if any(re.search(rf'^\s+"[^"]*{re.escape(file)}"$', text, re.MULTILINE) for file in label):
                raise ScenarioProblem(f"The PKG's {name.split('_')[0]} script removes {label[0]}: after an update by PKG, nothing "
                                      f"starts the auto patcher at login")
            if "_cleanLaunchService" in called:
                raise ScenarioProblem(f"The PKG's {name.split('_')[0]} script removes all launch services, the auto patcher and a "
                                      f"prepared root patch update included")
            if re.search(rf'^\s+"var/db/{re.escape(state.rstrip("/"))}"$', text, re.MULTILINE):
                raise ScenarioProblem(f"The PKG's {name.split('_')[0]} script removes the state of a prepared root patch update")
        expected = f"/{package_scripts.EXECUTABLE_PATH}"
        payload = plistlib.loads(Path(h.constants_module.Constants().auto_patch_launch_agent_path).read_bytes())
        if payload["ProgramArguments"][0] != expected:
            raise ScenarioProblem(f"The auto-patch LaunchAgent starts {payload['ProgramArguments'][0]}, but the PKG installs {expected}")
    yield "PKG scripts", package

    def in_app_update():
        import importlib
        import subprocess
        h.new_mac()
        menu = importlib.import_module("bridgepatcher.wx_gui.gui_main_menu")
        frame = menu.MainFrame.__new__(menu.MainFrame)
        frame.constants = h.constants()
        started = []
        real, subprocess.Popen = subprocess.Popen, lambda argv, *a, **k: started.append(list(argv))
        try:
            result = frame._start_automatic_updates()
        finally:
            subprocess.Popen = real
        if result is not True or not any("--auto_patch" in argv for argv in started):
            raise ScenarioProblem("After an in-app update, the main menu doesn't start the auto patcher (_start_automatic_updates())")
    yield "in-app update", in_app_update

    def payload_mount():
        import ast
        names = {h.auto_update.DAEMON_ARGUMENT, h.auto_update.DEADLINE_ARGUMENT, "--auto_patch"}
        tree = ast.parse(Path("bridgepatcher/application_entry.py").read_bytes())
        lists = [node.value for node in ast.walk(tree) if isinstance(node, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == "ignore_args" for t in node.targets)]
        if not lists:
            raise RuntimeError("ignore_args not found in application_entry.py")
        missing = names - set(ast.literal_eval(lists[0]))
        if missing:
            raise ScenarioProblem(f"application_entry.py doesn't list {', '.join(sorted(missing))} in ignore_args: started by launchd, "
                                  f"the app then looks for its payloads in the current directory (/)")
    yield "command line mode", payload_mount

    for value, expected in ((None, True), (True, True), (False, False)):
        def setting(value=value, expected=expected):
            mac = h.new_mac()
            if value is not None:
                mac.settings[h.auto_update.AUTO_ROOT_PATCH_UPDATES_KEY] = value
            if h.auto_update.auto_root_patch_updates_enabled() is not expected:
                raise ScenarioProblem(f"Automatic root patch updates count as {'off' if expected else 'on'} with the setting "
                                      f"{'missing' if value is None else value}")
        yield f"setting {'missing' if value is None else value}", setting


def _case_outdated(h):
    import plistlib

    def scenario(change, expected):
        mac = h.new_mac()
        h.root_patch(h.versions()[1])
        manifest = plistlib.loads(mac.booted)
        change(manifest)
        mac.booted = plistlib.dumps(manifest)
        found = h.auto_update.AutomaticUpdates(h.constants()).root_patches_outdated()
        if found is not expected:
            raise ScenarioProblem("They count as up to date, so they are never updated" if expected else
                                  "They count as outdated, so they would be reverted and installed again after every login")

    older, _, newer = h.versions()
    key = h.constants_module.ROOT_PATCH_MANIFEST_VERSION_KEY

    def legacy(manifest):
        manifest[h.constants_module.LEGACY_ROOT_PATCH_MANIFEST_VERSION_KEY] = f"v{older}"
        del manifest[key]

    for subject, change, expected in (
        ("root patches of an older build", lambda m: m.update({key: f"v{older}"}), True),
        ("root patches of an install from before the rename", legacy, True),
        ("root patches with another PatcherSupportPkg", lambda m: m.update({"PatcherSupportPkg": "v0.0.1"}), True),
        ("root patches with another PatcherSupportPkg source",
         lambda m: m.update({"PatcherSupportPkgSource": "https://example.com/"}), True),
        ("root patches of another commit", lambda m: m.update({"Commit URL": "https://example.com/commit"}), True),
        ("root patches of this build", lambda m: None, False),
        ("root patches of a newer build", lambda m: m.update({key: f"v{newer}"}), False),
    ):
        yield subject, lambda change=change, expected=expected: scenario(change, expected)


def _hosts(h):
    """Every sample Mac and macOS version it needs root patches on"""
    import inspect
    for family, cls in inspect.getmembers(h.example_data, inspect.isclass):
        if cls.__module__ != h.example_data.__name__ or family == "Hackintosh":
            continue
        for name, computer in vars(cls).items():
            if getattr(computer, "real_model", None) not in h.smbios:   # Apple silicon
                continue
            for xnu in OSES:
                host = (family, name, xnu)
                h.new_mac(host)
                if h.patches():
                    yield host


def _case_update(h):
    seen = 0
    for host in _hosts(h):
        seen += 1
        _, name, xnu = host
        subject = f"{name} on macOS {OSES[xnu].split('.')[0]}"

        def twice(host=host):
            _outdated_mac(h, host=host)
            h.update_completely()
            # An app update a while later: whatever the first one left behind must not block it
            h.install_app(h.versions()[2])
            h.update_completely()
        yield subject, twice

        if xnu < VENTURA:
            continue
        major, minor = OSES[xnu].split(".")[:2]
        for label, version in (("an older one of the same minor version", f"{major}.{minor}"),
                               ("one of the previous minor version", f"{major}.{int(minor) - 1}")):
            def closest(host=host, version=version, xnu=xnu):
                # The boot daemon has to find offline what the login picked online
                _outdated_mac(h, host=host, catalog=[(version, f"{xnu}X400")])
                h.update_completely()
            yield f"{subject}, newest KDK / MetallibSupportPkg is {label}", closest
    if not seen:
        raise RuntimeError("no sample Mac needs root patches, nothing was simulated")


def _within(h, logins, what):
    """Log in until the update is prepared, then finish it"""
    for _ in range(logins):
        h.login()
        if h.prepared():
            break
    h.expect_prepared(what)
    if not h.mac.restart_requested:
        h.login()
    if not h.mac.restart_requested:
        raise ScenarioProblem(f"The update is prepared, but no restart is offered, so it isn't finished.{h.why()}")
    h.restart()
    h.expect_updated()


def _case_not_blocked(h):
    import plistlib
    from datetime import timedelta

    update = h.auto_update
    older, this, _ = h.versions()

    def put(path, content):
        """A root-owned file an earlier update left behind"""
        mac = h.mac
        Path(path).parent.mkdir(exist_ok=True)
        Path(path).write_bytes(content)
        for p in (Path(path).parent, Path(path)):
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
            mac.root_owned.add(p.lstat().st_ino)

    def state(stage, version=older, **extra):
        before = (h.mac.now - timedelta(days=3)).isoformat(timespec="seconds")
        put(update.STATE_FILE, plistlib.dumps({
            "Format": update.STATE_FORMAT, "Stage": stage, "Target Version": version, "Created": before, "Finished": before,
            "PatcherSupportPkg": h.constants().patcher_support_pkg_version, "OS Build": h.mac.os_build, "Attempts": 1,
            "Patchsets": [], "Reason": "", **extra}))

    def daemon(path, label, argument):
        put(path, plistlib.dumps({"Label": label, "ProgramArguments": [str(h.mac.binary), argument], "RunAtLoad": False}))

    def installed_macos_update():
        h.mac.update_plist(h.mac.os_version, h.mac.os_build)

    leftovers = [
        ("Update.plist of the macOS version that is already running", installed_macos_update),
        ("state of a failed update", lambda: state(update.Stage.FAILED)),
        ("state of a cancelled update", lambda: state(update.Stage.CANCELLED)),
        ("state of an update that was interrupted", lambda: state(update.Stage.PATCHING)),
        ("state of an update prepared by an older build, without its boot daemon", lambda: state(update.Stage.REVERTED)),
        ("state of a finished update", lambda: state(update.Stage.COMPLETED, Patched=True)),
        ("unreadable state file", lambda: put(update.STATE_FILE, b"not a plist")),
        ("state file of an unknown format", lambda: put(update.STATE_FILE, plistlib.dumps({"Format": 99}))),
        ("boot daemon without a state file", lambda: daemon(update.DAEMON_PATH, update.DAEMON_LABEL, update.DAEMON_ARGUMENT)),
        ("restart deadline without a state file", lambda: daemon(update.DEADLINE_PATH, update.DEADLINE_LABEL, update.DEADLINE_ARGUMENT)),
        ("notice already shown for this build", lambda: h.mac.settings.update({update.AUTO_ROOT_PATCH_SKIP_NOTICE_KEY: this})),
        ("notices of an older build", lambda: h.mac.settings.update({
            update.AUTO_ROOT_PATCH_SKIP_NOTICE_KEY: older, update.AUTO_OPENCORE_INSTALLED_KEY: older})),
        ("root patches installed again after an earlier revert", lambda: h.mac.settings.update({
            update.AUTO_ROOT_PATCH_REVERTED_KEY: {"Version": this, "Finished": (h.mac.now - timedelta(days=3)).isoformat(timespec="seconds")}})),
    ]
    for subject, prepare in leftovers:
        def scenario(prepare=prepare):
            _outdated_mac(h)
            prepare()
            # Some are only reported and cleaned up at the first login
            _within(h, 3, "within 3 logins")
        yield subject, scenario


def _case_retry(h):
    def temporary(block, unblock):
        mac = _outdated_mac(h)
        old = mac.booted
        block(mac)
        h.login()
        if h.prepared() or mac.next != old:
            if mac.next is None and not h.prepared():
                raise ScenarioProblem("The old root patches are reverted although the update couldn't be prepared: "
                                      f"the Mac is left without root patches after the next restart.{h.why()}")
            raise RuntimeError("the simulated obstacle didn't stop the update, nothing was checked")
        # Restarted in between, like most Macs until it's gone
        h.restart(login=False)
        if h.installed_version(mac.booted) is None:
            raise ScenarioProblem(f"The Mac is left without root patches after an update that couldn't run.{h.why()}")
        unblock(mac)
        _within(h, 2, "at later logins, although the obstacle is gone")

    def fail(step):
        return (lambda mac: mac.fail.add(step)), (lambda mac: mac.fail.discard(step))

    def attribute(name, value):
        previous = {}

        def block(mac):
            previous["value"] = getattr(mac, name)
            setattr(mac, name, value)
        return block, lambda mac: setattr(mac, name, previous["value"])

    def lock(mac):
        """Another process is root patching"""
        import contextlib

        @contextlib.contextmanager
        def held(what):
            yield False
        real = h._lock().hold
        h._lock().hold = held
        mac.release_lock = lambda: setattr(h._lock(), "hold", real)

    for subject, (block, unblock) in {
        "no internet connection":                  attribute("online", False),
        "not enough free disk space":              attribute("free_space", GIB),
        "FileVault turned on":                     attribute("filevault", True),
        "a macOS update waiting to be installed":  (lambda mac: mac.update_plist("26.9", "25Z999"),
                                                    lambda mac: (mac.dir / "update/Update.plist").unlink()),
        "a failed download":                       fail("download"),
        "a failure to write the state or daemon":  fail("stage"),
        "a failed revert":                         fail("revert"),
        "a revert that exits":                     fail("revert-exit"),
        "a system volume that can't be mounted":   fail("mount"),
        "another process changing the system":     (lock, lambda mac: mac.release_lock()),
    }.items():
        def scenario(block=block, unblock=unblock):
            try:
                temporary(block, unblock)
            finally:
                getattr(h.mac, "release_lock", lambda: None)()
        yield subject, scenario

    def turned_off():
        mac = _outdated_mac(h)
        mac.settings[h.auto_update.AUTO_ROOT_PATCH_UPDATES_KEY] = False
        h.login()
        if h.prepared() or mac.next is None:
            raise ScenarioProblem("The root patches are updated although the user turned that off")
        mac.settings[h.auto_update.AUTO_ROOT_PATCH_UPDATES_KEY] = True
        _within(h, 1, "after the setting was turned on again")
    yield "setting turned off and on again", turned_off


def _case_boot_failure(h):
    for subject, step in (("root patching fails", "patch"), ("root patching exits", "patch-exit"),
                          ("the system volume can't be mounted", "mount"), ("the Mac loses power while patching", "power")):
        def scenario(step=step):
            mac = _outdated_mac(h)
            h.login()
            h.expect_prepared()
            mac.fail.add(step)
            h.restart()
            if mac.root_patcher_runs > 1:
                raise ScenarioProblem(f"The boot daemon patches again after it already failed ({mac.root_patcher_runs} times), which can loop")
            if mac.booted is not None:
                raise RuntimeError("the simulated failure didn't happen, nothing was checked")
            if not any("root patch update failed" in text for text in mac.dialogs):
                raise ScenarioProblem(f"The Mac is left without root patches, and the user isn't told that the update failed.{h.why()}")
            if mac.state_files:
                raise ScenarioProblem(f"The failed update leaves {', '.join(p.name for p in mac.state_files)} behind, which blocks the next one")
            # The user root patches by hand, and later updates BridgePatcher again
            mac.fail.clear()
            h.root_patch(mac.app_version)
            h.install_app(h.versions()[2])
            h.update_completely()
        yield subject, scenario


def _case_later(h):
    import plistlib
    from datetime import timedelta

    def postponed():
        mac = _outdated_mac(h)
        mac.restart_when_asked = False
        h.login()
        h.expect_prepared()
        return mac

    def asks_again():
        mac = postponed()
        mac.online = False
        for _ in range(3):
            h.login()
            h.expect_prepared("anymore after \"Later\" and another login")
            if not any("Restart Now" in text for text in mac.dialogs):
                raise ScenarioProblem(f"After \"Later\", the restart isn't offered again at the next login.{h.why()}")
        h.restart()
        h.expect_updated()
    yield "\"Later\", then a restart", asks_again

    def deadline():
        mac = postponed()
        update = h.auto_update
        path = Path(update.DEADLINE_PATH)
        if not path.exists() or update.DEADLINE_LABEL not in mac.loaded:
            raise ScenarioProblem(f"The restart deadline isn't scheduled, so a Mac that is never restarted is never updated.{h.why()}")
        service = plistlib.loads(path.read_bytes())
        when = update.AutomaticUpdates._deadline(update.AutomaticUpdates.load_state())
        calendar = {"Month": when.month, "Day": when.day, "Hour": when.hour, "Minute": when.minute}
        if service.get("StartCalendarInterval") != calendar:
            raise ScenarioProblem(f"launchd starts the restart deadline at {service.get('StartCalendarInterval')}, but it ends at {calendar}")
        # launchd starts it at second 0 of that minute
        for moment, expected in ((when - timedelta(days=1), False), (when.replace(second=0) + timedelta(minutes=1), True)):
            mac.now, mac.euid, mac.restart_requested = moment, 0, False
            try:
                h.start_app(*service["ProgramArguments"][1:])
            finally:
                mac.euid = 501
            if mac.restart_requested is not expected:
                raise ScenarioProblem("The restart deadline passed, but the Mac isn't restarted" if expected else
                                      "The restart deadline restarts the Mac before it ends")
        h.restart()
        h.expect_updated()
    yield "restart deadline", deadline

    def login_after_deadline():
        mac = postponed()
        mac.now += h.auto_update.STATE_MAX_AGE + timedelta(days=1)
        h.login()
        if not mac.restart_requested:
            raise ScenarioProblem(f"At a login after the restart deadline, the Mac isn't restarted.{h.why()}")
        h.restart()
        h.expect_updated()
    yield "login after the restart deadline", login_after_deadline


def _case_opencore(h):
    def outdated(anchor):
        mac = _outdated_mac(h)
        h.write_esp(h.versions()[0], anchor)
        mac.opencore, mac.anchor = mac.esp_opencore, anchor
        return mac

    for label, anchor in (("", True), (" without CoreTrustAnchor", False)):
        def both(anchor=anchor):
            mac = outdated(anchor)
            h.update_completely()
            if mac.opencore != mac.app_version:
                raise ScenarioProblem(f"The root patches are updated, but OpenCore isn't.{h.why()}")
        yield f"outdated OpenCore{label}", both

        def failing(anchor=anchor):
            mac = outdated(anchor)
            mac.fail.add("opencore")
            h.login()
            if mac.restart_requested and mac.next is None and not anchor:
                raise ScenarioProblem("The Mac is restarted without the new OpenCore, which the new root patches need")
            mac.fail.clear()
            if h.prepared():
                _within(h, 2, "after OpenCore could be installed")
            else:
                h.update_completely()
        yield f"outdated OpenCore{label}, installing it fails at first", failing

    def opencore_updates_off():
        mac = outdated(True)
        mac.settings[h.auto_update.AUTO_OPENCORE_UPDATES_KEY] = False
        h.update_completely()
    yield "automatic OpenCore updates turned off", opencore_updates_off


def _case_macos_update(h):
    if not hasattr(h.auto_update.AutomaticUpdates, "repatch_after_macos_update"):
        return   # not a feature of this tree

    def macos_update(leftover):
        mac = h.new_mac()
        h.root_patch(mac.app_version)
        h.login()
        # The new system volume is Apple's, and needs its own KDK
        mac.os_build, mac.next = f"{mac.xnu}X600", None
        mac.catalog = [(mac.os_version, mac.os_build)]
        if leftover:
            mac.update_plist(mac.os_version, mac.os_build)
        h.restart()
        if mac.next is None:
            raise ScenarioProblem(f"After a macOS update, the root patches aren't installed again.{h.why()}")
        if not mac.restart_requested:
            raise ScenarioProblem(f"The root patches are installed again after a macOS update, but no restart is offered.{h.why()}")
        h.restart()
        h.expect_updated()
    yield "macOS update", lambda: macos_update(False)
    yield "macOS update that leaves its Update.plist behind", lambda: macos_update(True)


CASE_FUNCTIONS = {
    "wiring":       _case_wiring,
    "outdated":     _case_outdated,
    "update":       _case_update,
    "not-blocked":  _case_not_blocked,
    "retry":        _case_retry,
    "boot-failure": _case_boot_failure,
    "later":        _case_later,
    "opencore":     _case_opencore,
    "macos-update": _case_macos_update,
}


def _worker(root, case, out_path):
    """Runs in its own process, see check_root_patching.py's run_tree()"""
    import shutil
    import traceback

    os.chdir(root)
    sys.path.insert(0, root)
    if sys.platform != "darwin":
        shared._install_stubs()

    harness = Harness()
    problems, errors, checked = [], [], 0

    def clean(text):
        # Stable between runs, and between --root and --baseline
        if harness.mac is not None:
            text = text.replace(str(harness.mac.dir), "<mac>")
        return " ".join(text.split())[:500]

    for subject, scenario in CASE_FUNCTIONS[case](harness):
        try:
            scenario()
            checked += 1
        except ScenarioProblem as e:
            checked += 1
            problems.append(shared._problem(case, subject, clean(str(e))))
        except (Exception, SystemExit) as e:  # noqa: BLE001 - reported below
            # In the updater's own code it's a bug: at login nobody would catch it either
            frames = [f for f in traceback.extract_tb(e.__traceback__) if "/bridgepatcher/" in f.filename and "/.github/" not in f.filename]
            last = traceback.extract_tb(e.__traceback__)[-1]
            entry = shared._problem(case, subject, clean(f"{type(e).__name__}: {e}"))
            if frames and frames[-1].filename == last.filename:
                checked += 1
                entry["message"] = f"The auto patcher crashes in {frames[-1].name}(): {entry['message']}"
                problems.append(entry)
            else:
                errors.append(entry)
        finally:
            if harness.mac is not None:
                shutil.rmtree(harness.mac.dir, ignore_errors=True)

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"case": case, "checked": checked, "problems": problems, "errors": errors}, f)


def write_summary(path, result):
    lines = ["## Auto root patch update check", ""]
    if result["fatal"]:
        lines.append(f"❌ The check could not run: `{result['fatal']}`")
    elif result["new"]:
        lines.append(f"❌ {len(result['new'])} problem(s) that keep root patches from updating automatically")
    elif result["known"]:
        lines.append(f"ℹ️ No new problems, but {len(result['known'])} already on main")
    else:
        lines.append("✅ Root patches update automatically in every simulated scenario.")
    lines += ["", "| Case | Checked | Problems | Couldn't check |", "|---|---|---|---|"]
    lines += [f"| `{case}` | {c['checked']} | {c['problems']} | {c['errors']} |" for case, c in result["cases"].items()]
    for title, items in (("Problems", result["new"]), ("Already on main", result["known"]), ("Couldn't check", result["errors"])):
        if items:
            # One bug usually shows up on many Macs: one row per message
            groups = {}
            for p in items:
                groups.setdefault((p["case"], p["message"]), []).append(p["subject"])
            cell = lambda text: str(text).replace("|", "\\|").replace("<", "&lt;")
            lines += ["", f"### {title}", "", "| Case | Scenarios | Problem |", "|---|---|---|"]
            lines += [f"| `{case}` | {cell('; '.join(subjects[:3]))}{f' and {len(subjects) - 3} more' if len(subjects) > 3 else ''} "
                      f"| {cell(message)} |" for (case, message), subjects in list(groups.items())[:100]]
    lines += ["", "<sub>Runs the real auto patcher on a simulated Mac; it can't show that an update works on a real one.</sub>"]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    # Same command line, driver and baseline comparison as check_root_patching.py, with
    # these cases: its run_tree() starts 'shared.__file__' once per case with --worker
    shared.CASES, shared._worker, shared.write_summary = CASES, _worker, write_summary
    shared.__file__ = os.path.abspath(__file__)
    sys.exit(shared.main())
