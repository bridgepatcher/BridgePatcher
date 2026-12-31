import plistlib
import subprocess
import unittest
from unittest import mock

from bridgepatcher.datasets.os_data import os_data
from bridgepatcher.support import utilities
from bridgepatcher.sys_patch.patchsets import detect


def _cp(argv, stdout=b"", returncode=0, stderr=b""):
    return subprocess.CompletedProcess(argv, returncode, stdout, stderr)


def _diskutil_info_bytes(
    *,
    sealed="Yes",
    apfs_snapshot=True,
    device_id="disk1s4s1",
    snapshot_uuid="A8ED3988-D4ED-47F2-8051-4F83C9420B41",
):
    payload = {}
    if sealed is not None:
        payload["Sealed"] = sealed
    if apfs_snapshot is not None:
        payload["APFSSnapshot"] = apfs_snapshot
    if device_id is not None:
        payload["DeviceIdentifier"] = device_id
    if snapshot_uuid is not None:
        payload["APFSSnapshotUUID"] = snapshot_uuid
    return plistlib.dumps(payload)


def _ioreg_snapshots_bytes(entries):
    return plistlib.dumps(entries)


def _apfs_list_text(volumes):
    lines = [
        "APFS Containers (1 found)",
        "|",
        "+-- Container disk1 00000000-0000-0000-0000-000000000001",
    ]
    for i, vol in enumerate(volumes):
        last = i == len(volumes) - 1
        prefix = "    " if last else "|   "
        lines.append(f"{prefix}+-> Volume {vol['disk']} 00000000-0000-0000-0000-00000000000{i + 2}")
        lines.append(f"{prefix}|   ---------------------------------------------------")
        lines.append(f"{prefix}|   APFS Volume Disk (Role):   {vol['disk']} (System)")
        lines.append(f"{prefix}|   Name:                      {vol.get('name', 'macOS')} (Case-insensitive)")
        lines.append(f"{prefix}|   Mount Point:               {vol.get('mount_point', 'Not Mounted')}")
        lines.append(f"{prefix}|   Sealed:                    {vol.get('sealed', 'No')}")
        if vol.get("snapshot"):
            snap = vol["snapshot"]
            lines.append(f"{prefix}|   |")
            if "uuid" in snap:
                lines.append(f"{prefix}|   Snapshot:                  {snap['uuid']}")
            if "disk" in snap:
                lines.append(f"{prefix}|   Snapshot Disk:             {snap['disk']}")
            if "mount_point" in snap:
                lines.append(f"{prefix}|   Snapshot Mount Point:      {snap['mount_point']}")
            if "sealed" in snap:
                lines.append(f"{prefix}|   Snapshot Sealed:           {snap['sealed']}")
        lines.append(f"{prefix}|")
    return ("\n".join(lines) + "\n").encode()


def _make_run_dispatcher(*, info_result=None, ioreg_result=None, apfs_list_result=None):
    calls = []

    def fake_run(argv, *args, **kwargs):
        cmd = [str(x) for x in argv]
        calls.append(cmd)
        if cmd[:3] == ["/usr/sbin/diskutil", "info", "-plist"]:
            if isinstance(info_result, Exception):
                raise info_result
            return info_result if info_result is not None else _cp(cmd, b"")
        if cmd[:3] == ["/usr/sbin/ioreg", "-r", "-c"]:
            if isinstance(ioreg_result, Exception):
                raise ioreg_result
            return ioreg_result if ioreg_result is not None else _cp(cmd, b"")
        if cmd[:3] == ["/usr/sbin/diskutil", "apfs", "list"]:
            if isinstance(apfs_list_result, Exception):
                raise apfs_list_result
            return apfs_list_result if apfs_list_result is not None else _cp(cmd, b"")
        raise AssertionError(f"Unexpected subprocess call: {cmd!r}")

    return fake_run, calls


def _make_detector(xnu_major=os_data.tahoe.value):
    detector = detect.HardwarePatchsetDetection.__new__(detect.HardwarePatchsetDetection)
    detector._xnu_major = xnu_major
    return detector


class TestBootedRootSealState(unittest.TestCase):

    def test_reverted_sealed_snapshot_overrides_broken_live_volume_via_ioreg(self):
        # Real macOS state after `bless --last-sealed-snapshot` + reboot (#1331):
        # `diskutil info -plist /` strips s1 and reports the live volume's "Broken"
        # seal while the booted AppleAPFSSnapshot in IORegistry has "Sealed" == "Yes".
        fake_run, calls = _make_run_dispatcher(
            info_result=_cp(
                ["/usr/sbin/diskutil", "info", "-plist", "/"],
                _diskutil_info_bytes(sealed="Broken", device_id="disk1s4s1"),
            ),
            ioreg_result=_cp(
                ["/usr/sbin/ioreg", "-r", "-c", "AppleAPFSSnapshot", "-d", "1", "-a"],
                _ioreg_snapshots_bytes([
                    {
                        "BSD Name": "disk1s4s1",
                        "UUID": "A8ED3988-D4ED-47F2-8051-4F83C9420B41",
                        "Sealed": "Yes",
                    }
                ]),
            ),
        )
        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}), \
             mock.patch.object(utilities, "find_any_patcher_manifest", return_value=None):
            self.assertEqual(utilities.booted_root_seal_state(), "Yes")
            self.assertTrue(utilities.check_seal())
            self.assertFalse(_make_detector()._validation_check_root_volume_dirty())
            self.assertFalse(utilities.root_volume_has_patches_to_revert(os_data.tahoe.value))

        # Fast path: `diskutil apfs list` was never needed because ioreg answered directly.
        self.assertFalse(any(c[:3] == ["/usr/sbin/diskutil", "apfs", "list"] for c in calls))

    def test_reverted_sealed_snapshot_falls_back_to_structured_apfs_list_when_ioreg_fails(self):
        fake_run, _ = _make_run_dispatcher(
            info_result=_cp(
                ["/usr/sbin/diskutil", "info", "-plist", "/"],
                _diskutil_info_bytes(sealed="Broken", device_id="disk1s4s1"),
            ),
            ioreg_result=_cp(["/usr/sbin/ioreg"], b"", returncode=1),
            apfs_list_result=_cp(
                ["/usr/sbin/diskutil", "apfs", "list"],
                _apfs_list_text([
                    {
                        "disk": "disk1s4",
                        "sealed": "Broken",
                        "mount_point": "/System/Volumes/Update/mnt1",
                        "snapshot": {
                            "uuid": "A8ED3988-D4ED-47F2-8051-4F83C9420B41",
                            "disk": "disk1s4s1",
                            "mount_point": "/",
                            "sealed": "Yes",
                        },
                    }
                ]),
            ),
        )
        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}), \
             mock.patch.object(utilities, "find_any_patcher_manifest", return_value=None):
            self.assertEqual(utilities.booted_root_seal_state(), "Yes")
            self.assertTrue(utilities.check_seal())
            self.assertFalse(_make_detector()._validation_check_root_volume_dirty())
            self.assertFalse(utilities.root_volume_has_patches_to_revert(os_data.tahoe.value))

    def test_genuinely_dirty_booted_snapshot_without_manifest_still_blocks_and_allows_revert(self):
        fake_run, _ = _make_run_dispatcher(
            info_result=_cp(
                ["/usr/sbin/diskutil", "info", "-plist", "/"],
                _diskutil_info_bytes(sealed="Broken", device_id="disk1s4s1"),
            ),
            ioreg_result=_cp(
                ["/usr/sbin/ioreg", "-r", "-c", "AppleAPFSSnapshot", "-d", "1", "-a"],
                _ioreg_snapshots_bytes([
                    {
                        "BSD Name": "disk1s4s1",
                        "UUID": "3F669296-840F-45B1-A1D6-6A50BA18ECCE",
                        "Sealed": "Broken",
                    }
                ]),
            ),
        )
        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}), \
             mock.patch.object(utilities, "find_any_patcher_manifest", return_value=None):
            self.assertEqual(utilities.booted_root_seal_state(), "Broken")
            self.assertFalse(utilities.check_seal())
            self.assertTrue(_make_detector()._validation_check_root_volume_dirty())
            self.assertTrue(utilities.root_volume_has_patches_to_revert(os_data.tahoe.value))

    def test_dual_boot_does_not_leak_seal_from_other_snapshot_via_ioreg(self):
        # Booted `/` is disk1s4s1 (Broken) while another mounted snapshot disk2s1s1 is Yes.
        fake_run, _ = _make_run_dispatcher(
            info_result=_cp(
                ["/usr/sbin/diskutil", "info", "-plist", "/"],
                _diskutil_info_bytes(
                    sealed="Broken",
                    device_id="disk1s4s1",
                    snapshot_uuid="11111111-1111-1111-1111-111111111111",
                ),
            ),
            ioreg_result=_cp(
                ["/usr/sbin/ioreg", "-r", "-c", "AppleAPFSSnapshot", "-d", "1", "-a"],
                _ioreg_snapshots_bytes([
                    {
                        "BSD Name": "disk2s1s1",
                        "UUID": "22222222-2222-2222-2222-222222222222",
                        "Sealed": "Yes",
                    },
                    {
                        "BSD Name": "disk1s4s1",
                        "UUID": "11111111-1111-1111-1111-111111111111",
                        "Sealed": "Broken",
                    },
                ]),
            ),
        )
        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}):
            self.assertEqual(utilities.booted_root_seal_state(), "Broken")
            self.assertFalse(utilities.check_seal())
            self.assertTrue(_make_detector()._validation_check_root_volume_dirty())

    def test_dual_boot_does_not_leak_seal_from_other_snapshot_via_apfs_list(self):
        # Structured `diskutil apfs list` with another sealed snapshot before `/` (Broken).
        fake_run, _ = _make_run_dispatcher(
            info_result=_cp(
                ["/usr/sbin/diskutil", "info", "-plist", "/"],
                _diskutil_info_bytes(
                    sealed="Broken",
                    device_id="disk1s4s1",
                    snapshot_uuid="11111111-1111-1111-1111-111111111111",
                ),
            ),
            ioreg_result=_cp(["/usr/sbin/ioreg"], b""),
            apfs_list_result=_cp(
                ["/usr/sbin/diskutil", "apfs", "list"],
                _apfs_list_text([
                    {
                        "disk": "disk1s2",
                        "sealed": "Yes",
                        "snapshot": {
                            "uuid": "22222222-2222-2222-2222-222222222222",
                            "disk": "disk1s2s1",
                            "mount_point": "/Volumes/OtherOS",
                            "sealed": "Yes",
                        },
                    },
                    {
                        "disk": "disk1s4",
                        "sealed": "Broken",
                        "snapshot": {
                            "uuid": "11111111-1111-1111-1111-111111111111",
                            "disk": "disk1s4s1",
                            "mount_point": "/",
                            "sealed": "Broken",
                        },
                    },
                ]),
            ),
        )
        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}):
            self.assertEqual(utilities.booted_root_seal_state(), "Broken")
            self.assertFalse(utilities.check_seal())
            self.assertTrue(_make_detector()._validation_check_root_volume_dirty())

    def test_dual_boot_reverted_root_ignores_other_broken_snapshot(self):
        fake_run, _ = _make_run_dispatcher(
            info_result=_cp(
                ["/usr/sbin/diskutil", "info", "-plist", "/"],
                _diskutil_info_bytes(
                    sealed="Broken",
                    device_id="disk3s1s10",
                    snapshot_uuid="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                ),
            ),
            ioreg_result=_cp(["/usr/sbin/ioreg"], b"not-a-plist"),
            apfs_list_result=_cp(
                ["/usr/sbin/diskutil", "apfs", "list"],
                _apfs_list_text([
                    {
                        "disk": "disk1s4",
                        "sealed": "Broken",
                        "snapshot": {
                            "uuid": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                            "disk": "disk1s4s1",
                            "mount_point": "/Volumes/OtherOS",
                            "sealed": "Broken",
                        },
                    },
                    {
                        "disk": "disk3s1",
                        "sealed": "Broken",
                        "snapshot": {
                            "uuid": "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
                            "disk": "disk3s1s10",
                            "mount_point": "/",
                            "sealed": "Yes",
                        },
                    },
                ]),
            ),
        )
        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}):
            self.assertEqual(utilities.booted_root_seal_state(), "Yes")
            self.assertTrue(utilities.check_seal())
            self.assertFalse(_make_detector()._validation_check_root_volume_dirty())

    def test_authenticated_root_disabled_unmodified_is_not_dirty(self):
        fake_run, _ = _make_run_dispatcher(
            info_result=_cp(
                ["/usr/sbin/diskutil", "info", "-plist", "/"],
                _diskutil_info_bytes(sealed="No", device_id="disk1s4s1"),
            ),
            ioreg_result=_cp(
                ["/usr/sbin/ioreg", "-r", "-c", "AppleAPFSSnapshot", "-d", "1", "-a"],
                _ioreg_snapshots_bytes([{"BSD Name": "disk1s4s1", "Sealed": "No"}]),
            ),
        )
        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}), \
             mock.patch.object(utilities, "find_any_patcher_manifest", return_value=None):
            self.assertEqual(utilities.booted_root_seal_state(), "No")
            self.assertFalse(utilities.check_seal())
            self.assertFalse(_make_detector()._validation_check_root_volume_dirty())
            self.assertFalse(utilities.root_volume_has_patches_to_revert(os_data.tahoe.value))

    def test_catalina_non_snapshot_skips_snapshot_queries(self):
        fake_run, calls = _make_run_dispatcher(
            info_result=_cp(
                ["/usr/sbin/diskutil", "info", "-plist", "/"],
                _diskutil_info_bytes(sealed=None, apfs_snapshot=False, device_id="disk1s5", snapshot_uuid=None),
            ),
        )
        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(utilities, "find_any_patcher_manifest", return_value=None):
            self.assertIsNone(utilities.booted_root_seal_state())
            self.assertFalse(utilities.check_seal())
            self.assertFalse(_make_detector(os_data.catalina.value)._validation_check_root_volume_dirty())
            self.assertFalse(utilities.root_volume_has_patches_to_revert(os_data.catalina.value))

        self.assertEqual(len(calls), 2)  # booted_root_seal_state + check_seal only called diskutil info

    def test_minimal_ci_mocks_remain_compatible(self):
        # check_root_patching.py mock: diskutil info returns only Sealed + APFSSnapshot,
        # no DeviceIdentifier, ioreg/apfs list return empty bytes.
        fake_run_rp, _ = _make_run_dispatcher(
            info_result=_cp(
                ["/usr/sbin/diskutil", "info", "-plist", "/"],
                plistlib.dumps({"Sealed": "Broken", "APFSSnapshot": True}),
            ),
        )
        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run_rp), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}):
            self.assertEqual(utilities.booted_root_seal_state(), "Broken")
            self.assertFalse(utilities.check_seal())
            self.assertTrue(_make_detector()._validation_check_root_volume_dirty())

        # check_auto_root_patch.py mock (patched): diskutil info says "Broken",
        # unstructured 1-line diskutil apfs list says "Snapshot Sealed:           No\n".
        fake_run_ap_patched, _ = _make_run_dispatcher(
            info_result=_cp(
                ["/usr/sbin/diskutil", "info", "-plist", "/"],
                _diskutil_info_bytes(sealed="Broken", device_id="disk1s1s1", snapshot_uuid=None),
            ),
            apfs_list_result=_cp(
                ["/usr/sbin/diskutil", "apfs", "list"],
                b"Snapshot Sealed:           No\n",
            ),
        )
        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run_ap_patched), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}):
            self.assertEqual(utilities.booted_root_seal_state(), "Broken")
            self.assertFalse(utilities.check_seal())
            self.assertTrue(_make_detector()._validation_check_root_volume_dirty())

        # check_auto_root_patch.py mock (sealed): unstructured 1-line "Snapshot Sealed:           Yes\n".
        fake_run_ap_sealed, _ = _make_run_dispatcher(
            info_result=_cp(
                ["/usr/sbin/diskutil", "info", "-plist", "/"],
                _diskutil_info_bytes(sealed="Yes", device_id="disk1s1s1", snapshot_uuid=None),
            ),
            apfs_list_result=_cp(
                ["/usr/sbin/diskutil", "apfs", "list"],
                b"Snapshot Sealed:           Yes\n",
            ),
        )
        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run_ap_sealed), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}):
            self.assertEqual(utilities.booted_root_seal_state(), "Yes")
            self.assertTrue(utilities.check_seal())
            self.assertFalse(_make_detector()._validation_check_root_volume_dirty())

    def test_diskutil_info_failure_still_reads_root_mount_from_apfs_list(self):
        fake_run, _ = _make_run_dispatcher(
            info_result=OSError("diskutil unavailable"),
            apfs_list_result=_cp(
                ["/usr/sbin/diskutil", "apfs", "list"],
                _apfs_list_text([
                    {
                        "disk": "disk1s2",
                        "sealed": "Broken",
                        "snapshot": {
                            "uuid": "22222222-2222-2222-2222-222222222222",
                            "disk": "disk1s2s1",
                            "mount_point": "/Volumes/OtherOS",
                            "sealed": "Broken",
                        },
                    },
                    {
                        "disk": "disk1s4",
                        "sealed": "Broken",
                        "snapshot": {
                            "uuid": "A8ED3988-D4ED-47F2-8051-4F83C9420B41",
                            "disk": "disk1s4s1",
                            "mount_point": "/",
                            "sealed": "Yes",
                        },
                    },
                ]),
            ),
        )
        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}):
            self.assertEqual(utilities.booted_root_seal_state(), "Yes")
            self.assertTrue(utilities.check_seal())
            self.assertFalse(_make_detector()._validation_check_root_volume_dirty())

    def test_all_probes_failing_returns_none_and_does_not_crash(self):
        fake_run, _ = _make_run_dispatcher(
            info_result=OSError("no diskutil"),
            ioreg_result=OSError("no ioreg"),
            apfs_list_result=OSError("no diskutil"),
        )
        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}), \
             mock.patch.object(utilities, "find_any_patcher_manifest", return_value=None):
            self.assertIsNone(utilities.booted_root_seal_state())
            self.assertFalse(utilities.check_seal())
            self.assertFalse(_make_detector()._validation_check_root_volume_dirty())
            self.assertFalse(utilities.root_volume_has_patches_to_revert(os_data.tahoe.value))

    def test_ioreg_uuid_fallback_when_bsd_name_missing_and_rejects_mismatched_bsd_name(self):
        fake_run, _ = _make_run_dispatcher(
            info_result=_cp(
                ["/usr/sbin/diskutil", "info", "-plist", "/"],
                _diskutil_info_bytes(
                    sealed="Broken",
                    device_id="disk1s4s1",
                    snapshot_uuid="a8ed3988-d4ed-47f2-8051-4f83c9420b41",
                ),
            ),
            ioreg_result=_cp(
                ["/usr/sbin/ioreg", "-r", "-c", "AppleAPFSSnapshot", "-d", "1", "-a"],
                _ioreg_snapshots_bytes([
                    {
                        "BSD Name": "disk9s1s1",
                        "UUID": "A8ED3988-D4ED-47F2-8051-4F83C9420B41",
                        "Sealed": "Broken",
                    },
                    {
                        "UUID": "A8ED3988-D4ED-47F2-8051-4F83C9420B41",
                        "Sealed": "Yes",
                    },
                ]),
            ),
        )
        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run):
            self.assertEqual(utilities.booted_root_seal_state(), "Yes")

    def test_boot_daemon_proceeds_when_reverted_snapshot_is_sealed_but_live_volume_broken(self):
        # End-to-end check of the #1331 boot-daemon sequence: utilities.check_seal()
        # and detect._validation_check_root_volume_dirty() must agree that the booted
        # reverted snapshot is clean ("Yes") even though `diskutil info -plist /`
        # still reports the underlying live volume's "Broken" seal.
        from bridgepatcher import constants
        from bridgepatcher.sys_patch.auto_patcher import auto_update
        from bridgepatcher.sys_patch import sys_patch

        fake_run, _ = _make_run_dispatcher(
            info_result=_cp(
                ["/usr/sbin/diskutil", "info", "-plist", "/"],
                _diskutil_info_bytes(sealed="Broken", device_id="disk1s4s1"),
            ),
            ioreg_result=_cp(
                ["/usr/sbin/ioreg", "-r", "-c", "AppleAPFSSnapshot", "-d", "1", "-a"],
                _ioreg_snapshots_bytes([
                    {
                        "BSD Name": "disk1s4s1",
                        "UUID": "A8ED3988-D4ED-47F2-8051-4F83C9420B41",
                        "Sealed": "Yes",
                    }
                ]),
            ),
        )

        c = constants.Constants()
        c.detected_os = os_data.tahoe.value
        c.computer = mock.MagicMock(real_model="iMac12,2")

        updater = auto_update.AutomaticUpdates.__new__(auto_update.AutomaticUpdates)
        updater.constants = c
        updater._finish = mock.MagicMock()
        updater._check_state_still_valid = mock.MagicMock(return_value="")
        updater._wait_for_payloads = mock.MagicMock(return_value=True)
        updater._restart_now = mock.MagicMock()

        detector = _make_detector(os_data.tahoe.value)
        state = {"Attempts": 1, "Patchsets": ["Non-Metal Common"]}

        def fake_detection(_constants):
            dirty = detector._validation_check_root_volume_dirty()
            return mock.MagicMock(
                patches={"Non-Metal Common": True},
                can_patch=not dirty,
                device_properties={
                    detect.HardwarePatchsetValidation.ROOT_VOLUME_DIRTY: dirty,
                },
            )

        patcher_started = []

        def fake_patch_sys_volume(_model, consts, _props):
            def _start():
                patcher_started.append(True)
                consts.root_patcher_succeeded = True
            return mock.MagicMock(start_patch=_start)

        with mock.patch.object(utilities.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(detect, "read_root_volume_manifest", return_value={}), \
             mock.patch.object(auto_update, "auto_root_patch_updates_enabled", return_value=True), \
             mock.patch.object(auto_update, "HardwarePatchsetDetection", side_effect=fake_detection), \
             mock.patch.object(auto_update.utilities, "disable_sleep_while_running"), \
             mock.patch.object(sys_patch, "PatchSysVolume", side_effect=fake_patch_sys_volume):
            updater._patch_from_boot_daemon(state)

        self.assertEqual(patcher_started, [True])
        self.assertTrue(state.get("Patched"))
        updater._finish.assert_called_once_with(state, auto_update.Stage.COMPLETED, "")
        updater._restart_now.assert_called_once()


if __name__ == "__main__":
    unittest.main()
