"""Unit tests for reloading the update-check LaunchAgent and detached GUI launch."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from bridgepatcher.support import arguments, updates
from ci_tooling.build_modules import package_scripts


@unittest.skipUnless(shutil.which("zsh"), "needs zsh")
class TestLoadUpdateCheckAgentScript(unittest.TestCase):
    """_loadUpdateCheckAgent refreshes idle agents and never kills an active one."""

    LABEL = f"{package_scripts.NEW_DOMAIN}.update-check"
    PLIST = f"Library/LaunchAgents/{LABEL}.plist"

    def _run_load(
        self,
        *,
        print_exit: int = 0,
        print_output: str = "",
        bootstrap_fail_once: bool = False,
        console_uid: str = "501",
        target_volume: str = "/",
        create_plist: bool = True,
    ) -> tuple[subprocess.CompletedProcess, list[str]]:
        fn = package_scripts.ZSHFunctions().generate_load_update_check_agent()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log_file = root / "launchctl.log"
            count_file = root / "bootstrap.count"
            plist_path = root / "agent.plist"
            if create_plist:
                plist_path.write_text("<plist/>", encoding="utf-8")

            fake_launchctl = root / "launchctl"
            fake_launchctl.write_text(
                "#!/bin/sh\n"
                f'echo "$*" >> "{log_file}"\n'
                'case "$1" in\n'
                "  print)\n"
                f'    printf "%s" "{print_output}"\n'
                f"    exit {print_exit}\n"
                "    ;;\n"
                "  bootout)\n"
                "    exit 0\n"
                "    ;;\n"
                "  bootstrap)\n"
                + (
                    f'    if [ ! -f "{count_file}" ]; then\n'
                    f'      touch "{count_file}"\n'
                    "      exit 5\n"
                    "    fi\n"
                    if bootstrap_fail_once
                    else ""
                )
                + "    exit 0\n"
                "    ;;\n"
                "esac\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_launchctl.chmod(0o755)

            fake_stat = root / "stat"
            fake_stat.write_text(f"#!/bin/sh\necho {console_uid}\n", encoding="utf-8")
            fake_stat.chmod(0o755)

            noop = root / "noop"
            noop.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            noop.chmod(0o755)

            script = fn
            script = script.replace("/bin/launchctl", str(fake_launchctl))
            script = script.replace("/usr/bin/stat", str(fake_stat))
            script = script.replace("/usr/sbin/chown", str(noop))
            script = script.replace("/bin/chmod", str(noop))
            script = script.replace("/bin/sleep", str(noop))
            # Point agentPath at the temp plist without altering the target_volume check.
            script = script.replace(
                'local agentPath="$pathToTargetVolume/Library/LaunchAgents/$label.plist"',
                f'local agentPath="{plist_path}"',
            )

            harness = root / "run.zsh"
            harness.write_text(
                f'#!/bin/zsh\npathToTargetVolume="{target_volume}"\n{script}\n_loadUpdateCheckAgent\n',
                encoding="utf-8",
            )
            result = subprocess.run(
                ["zsh", "--no-rcs", str(harness)],
                capture_output=True,
                text=True,
                check=False,
            )
            calls = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
            self.assertEqual(result.stderr, "")
            return result, calls

    def test_fresh_install_bootstraps_without_bootout(self) -> None:
        result, calls = self._run_load(print_exit=113, print_output="")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], f"print gui/501/{self.LABEL}")
        self.assertTrue(calls[1].startswith("bootstrap gui/501 "))

    def test_idle_loaded_agent_is_reloaded_to_refresh_lwcr(self) -> None:
        status = (
            "gui/501/com.bridgepatcher.bridgepatcher.update-check = {\n"
            "\tstate = not running\n"
            "\truns = 1\n"
            "\t\tstate = active\n"
            "}\n"
        )
        result, calls = self._run_load(print_exit=0, print_output=status)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0], f"print gui/501/{self.LABEL}")
        self.assertEqual(calls[1], f"bootout gui/501/{self.LABEL}")
        self.assertTrue(calls[2].startswith("bootstrap gui/501 "))

    def test_idle_reload_retries_bootstrap_once_after_bootout(self) -> None:
        result, calls = self._run_load(
            print_exit=0,
            print_output="\tstate = not running\n",
            bootstrap_fail_once=True,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[1], f"bootout gui/501/{self.LABEL}")
        self.assertTrue(calls[2].startswith("bootstrap gui/501 "))
        self.assertTrue(calls[3].startswith("bootstrap gui/501 "))

    def test_active_agent_is_not_booted_out(self) -> None:
        result, calls = self._run_load(print_exit=0, print_output="\tstate = running\n")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(calls, [f"print gui/501/{self.LABEL}"])
        self.assertIn("active", result.stdout)

    def test_skips_non_root_volume_and_root_console_uid(self) -> None:
        result, calls = self._run_load(target_volume="/Volumes/Other")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(calls, [])

        result, calls = self._run_load(console_uid="0")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(calls, [])

    def test_generated_postinstall_passes_zsh_syntax_check(self) -> None:
        generator = package_scripts.GenerateScripts()
        for name, script in (
            ("postinstall_pkg", generator.postinstall_pkg()),
            ("postinstall_autopkg", generator.postinstall_autopkg()),
        ):
            with self.subTest(name):
                result = subprocess.run(["zsh", "--no-rcs", "-n"], input=script, capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)


class TestCheckUpdatesDetachedLaunch(unittest.TestCase):
    """Background --check_updates launches the .app bundle detached instead of staying active."""

    def _make_handler(self, launcher_binary: str) -> arguments.arguments:
        obj = object.__new__(arguments.arguments)
        obj.constants = types.SimpleNamespace(
            patcher_version="4.0.0.2031000",
            update_check_interval=60,
            update_check_retry_interval=1,
            launcher_binary=launcher_binary,
        )
        return obj

    def test_frozen_app_launches_via_open_and_exits(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory, "BridgePatcher.app")
            binary = bundle / "Contents" / "MacOS" / "BridgePatcher"
            binary.parent.mkdir(parents=True)
            binary.touch()

            handler = self._make_handler(str(binary))
            checker = mock.Mock(network_failed=False, unsupported_version=None, last_error=None)
            checker.check_binary_updates.return_value = {"Version": "4.0.0.2032000"}

            with mock.patch.object(sys, "frozen", True, create=True), \
                 mock.patch.object(handler, "_other_instance_running", return_value=False), \
                 mock.patch.object(updates, "CheckBinaryUpdates", return_value=checker), \
                 mock.patch.object(updates, "is_newer_build", return_value=True), \
                 mock.patch.object(arguments.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run_mock, \
                 mock.patch.object(arguments.gui_entry, "EntryPoint") as gui_mock:
                handler._check_updates_handler()

            run_mock.assert_called_once_with(
                ["/usr/bin/open", "-n", str(bundle.resolve())],
                capture_output=True,
                text=True,
                timeout=30,
            )
            gui_mock.assert_not_called()

    def test_open_failure_falls_back_to_in_process_gui(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory, "BridgePatcher.app")
            binary = bundle / "Contents" / "MacOS" / "BridgePatcher"
            binary.parent.mkdir(parents=True)
            binary.touch()

            handler = self._make_handler(str(binary))
            checker = mock.Mock(network_failed=False, unsupported_version=None, last_error=None)
            checker.check_binary_updates.return_value = {"Version": "4.0.0.2032000"}

            with mock.patch.object(sys, "frozen", True, create=True), \
                 mock.patch.object(handler, "_other_instance_running", return_value=False), \
                 mock.patch.object(updates, "CheckBinaryUpdates", return_value=checker), \
                 mock.patch.object(updates, "is_newer_build", return_value=True), \
                 mock.patch.object(arguments.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)) as run_mock, \
                 mock.patch.object(arguments.gui_entry, "EntryPoint") as gui_mock:
                handler._check_updates_handler()

            run_mock.assert_called_once()
            gui_mock.return_value.start.assert_called_once()

    def test_source_run_uses_in_process_gui(self) -> None:
        handler = self._make_handler("/usr/bin/python3")
        checker = mock.Mock(network_failed=False, unsupported_version=None, last_error=None)
        checker.check_binary_updates.return_value = {"Version": "4.0.0.2032000"}

        with mock.patch.object(sys, "frozen", False, create=True), \
             mock.patch.object(handler, "_other_instance_running", return_value=False), \
             mock.patch.object(updates, "CheckBinaryUpdates", return_value=checker), \
             mock.patch.object(updates, "is_newer_build", return_value=True), \
             mock.patch.object(arguments.subprocess, "run") as run_mock, \
             mock.patch.object(arguments.gui_entry, "EntryPoint") as gui_mock:
            handler._check_updates_handler()

        run_mock.assert_not_called()
        gui_mock.return_value.start.assert_called_once()

    def test_skips_launch_if_gui_opened_during_update_check(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory, "BridgePatcher.app")
            binary = bundle / "Contents" / "MacOS" / "BridgePatcher"
            binary.parent.mkdir(parents=True)
            binary.touch()

            handler = self._make_handler(str(binary))
            checker = mock.Mock(network_failed=False, unsupported_version=None, last_error=None)
            checker.check_binary_updates.return_value = {"Version": "4.0.0.2032000"}

            with mock.patch.object(sys, "frozen", True, create=True), \
                 mock.patch.object(handler, "_other_instance_running", side_effect=[False, True]), \
                 mock.patch.object(updates, "CheckBinaryUpdates", return_value=checker), \
                 mock.patch.object(updates, "is_newer_build", return_value=True), \
                 mock.patch.object(arguments.subprocess, "run") as run_mock, \
                 mock.patch.object(arguments.gui_entry, "EntryPoint") as gui_mock:
                handler._check_updates_handler()

            run_mock.assert_not_called()
            gui_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
