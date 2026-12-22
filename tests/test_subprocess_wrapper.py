import concurrent.futures
import ctypes
import importlib.util
import logging
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parent.parent
SUBPROCESS_WRAPPER_FILE = REPO_ROOT / "bridgepatcher" / "support" / "subprocess_wrapper.py"

# Keep anonymous XPC test server blocks alive for the lifetime of the test process:
# _NSConcreteGlobalBlock literals passed to libxpc must never be freed while peer or
# listener connections finish asynchronous disposal on GCD queues.
_XPC_TEST_SERVER_KEEPALIVE = []


def _load_subprocess_wrapper_standalone():
    """Load subprocess_wrapper.py without importing wx or macOS-only GUI packages."""
    pkg_name = "_bp_test_sw_pkg"
    sup_name = f"{pkg_name}.support"
    util_name = f"{sup_name}.utilities"
    mod_name = f"{sup_name}.subprocess_wrapper"

    pkg_mod = types.ModuleType(pkg_name)
    pkg_mod.__path__ = [str(REPO_ROOT / "bridgepatcher")]

    sup_mod = types.ModuleType(sup_name)
    sup_mod.__path__ = [str(REPO_ROOT / "bridgepatcher" / "support")]

    util_mod = types.ModuleType(util_name)

    def _stub_admin_permission(*_args, **_kwargs):
        raise AssertionError("Unexpected fallback to get_admin_permission")

    util_mod.get_admin_permission = _stub_admin_permission
    sup_mod.utilities = util_mod

    sys.modules[pkg_name] = pkg_mod
    sys.modules[sup_name] = sup_mod
    sys.modules[util_name] = util_mod

    spec = importlib.util.spec_from_file_location(mod_name, SUBPROCESS_WRAPPER_FILE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


class _BytesPathLike(os.PathLike):
    def __init__(self, raw: bytes) -> None:
        self._raw = raw

    def __fspath__(self) -> bytes:
        return self._raw


class TestNormalizeArgAndEntryPoints(unittest.TestCase):
    def setUp(self) -> None:
        self.sw = _load_subprocess_wrapper_standalone()

    def test_normalize_arg_handles_str_path_bytes_and_bytearray(self) -> None:
        self.assertEqual(self.sw._normalize_arg("/bin/echo"), "/bin/echo")
        self.assertEqual(self.sw._normalize_arg(Path("/usr/bin/true")), str(Path("/usr/bin/true")))
        self.assertEqual(self.sw._normalize_arg(b"/bin/ls"), "/bin/ls")
        self.assertEqual(self.sw._normalize_arg(bytearray(b"/bin/cat")), "/bin/cat")
        self.assertEqual(self.sw._normalize_arg(_BytesPathLike(b"/usr/bin/env")), "/usr/bin/env")
        self.assertEqual(self.sw._normalize_arg(42), "42")

    def test_run_as_root_accepts_bytes_and_bytearray_argv0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "tool"
            exe.write_text("", encoding="utf-8")
            missing = Path(tmp) / "missing-tool"

            sentinel = subprocess.CompletedProcess(args=[str(exe)], returncode=0)
            with (
                mock.patch.object(self.sw.os, "geteuid", return_value=501),
                mock.patch.object(self.sw, "_run_via_privileged_helper", return_value=sentinel) as m_helper,
                mock.patch.object(self.sw, "_run_via_authorization_services") as m_auth,
            ):
                res_bytes = self.sw.run_as_root([os.fsencode(exe), bytearray(b"--flag")])
                self.assertIs(res_bytes, sentinel)
                res_ba = self.sw.run_as_root([bytearray(os.fsencode(exe)), b"--other"])
                self.assertIs(res_ba, sentinel)
                self.assertEqual(m_helper.call_count, 2)
                m_auth.assert_not_called()

                with self.assertRaises(FileNotFoundError):
                    self.sw.run_as_root([bytearray(os.fsencode(missing))])

    def test_run_as_root_without_prompt_accepts_bytes_and_bytearray_argv0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "tool"
            exe.write_text("", encoding="utf-8")
            missing = Path(tmp) / "missing-tool"

            sentinel = subprocess.CompletedProcess(args=[str(exe)], returncode=0)
            with (
                mock.patch.object(self.sw.os, "geteuid", return_value=501),
                mock.patch.object(self.sw, "_run_via_privileged_helper", return_value=sentinel) as m_helper,
            ):
                res = self.sw.run_as_root_without_prompt([bytearray(os.fsencode(exe)), bytearray(b"arg")])
                self.assertIs(res, sentinel)
                m_helper.assert_called_once()

                with self.assertRaises(FileNotFoundError):
                    self.sw.run_as_root_without_prompt([os.fsencode(missing)])

            with (
                mock.patch.object(self.sw.os, "geteuid", return_value=0),
                mock.patch.object(self.sw.subprocess, "run", return_value=sentinel) as m_run,
            ):
                res_root = self.sw.run_as_root_without_prompt([bytearray(os.fsencode(exe)), bytearray(b"arg")])
                self.assertIs(res_root, sentinel)
                passed_cmd = m_run.call_args[0][0]
                self.assertEqual(passed_cmd, [os.fsencode(exe), b"arg"])
                for item in passed_cmd:
                    self.assertNotIsInstance(item, bytearray)


class TestPrivilegedHelperRefusalAndTimeoutSemantics(unittest.TestCase):
    def setUp(self) -> None:
        self.sw = _load_subprocess_wrapper_standalone()
        self._tmp = tempfile.TemporaryDirectory()
        tmp_path = Path(self._tmp.name)
        self.fake_helper = tmp_path / "helper"
        self.fake_plist = tmp_path / "plist"
        self.fake_helper.write_text("", encoding="utf-8")
        self.fake_plist.write_text("", encoding="utf-8")

        self._patches = [
            mock.patch.object(self.sw, "BRIDGEPATCHER_PRIVILEGED_HELPER", str(self.fake_helper)),
            mock.patch.object(self.sw, "BRIDGEPATCHER_PRIVILEGED_HELPER_PLIST", str(self.fake_plist)),
            mock.patch.object(self.sw, "_privileged_helper_unusable", False),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self) -> None:
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()

    def test_nul_byte_refusal_respects_text_streams_and_check(self) -> None:
        with mock.patch.object(self.sw, "_xpc_send_request") as m_xpc:
            cp_txt = self.sw._run_via_privileged_helper(
                ["/bin/rm", "bad\x00arg"],
                capture_output=True,
                text=True,
            )
            self.assertIsNotNone(cp_txt)
            self.assertEqual(cp_txt.returncode, 171)
            self.assertEqual(cp_txt.stdout, "")
            self.assertEqual(cp_txt.stderr, "Argument contains NUL byte")

            cp_merged = self.sw._run_via_privileged_helper(
                ["/bin/rm", "bad\x00arg"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            self.assertIsNotNone(cp_merged)
            self.assertEqual(cp_merged.stdout, b"Argument contains NUL byte")
            self.assertIsNone(cp_merged.stderr)

            with self.assertRaises(subprocess.CalledProcessError) as ctx:
                self.sw._run_via_privileged_helper(
                    ["/bin/rm", "bad\x00arg"],
                    capture_output=True,
                    text=True,
                    check=True,
                )
            self.assertEqual(ctx.exception.returncode, 171)
            self.assertEqual(ctx.exception.output, "")
            self.assertEqual(ctx.exception.stderr, "Argument contains NUL byte")
            m_xpc.assert_not_called()

    def test_invalid_utf8_surrogate_refusal(self) -> None:
        with mock.patch.object(self.sw, "_xpc_send_request") as m_xpc:
            cp = self.sw._run_via_privileged_helper(
                ["/bin/rm", "bad\udcffarg"],
                capture_output=True,
                text=True,
            )
            self.assertIsNotNone(cp)
            self.assertEqual(cp.returncode, 171)
            self.assertEqual(cp.stderr, "Invalid UTF-8 argument")

            with self.assertRaises(subprocess.CalledProcessError):
                self.sw._run_via_privileged_helper(
                    ["/bin/rm", "bad\udcffarg"],
                    capture_output=True,
                    check=True,
                )
            m_xpc.assert_not_called()

    def test_timeout_zero_negative_and_nan(self) -> None:
        with mock.patch.object(self.sw, "_xpc_send_request") as m_xpc:
            for non_positive in (0, -0.5):
                with self.assertRaises(subprocess.TimeoutExpired):
                    self.sw._run_via_privileged_helper(["/bin/ls"], timeout=non_positive)

            with self.assertRaises(ValueError):
                self.sw._run_via_privileged_helper(["/bin/ls"], timeout=float("nan"))

            m_xpc.assert_not_called()

        with mock.patch.object(self.sw, "_load_xpc") as m_load:
            with self.assertRaises(ValueError):
                self.sw._xpc_send_request(
                    ["/bin/ls"],
                    stdin_bytes=None,
                    merge_stderr=False,
                    capture_stdout=True,
                    capture_stderr=True,
                    timeout=float("nan"),
                )
            m_load.assert_not_called()

    def test_daemon_refusal_propagates_error_message_and_never_falls_back(self) -> None:
        for refusal_code in (168, 171):
            payload = {
                "helper_error": refusal_code,
                "exit_code": refusal_code,
                "termination_signal": 0,
                "timed_out": False,
                "stdout": b"",
                "stderr": b"",
                "error_message": "Command rejected by policy",
            }
            with mock.patch.object(self.sw, "_xpc_send_request", return_value=("ok", payload)) as m_xpc:
                target_arg = Path(self._tmp.name) / "target"
                r_bytes = self.sw._run_via_privileged_helper(
                    [b"/bin/ls", bytearray(b"-l"), target_arg],
                    capture_output=True,
                )
                self.assertEqual(m_xpc.call_args[0][0], ["/bin/ls", "-l", str(target_arg)])
                self.assertIsNotNone(r_bytes)
                self.assertEqual(r_bytes.returncode, refusal_code)
                self.assertEqual(r_bytes.stdout, b"")
                self.assertEqual(r_bytes.stderr, b"Command rejected by policy")

                r_merged = self.sw._run_via_privileged_helper(
                    ["/bin/ls"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                self.assertIsNotNone(r_merged)
                self.assertEqual(r_merged.stdout, "Command rejected by policy")
                self.assertIsNone(r_merged.stderr)

                r_uncaptured = self.sw._run_via_privileged_helper(["/bin/ls"])
                self.assertIsNotNone(r_uncaptured)
                self.assertIsNone(r_uncaptured.stdout)
                self.assertIsNone(r_uncaptured.stderr)

                with self.assertRaises(subprocess.CalledProcessError) as ctx:
                    self.sw._run_via_privileged_helper(
                        ["/bin/ls"],
                        capture_output=True,
                        text=True,
                        check=True,
                    )
                self.assertEqual(ctx.exception.returncode, refusal_code)
                self.assertEqual(ctx.exception.stderr, "Command rejected by policy")

                # Verify run_as_root returns/raises refusal directly without admin fallback
                exe = Path(self._tmp.name) / "allowed-check"
                exe.write_text("", encoding="utf-8")
                with (
                    mock.patch.object(self.sw.os, "geteuid", return_value=501),
                    mock.patch.object(self.sw, "_run_via_authorization_services") as m_auth,
                ):
                    refused = self.sw.run_as_root([str(exe)], capture_output=True, text=True)
                    self.assertEqual(refused.returncode, refusal_code)
                    self.assertEqual(refused.stderr, "Command rejected by policy")
                    m_auth.assert_not_called()


@unittest.skipUnless(sys.platform == "darwin", "macOS libxpc required")
class TestDarwinXpcLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self.sw = _load_subprocess_wrapper_standalone()
        logging.disable(logging.CRITICAL)

    def tearDown(self) -> None:
        logging.disable(logging.NOTSET)

    def test_multithreaded_unavailable_service_teardown(self) -> None:
        def _one_call(_idx: int) -> str:
            status, payload = self.sw._xpc_send_request(
                ["/bin/echo", "ping"],
                stdin_bytes=None,
                merge_stderr=False,
                capture_stdout=True,
                capture_stderr=True,
                timeout=1.0,
                service_name="com.bridgepatcher.nonexistent.test",
                mach_flags=0,
            )
            self.assertEqual(status, "unavailable")
            self.assertIsNone(payload)
            return status

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_one_call, range(200)))
        self.assertEqual(len(results), 200)

    def test_inprocess_anonymous_xpc_roundtrip_refusal_and_watchdog_timeout(self) -> None:
        rt = self.sw._load_xpc()
        lib = rt["lib"]

        lib.xpc_connection_create.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
        lib.xpc_connection_create.restype = ctypes.c_void_p
        lib.xpc_endpoint_create.argtypes = [ctypes.c_void_p]
        lib.xpc_endpoint_create.restype = ctypes.c_void_p
        lib.xpc_connection_create_from_endpoint.argtypes = [ctypes.c_void_p]
        lib.xpc_connection_create_from_endpoint.restype = ctypes.c_void_p
        lib.xpc_dictionary_create_reply.argtypes = [ctypes.c_void_p]
        lib.xpc_dictionary_create_reply.restype = ctypes.c_void_p
        lib.xpc_dictionary_set_int64.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int64]
        lib.xpc_dictionary_set_int64.restype = None
        lib.xpc_connection_send_message.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.xpc_connection_send_message.restype = None
        lib.xpc_retain.argtypes = [ctypes.c_void_p]
        lib.xpc_retain.restype = ctypes.c_void_p

        type_conn = ctypes.addressof(ctypes.c_void_p.in_dll(lib, "_xpc_type_connection"))
        kept_peers = []
        hung_msgs = []

        @self.sw._XPC_EVENT_CALLBACK
        def _peer_handler(_blk_ptr, msg_ptr):
            if not msg_ptr or lib.xpc_get_type(msg_ptr) != rt["type_dict"]:
                return
            cmd_bytes = lib.xpc_dictionary_get_string(msg_ptr, b"command") or b""
            peer = kept_peers[-1]
            if cmd_bytes == b"/hang":
                lib.xpc_retain(msg_ptr)
                hung_msgs.append(msg_ptr)
                return
            reply = lib.xpc_dictionary_create_reply(msg_ptr)
            if cmd_bytes == b"/refuse":
                lib.xpc_dictionary_set_int64(reply, b"helper_error", 171)
                lib.xpc_dictionary_set_int64(reply, b"exit_code", 171)
                lib.xpc_dictionary_set_int64(reply, b"termination_signal", 0)
                lib.xpc_dictionary_set_bool(reply, b"timed_out", False)
                lib.xpc_dictionary_set_string(reply, b"error_message", b"Too many arguments")
            else:
                lib.xpc_dictionary_set_int64(reply, b"helper_error", 0)
                lib.xpc_dictionary_set_int64(reply, b"exit_code", 0)
                lib.xpc_dictionary_set_int64(reply, b"termination_signal", 0)
                lib.xpc_dictionary_set_bool(reply, b"timed_out", False)
                out_data = b"ok:" + cmd_bytes
                lib.xpc_dictionary_set_data(reply, b"stdout", out_data, len(out_data))
            lib.xpc_connection_send_message(peer, reply)
            lib.xpc_release(reply)

        peer_blk = self.sw._XPCBlockLiteral(
            rt["global_block_isa"],
            self.sw._BLOCK_IS_GLOBAL | self.sw._BLOCK_HAS_SIGNATURE,
            0,
            _peer_handler,
            ctypes.pointer(rt["block_desc"]),
        )

        @self.sw._XPC_EVENT_CALLBACK
        def _listener_handler(_blk_ptr, peer_ptr):
            if peer_ptr and lib.xpc_get_type(peer_ptr) == type_conn:
                lib.xpc_retain(peer_ptr)
                kept_peers.append(peer_ptr)
                lib.xpc_connection_set_event_handler(peer_ptr, ctypes.byref(peer_blk))
                lib.xpc_connection_activate(peer_ptr)

        listener_blk = self.sw._XPCBlockLiteral(
            rt["global_block_isa"],
            self.sw._BLOCK_IS_GLOBAL | self.sw._BLOCK_HAS_SIGNATURE,
            0,
            _listener_handler,
            ctypes.pointer(rt["block_desc"]),
        )
        _XPC_TEST_SERVER_KEEPALIVE.append((peer_blk, listener_blk, _peer_handler, _listener_handler))

        listener = lib.xpc_connection_create(None, None)
        lib.xpc_connection_set_event_handler(listener, ctypes.byref(listener_blk))
        lib.xpc_connection_activate(listener)
        endpoint = lib.xpc_endpoint_create(listener)

        orig_create_mach = lib.xpc_connection_create_mach_service
        try:
            lib.xpc_connection_create_mach_service = (
                lambda _svc, _q, _flags: lib.xpc_connection_create_from_endpoint(endpoint)
            )

            for idx in range(50):
                st, pl = self.sw._xpc_send_request(["/bin/echo", str(idx)], None, False, True, True, 2.0)
                self.assertEqual(st, "ok")
                self.assertIsNotNone(pl)
                self.assertEqual(pl["stdout"], b"ok:/bin/echo")

            st_ref, pl_ref = self.sw._xpc_send_request(["/refuse"], None, False, True, True, 2.0)
            self.assertEqual(st_ref, "ok")
            self.assertIsNotNone(pl_ref)
            self.assertEqual(pl_ref["helper_error"], 171)
            self.assertEqual(pl_ref["error_message"], "Too many arguments")

            orig_timer = self.sw.threading.Timer
            self.sw.threading.Timer = lambda _iv, fn, kwargs=None: orig_timer(0.15, fn, kwargs=kwargs)
            try:
                t0 = time.monotonic()
                st_to, pl_to = self.sw._xpc_send_request(["/hang"], None, False, True, True, 0.05)
                elapsed = time.monotonic() - t0
                self.assertEqual(st_to, "timeout")
                self.assertIsNone(pl_to)
                self.assertLess(elapsed, 2.0)
            finally:
                self.sw.threading.Timer = orig_timer
        finally:
            lib.xpc_connection_create_mach_service = orig_create_mach
            for msg in hung_msgs:
                lib.xpc_release(msg)
            for peer in kept_peers:
                lib.xpc_connection_cancel(peer)
                lib.xpc_release(peer)
            lib.xpc_connection_cancel(listener)
            lib.xpc_release(endpoint)
            lib.xpc_release(listener)

    def test_rapid_process_exit_during_teardown(self) -> None:
        code = (
            f"import concurrent.futures, sys; sys.path.insert(0, {str(REPO_ROOT)!r}); "
            "from tests.test_subprocess_wrapper import _load_subprocess_wrapper_standalone; "
            "sw = _load_subprocess_wrapper_standalone(); "
            "pool = concurrent.futures.ThreadPoolExecutor(4); "
            "list(pool.map(lambda _: sw._xpc_send_request(['/bin/true'], None, False, True, True, 0.5, 'com.bp.none', 0), range(20))); "
            "pool.shutdown(wait=True)"
        )
        for _ in range(3):
            res = subprocess.run([sys.executable, "-c", code], capture_output=True, timeout=15)
            self.assertEqual(res.returncode, 0, f"Child exited {res.returncode}: {res.stderr!r}")


if __name__ == "__main__":
    unittest.main()
