"""
curl_impersonate.py: curl-impersonate for the installer packages' scripts

The installer packages' scripts check the published checksums and look for newer releases
online. Like the app (support/network_handler.py), they send those requests with Safari's
TLS and HTTP/2 handshake: with curl-impersonate (https://github.com/lexiforest/curl-impersonate,
MIT), which the packages carry next to their scripts. Where it can't run (its macOS builds
need macOS 11 or later) or can't complete the handshake, the scripts use macOS's own curl.

The handshake is the one captured from the real Safari (datasets/safari_tls_data.py), or
curl-impersonate's newest built-in Safari profile before the first capture. Only the
handshake: the scripts send their own headers.

Both architectures are downloaded from the pinned release, checked against the SHA-256s
below, and merged into one universal2 binary with lipo.
"""

import shlex
import hashlib
import tarfile
import tempfile
import subprocess

from pathlib import Path

from bridgepatcher.datasets import safari_tls_data
from bridgepatcher.support import network_handler


VERSION = "v2.4.2"
RELEASE_URL = f"https://github.com/lexiforest/curl-impersonate/releases/download/{VERSION}"
# SHA-256 of the release archives
ARCHIVES = {
    "x86_64": (f"curl-impersonate-{VERSION}.x86_64-macos.tar.gz", "02d96d9a5ffd6f0a62431a9a69add5183a640eb90405064f8eb85f9f534cb5c0"),
    "arm64":  (f"curl-impersonate-{VERSION}.arm64-macos.tar.gz",  "9ee558d645486781105c97195bb261540339f40b2275fdb416b29718f537f6ee"),
}
BINARY_NAME = "curl-impersonate"
# Newest Safari profile of this release (bin/curl_safari270). ":no": the handshake only,
# without the profile's default headers.
BUILTIN_SAFARI_TARGET = "safari270:no"

_TLS_MIN_VERSION_FLAGS = {"1.0": "--tlsv1.0", "1.1": "--tlsv1.1", "1.2": "--tlsv1.2", "1.3": "--tlsv1.3"}


def safari_tls_arguments() -> list:
    """
    curl-impersonate arguments for Safari's TLS and HTTP/2 handshake
    """
    data = safari_tls_data.SAFARI_TLS
    if not data:
        return ["--impersonate", BUILTIN_SAFARI_TARGET]

    fp = data["fingerprint"]
    arguments = [
        _TLS_MIN_VERSION_FLAGS[fp["tls_version"]],
        "--ciphers", ":".join(fp["tls_ciphers"]),
        "--curves", ":".join(fp["tls_supported_groups"]),
        "--signature-hashes", ":".join(fp["tls_signature_hashes"]),
        "--tls-extension-order", "-".join(e for e in fp["tls_extension_order"].split("-") if e != "21"),
        "--tls-key-shares-limit", str(fp["tls_key_shares_limit"]),
        "--http2",
        "--http2-settings", fp["http2_settings"],
        "--http2-pseudo-headers-order", fp["http2_pseudo_headers_order"],
        "--http2-window-update", str(fp["http2_window_update"]),
    ]
    if fp["tls_cert_compression"]:
        arguments += ["--cert-compression", ",".join(fp["tls_cert_compression"])]
    if fp["tls_record_size_limit"] is not None:
        arguments += ["--tls-record-size-limit", str(fp["tls_record_size_limit"])]
    if fp["tls_delegated_credentials"]:
        arguments += ["--tls-delegated-credentials", ":".join(fp["tls_delegated_credentials"])]
    for key, flag in (("tls_grease", "--tls-grease"), ("tls_signed_cert_timestamps", "--tls-signed-cert-timestamps"),
                      ("tls_session_ticket", "--tls-session-ticket"), ("tls_alps", "--alps"),
                      ("tls_use_new_alps_codepoint", "--tls-use-new-alps-codepoint"),
                      ("tls_permute_extensions", "--tls-permute-extensions")):
        if fp.get(key):
            arguments.append(flag)
    if fp["http2_no_priority"]:
        arguments.append("--http2-no-priority")
    else:
        if fp["http2_stream_weight"] is not None:
            arguments += ["--http2-stream-weight", str(fp["http2_stream_weight"])]
        if fp["http2_stream_exclusive"] is not None:
            arguments += ["--http2-stream-exclusive", str(fp["http2_stream_exclusive"])]
    return arguments


def safari_tls_shell_arguments() -> str:
    """safari_tls_arguments(), quoted for a zsh script"""
    return " ".join(shlex.quote(argument) for argument in safari_tls_arguments())


def build_universal_binary(output_directory: Path) -> Path:
    """
    Download, verify and merge curl-impersonate into output_directory/curl-impersonate (universal2)
    """
    work = Path(tempfile.mkdtemp(prefix="curl-impersonate-"))
    slices = []
    for arch, (archive_name, expected_sha256) in ARCHIVES.items():
        archive = work / archive_name
        with network_handler.SESSION.get(f"{RELEASE_URL}/{archive_name}", stream=True, timeout=(15, 60)) as response:
            response.raise_for_status()
            with open(archive, "wb") as file:
                for chunk in response.iter_content(1024 * 1024):
                    file.write(chunk)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if digest != expected_sha256:
            raise RuntimeError(f"{archive_name}: SHA-256 {digest} doesn't match the pinned {expected_sha256}")

        extract = work / arch
        extract.mkdir()
        with tarfile.open(archive, "r:gz") as tar:
            member = tar.getmember(BINARY_NAME)
            if not member.isfile():
                raise RuntimeError(f"{archive_name}: {BINARY_NAME} is not a regular file")
            tar.extract(member, extract, filter="data")
        slices.append(extract / BINARY_NAME)

    output_directory.mkdir(parents=True, exist_ok=True)
    binary = output_directory / BINARY_NAME
    subprocess.run(["/usr/bin/lipo", "-create", "-output", str(binary), *map(str, slices)], check=True)
    binary.chmod(0o755)
    architectures = subprocess.run(["/usr/bin/lipo", "-archs", str(binary)], check=True,
                                   capture_output=True, text=True).stdout.split()
    if sorted(architectures) != ["arm64", "x86_64"]:
        raise RuntimeError(f"{binary} has the architectures {architectures}, expected arm64 and x86_64")
    return binary
