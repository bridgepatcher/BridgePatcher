"""
safari_tls_fingerprint.py: Capture the real Safari's TLS and HTTP/2 handshake for BridgePatcher

BridgePatcher sends every HTTPS request with Safari's TLS and HTTP/2 handshake (curl_cffi, see
bridgepatcher/support/network_handler.py). curl_cffi's built-in Safari profiles lag behind
Safari, so the update-user-agents workflow records the handshake of the Safari installed on a
macOS runner and stores it in bridgepatcher/datasets/safari_tls_data.py, which the app uses
instead of the built-in profile.

    python3 safari_tls_fingerprint.py needs-capture
        prints "true" when the latest stable Safari (Apple's release notes, as in
        update_user_agents.py) is newer than the one in the dataset

    python3 safari_tls_fingerprint.py capture --out fingerprint.json [--browser safari]
        starts a local HTTPS server with its own certificate authority, opens it in Safari
        and records Safari's ClientHello and its first HTTP/2 request. --browser curl_cffi
        connects with curl_cffi's built-in Safari profile instead (for testing off macOS).
        On macOS the certificate authority is trusted in the System keychain (sudo), and
        removed again afterwards.

    python3 safari_tls_fingerprint.py write-dataset fingerprint.json [--summary body.md]
        validates a capture and writes it to the dataset if its Safari version is newer
        than the one there (never downgrades)

Nothing from the capture is run: the dataset is a plain Python literal, written from
checked values only (numbers, names from fixed tables, printable header text).
"""

import argparse
import datetime
import json
import os
import platform
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(os.environ.get("ROOT_DIR", Path(__file__).resolve().parents[2]))
DATASET = ROOT / "bridgepatcher" / "datasets" / "safari_tls_data.py"
SAFARI_APP = "/Applications/Safari.app"
CAPTURE_PATH = "/bridgepatcher-tls-capture"
CAPTURE_TIMEOUT = 120
COMMAND_TIMEOUT = 60

# IANA TLS registries (names as BoringSSL / curl-impersonate expect them)
CIPHER_SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", 0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256", 0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
}
SUPPORTED_GROUPS = {
    0x0017: "P-256", 0x0018: "P-384", 0x0019: "P-521", 0x001D: "X25519",
    0x11EC: "X25519MLKEM768", 0x6399: "X25519Kyber768Draft00",
}
SIGNATURE_ALGORITHMS = {
    0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512",
    0x0203: "ecdsa_sha1", 0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384",
    0x0806: "rsa_pss_rsae_sha512", 0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384",
    0x0601: "rsa_pkcs1_sha512", 0x0201: "rsa_pkcs1_sha1", 0x0807: "ed25519",
}
CERT_COMPRESSION = {1: "zlib", 2: "brotli", 3: "zstd"}
TLS_VERSIONS = {0x0301: "1.0", 0x0302: "1.1", 0x0303: "1.2", 0x0304: "1.3"}
# Extensions curl-impersonate can send (extension order is also an allowlist)
KNOWN_EXTENSIONS = {0, 5, 10, 11, 13, 16, 17, 18, 21, 23, 27, 28, 34, 35, 41, 43, 45, 49, 50, 51, 17513, 17613, 65037, 65281}
# HTTP/2 pseudo-headers, as curl-impersonate writes their order
PSEUDO_HEADERS = {":method": "m", ":authority": "a", ":scheme": "s", ":path": "p"}
# Request headers that belong to the request, not to the browser
REQUEST_SPECIFIC_HEADERS = {"host", "cookie", "user-agent", "accept-encoding", "content-length"}
HEADER_VALUE_RE = re.compile(r"^[\x20-\x7e]{0,512}$")
HEADER_NAME_RE = re.compile(r"^[a-z0-9-]{1,64}$")
VERSION_RE = re.compile(r"^\d+(?:\.\d+){0,2}$")


def vtuple(version: str) -> tuple:
    return tuple(int(part) for part in version.split("."))


def is_grease(value: int) -> bool:
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


# ---------------------------------------------------------------------------- ClientHello

def _u16_list(data: bytes, length_size: int = 2) -> list:
    length = int.from_bytes(data[:length_size], "big")
    body = data[length_size:length_size + length]
    return [int.from_bytes(body[i:i + 2], "big") for i in range(0, len(body) - 1, 2)]


def parse_client_hello(record: bytes) -> dict:
    """
    Parse a TLS ClientHello (one or more handshake records) into the values a fingerprint needs
    """
    handshake = b""
    offset = 0
    while offset + 5 <= len(record):
        content_type, _, length = struct.unpack(">BHH", record[offset:offset + 5])
        if content_type != 22:
            break
        handshake += record[offset + 5:offset + 5 + length]
        offset += 5 + length
    if len(handshake) < 4 or handshake[0] != 1:
        raise ValueError("Not a TLS ClientHello")
    body = handshake[4:4 + int.from_bytes(handshake[1:4], "big")]

    pos = 2 + 32
    pos += 1 + body[pos]                                        # session ID
    cipher_length = int.from_bytes(body[pos:pos + 2], "big")
    ciphers = [int.from_bytes(body[pos + 2 + i:pos + 4 + i], "big") for i in range(0, cipher_length, 2)]
    pos += 2 + cipher_length
    pos += 1 + body[pos]                                        # compression methods
    extensions_end = pos + 2 + int.from_bytes(body[pos:pos + 2], "big")
    pos += 2

    extensions = []
    data = {}
    while pos + 4 <= extensions_end:
        ext_type, ext_length = struct.unpack(">HH", body[pos:pos + 4])
        extensions.append(ext_type)
        data[ext_type] = body[pos + 4:pos + 4 + ext_length]
        pos += 4 + ext_length

    key_shares = []
    if 51 in data:
        shares = data[51][2:]
        while len(shares) >= 4:
            group, length = struct.unpack(">HH", shares[:4])
            key_shares.append(group)
            shares = shares[4 + length:]

    return {
        "ciphers": ciphers,
        "extensions": extensions,
        "supported_groups": _u16_list(data[10]) if 10 in data else [],
        "signature_algorithms": _u16_list(data[13]) if 13 in data else [],
        "supported_versions": _u16_list(data[43], 1) if 43 in data else [],
        "cert_compression": _u16_list(data[27], 1) if 27 in data else [],
        "delegated_credentials": _u16_list(data[34]) if 34 in data else [],
        "record_size_limit": int.from_bytes(data[28], "big") if 28 in data else None,
        "key_shares": key_shares,
    }


# ---------------------------------------------------------------------------- HTTP/2

def _read_exact(conn, length: int) -> bytes:
    data = b""
    while len(data) < length:
        chunk = conn.recv(length - len(data))
        if not chunk:
            raise ConnectionError("Connection closed during HTTP/2 capture")
        data += chunk
    return data


def capture_http2(conn) -> dict:
    """
    Read the client's HTTP/2 preface, SETTINGS, WINDOW_UPDATE and first request, then answer it
    """
    import hpack

    if _read_exact(conn, 24) != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
        raise ValueError("No HTTP/2 connection preface")
    # Our own SETTINGS first, so the client sends its request
    conn.sendall(struct.pack(">I", 0)[1:] + bytes([4, 0]) + struct.pack(">I", 0))

    result = {"settings": None, "window_update": 0, "headers": None, "priority": None}
    block, stream = b"", None
    while result["headers"] is None:
        header = _read_exact(conn, 9)
        length = int.from_bytes(header[:3], "big")
        frame_type, flags, stream_id = header[3], header[4], int.from_bytes(header[5:9], "big") & 0x7FFFFFFF
        payload = _read_exact(conn, length)
        if frame_type == 4 and not flags & 0x1 and result["settings"] is None:      # SETTINGS
            pairs = [struct.unpack(">HI", payload[i:i + 6]) for i in range(0, len(payload), 6)]
            result["settings"] = ";".join(f"{key}:{value}" for key, value in pairs)
            conn.sendall(bytes([0, 0, 0, 4, 1]) + struct.pack(">I", 0))          # ACK
        elif frame_type == 8 and stream_id == 0:                                   # WINDOW_UPDATE
            result["window_update"] = int.from_bytes(payload[:4], "big") & 0x7FFFFFFF
        elif frame_type == 1:                                                      # HEADERS
            stream = stream_id
            if flags & 0x8:                                                        # PADDED
                payload = payload[1:len(payload) - payload[0]]
            if flags & 0x20:                                                       # PRIORITY
                dependency = int.from_bytes(payload[:4], "big")
                result["priority"] = {"exclusive": dependency >> 31, "weight": payload[4] + 1}
                payload = payload[5:]
            block = payload
            if flags & 0x4:
                result["headers"] = hpack.Decoder().decode(block, raw=False)
        elif frame_type == 9 and stream_id == stream:                              # CONTINUATION
            block += payload
            if flags & 0x4:
                result["headers"] = hpack.Decoder().decode(block, raw=False)

    body = b"<!doctype html><title>BridgePatcher</title>Captured. You can close this window."
    headers = hpack.Encoder().encode([(":status", "200"), ("content-type", "text/html"), ("content-length", str(len(body)))])
    conn.sendall(len(headers).to_bytes(3, "big") + bytes([1, 0x4]) + struct.pack(">I", stream) + headers)
    conn.sendall(len(body).to_bytes(3, "big") + bytes([0, 0x1]) + struct.pack(">I", stream) + body)
    return result


# ---------------------------------------------------------------------------- Capture server

def _make_certificates(workdir: Path) -> tuple:
    """A certificate authority and a localhost certificate it signed, as Safari requires them"""
    openssl = shutil.which("openssl") or "/usr/bin/openssl"
    ca_key, ca_cert = workdir / "ca.key", workdir / "ca.pem"
    key, csr, cert, ext = workdir / "localhost.key", workdir / "localhost.csr", workdir / "localhost.pem", workdir / "ext.cnf"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
                    "-keyout", str(ca_key), "-out", str(ca_cert), "-subj", "/CN=BridgePatcher TLS capture CA"],
                   check=True, capture_output=True)
    subprocess.run([openssl, "req", "-newkey", "rsa:2048", "-nodes", "-sha256", "-keyout", str(key),
                    "-out", str(csr), "-subj", "/CN=localhost"], check=True, capture_output=True)
    ext.write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
                   "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n")
    subprocess.run([openssl, "x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
                    "-CAcreateserial", "-sha256", "-days", "2", "-extfile", str(ext), "-out", str(cert)],
                   check=True, capture_output=True)
    return ca_cert, cert, key


def _serve_once(listener, context, result: dict) -> None:
    """Accept connections until one carries a ClientHello and an HTTP/2 request for CAPTURE_PATH"""
    while "http2" not in result:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        try:
            conn.settimeout(15)
            peeked = b""
            for _ in range(50):
                peeked = conn.recv(65536, socket.MSG_PEEK)
                if len(peeked) >= 5 and len(peeked) >= 5 + int.from_bytes(peeked[3:5], "big"):
                    break
                time.sleep(0.05)
            hello = parse_client_hello(peeked)
            tls = context.wrap_socket(conn, server_side=True)
            if tls.selected_alpn_protocol() != "h2":
                result.setdefault("errors", []).append("The client didn't negotiate HTTP/2")
                tls.close()
                continue
            http2 = capture_http2(tls)
            path = dict(http2["headers"]).get(":path", "")
            if path.startswith(CAPTURE_PATH):
                result["client_hello"], result["http2"] = hello, http2
            time.sleep(0.5)
            tls.close()
        except Exception as error:  # a preconnect, favicon or aborted connection: wait for the next
            result.setdefault("errors", []).append(f"{type(error).__name__}: {error}")
            conn.close()


def _safari_version() -> str:
    output = subprocess.run(["/usr/bin/defaults", "read", f"{SAFARI_APP}/Contents/Info", "CFBundleShortVersionString"],
                            check=True, capture_output=True, text=True).stdout.strip()
    if not VERSION_RE.match(output):
        raise ValueError(f"Unexpected Safari version: {output!r}")
    return output


def _run(step: str, command: list, required: bool = True) -> None:
    """
    Run a macOS command that may wait for a dialog nobody can answer on a runner

    Not subprocess.run(timeout=...): it kills the command and waits for it, but sudo runs as
    root and can't be killed from here, so it would wait forever.
    """
    print(f"{step}...", flush=True)
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL)
    try:
        code = process.wait(COMMAND_TIMEOUT)
        problem = f"exit code {code}" if code else ""
    except subprocess.TimeoutExpired:
        problem = f"no answer within {COMMAND_TIMEOUT} seconds, probably waiting for a dialog"
    if not problem:
        return
    if required:
        raise RuntimeError(f"{step} failed: {problem}")
    print(f"::warning::{step} failed: {problem}", flush=True)


def capture(browser: str) -> dict:
    workdir = Path(tempfile.mkdtemp(prefix="safari-tls-"))
    ca_cert, cert, key = _make_certificates(workdir)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    context.set_alpn_protocols(["h2", "http/1.1"])

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    url = f"https://localhost:{port}{CAPTURE_PATH}"

    result = {}
    thread = threading.Thread(target=_serve_once, args=(listener, context, result), daemon=True)
    thread.start()

    trusted = False
    try:
        if browser == "safari":
            version = _safari_version()
            _run("Trusting the capture's certificate authority",
                 ["/usr/bin/sudo", "/usr/bin/security", "add-trusted-cert", "-d", "-r", "trustRoot",
                  "-k", "/Library/Keychains/System.keychain", str(ca_cert)])
            trusted = True
            _run(f"Opening Safari {version}", ["/usr/bin/open", "-a", SAFARI_APP, url])
            os_version = platform.mac_ver()[0]
        else:
            from curl_cffi import requests as browser_tls
            version, os_version = "test", "test"
            with browser_tls.Session(impersonate=browser) as session:
                session.get(url, verify=str(ca_cert), timeout=30)
        thread.join(CAPTURE_TIMEOUT)
    finally:
        listener.close()
        if browser == "safari":
            # Only warnings: a cleanup problem must not lose a finished capture
            _run("Quitting Safari", ["/usr/bin/osascript", "-e", 'quit app "Safari"'], required=False)
            if trusted:
                _run("Removing the capture's certificate authority",
                     ["/usr/bin/sudo", "/usr/bin/security", "remove-trusted-cert", "-d", str(ca_cert)], required=False)
        shutil.rmtree(workdir, ignore_errors=True)

    if "http2" not in result:
        errors = "; ".join(result.get("errors", [])) or "no connection"
        raise RuntimeError(f"No HTTP/2 request from {browser} within {CAPTURE_TIMEOUT} seconds ({errors})")
    return {"safari_version": version, "os_version": os_version,
            "client_hello": result["client_hello"], "http2": result["http2"]}


# ---------------------------------------------------------------------------- Fingerprint

def _name(table: dict, value: int, what: str) -> str:
    if value not in table:
        raise ValueError(f"Unknown {what} 0x{value:04x}: add it to the table in safari_tls_fingerprint.py "
                         f"once curl_cffi supports it")
    return table[value]


def build_fingerprint(capture_data: dict) -> dict:
    """
    Turn a capture into curl_cffi Fingerprint fields (plus accept_encoding for the request)
    """
    hello, http2 = capture_data["client_hello"], capture_data["http2"]
    ciphers = [c for c in hello["ciphers"] if not is_grease(c)]
    extensions = [e for e in hello["extensions"] if not is_grease(e)]
    unknown = [e for e in extensions if e not in KNOWN_EXTENSIONS]
    if unknown:
        raise ValueError(f"Unknown TLS extensions {unknown}: curl-impersonate can't send them")
    versions = [v for v in hello["supported_versions"] if not is_grease(v)]

    headers = [(name.lower(), value) for name, value in http2["headers"]]
    pseudo = "".join(PSEUDO_HEADERS[name] for name, _ in headers if name.startswith(":"))
    regular = [(name, value) for name, value in headers if not name.startswith(":")]
    for name, value in regular:
        if not HEADER_NAME_RE.match(name) or not HEADER_VALUE_RE.match(value):
            raise ValueError(f"Unexpected header {name!r}")
    accept_encoding = dict(regular).get("accept-encoding", "")

    fingerprint = {
        "client": "safari",
        "client_version": capture_data["safari_version"],
        "os": "macos",
        "os_version": capture_data["os_version"],
        "http_version": "v2",
        "tls_version": TLS_VERSIONS[min(versions)] if versions else "1.2",
        "tls_ciphers": [_name(CIPHER_SUITES, c, "cipher suite") for c in ciphers],
        "tls_alpn": 16 in extensions,
        "tls_alps": 17513 in extensions or 17613 in extensions,
        "tls_use_new_alps_codepoint": 17613 in extensions,
        "tls_cert_compression": [_name(CERT_COMPRESSION, c, "certificate compression") for c in hello["cert_compression"]],
        "tls_signature_hashes": [_name(SIGNATURE_ALGORITHMS, s, "signature algorithm") for s in hello["signature_algorithms"] if not is_grease(s)],
        "tls_key_shares_limit": len([g for g in hello["key_shares"] if not is_grease(g)]),
        "tls_supported_groups": [_name(SUPPORTED_GROUPS, g, "group") for g in hello["supported_groups"] if not is_grease(g)],
        "tls_session_ticket": 35 in extensions,
        "tls_extension_order": "-".join(str(e) for e in extensions),
        "tls_delegated_credentials": [_name(SIGNATURE_ALGORITHMS, s, "signature algorithm") for s in hello["delegated_credentials"]],
        "tls_record_size_limit": hello["record_size_limit"],
        "tls_grease": any(is_grease(v) for v in hello["ciphers"] + hello["extensions"]),
        "tls_signed_cert_timestamps": 18 in extensions,
        "tls_permute_extensions": False,
        "headers": {name: value for name, value in regular if name not in REQUEST_SPECIFIC_HEADERS},
        "header_order": ",".join(name for name, _ in regular),
        "http2_settings": http2["settings"] or "",
        "http2_window_update": int(http2["window_update"]),
        "http2_pseudo_headers_order": pseudo,
        "http2_stream_weight": http2["priority"]["weight"] if http2["priority"] else None,
        "http2_stream_exclusive": http2["priority"]["exclusive"] if http2["priority"] else None,
        "http2_no_priority": http2["priority"] is None,
    }
    if 65037 in extensions:
        fingerprint["tls_ech"] = "grease"
    if not fingerprint["http2_settings"] or len(pseudo) != 4:
        raise ValueError("Incomplete HTTP/2 capture")
    return {"safari_version": capture_data["safari_version"], "accept_encoding": accept_encoding, "fingerprint": fingerprint}


# ---------------------------------------------------------------------------- Dataset

def read_dataset() -> dict:
    """The dataset's SAFARI_TLS value, read without importing the app"""
    import ast
    tree = ast.parse(DATASET.read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "SAFARI_TLS" for t in node.targets):
            return ast.literal_eval(node.value)
    raise ValueError(f"No SAFARI_TLS in {DATASET}")


def write_dataset(data: dict) -> None:
    text = DATASET.read_text()
    start = text.index("SAFARI_TLS = ")
    literal = json.dumps(data, indent=4, sort_keys=False)
    literal = literal.replace(": true", ": True").replace(": false", ": False").replace(": null", ": None")
    DATASET.write_text(text[:start] + "SAFARI_TLS = " + literal + "\n")


def latest_safari() -> str:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import update_user_agents
    return update_user_agents.latest_safari()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("needs-capture")
    cap = sub.add_parser("capture")
    cap.add_argument("--out", required=True)
    cap.add_argument("--browser", default="safari")
    write = sub.add_parser("write-dataset")
    write.add_argument("capture")
    write.add_argument("--summary")
    args = parser.parse_args()

    if args.command == "needs-capture":
        current = (read_dataset() or {}).get("safari_version")
        latest = latest_safari()
        print("true" if not current or vtuple(latest) > vtuple(current) else "false")
        return 0

    if args.command == "capture":
        data = capture(args.browser)
        Path(args.out).write_text(json.dumps(data, indent=2))
        print(f"Captured the TLS and HTTP/2 handshake of {args.browser} {data['safari_version']}")
        return 0

    capture_data = json.loads(Path(args.capture).read_text())
    if not VERSION_RE.match(str(capture_data.get("safari_version", ""))):
        raise ValueError("Capture has no valid Safari version")
    new = build_fingerprint(capture_data)
    current = read_dataset() or {}
    lines = []
    if current.get("safari_version") and vtuple(new["safari_version"]) <= vtuple(current["safari_version"]):
        lines.append(f"- Safari TLS handshake: the runner's Safari {new['safari_version']} isn't newer than "
                     f"the stored {current['safari_version']}, kept")
    else:
        new["captured"] = datetime.date.today().isoformat()
        write_dataset(new)
        lines.append(f"- Safari TLS handshake: {current.get('safari_version') or 'none (curl_cffi built-in)'} "
                     f"→ {new['safari_version']} (captured from the real Safari on a macOS runner)")
    print("\n".join(lines))
    if args.summary:
        with open(args.summary, "a") as summary:
            summary.write("\n" + "\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
