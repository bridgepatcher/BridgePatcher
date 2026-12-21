"""
safari_tls_data.py: TLS and HTTP/2 handshake of the real Safari, for support/network_handler.py

Captured from the Safari installed on a GitHub Actions macOS runner by
.github/scripts/safari_tls_fingerprint.py (update-user-agents workflow), which rewrites
SAFARI_TLS below whenever a newer Safari is available. Don't edit it by hand.

SAFARI_TLS is None until the first capture: network_handler.py then uses curl_cffi's
built-in Safari profile. Otherwise:
    safari_version:  Safari version the handshake was captured from
    accept_encoding: Safari's Accept-Encoding (curl decodes the body itself)
    fingerprint:     fields of curl_cffi.fingerprints.Fingerprint
    captured:        date of the capture
"""

SAFARI_TLS = None
