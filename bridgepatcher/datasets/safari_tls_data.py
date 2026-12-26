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

SAFARI_TLS = {
    "safari_version": "27.3.1",
    "accept_encoding": "gzip, deflate, br, zstd",
    "fingerprint": {
        "client": "safari",
        "client_version": "27.3.1",
        "os": "macos",
        "os_version": "26.7.3",
        "http_version": "v2",
        "tls_version": "1.2",
        "tls_ciphers": [
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_RSA_WITH_AES_256_CBC_SHA",
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
            "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
        ],
        "tls_alpn": True,
        "tls_alps": False,
        "tls_use_new_alps_codepoint": False,
        "tls_cert_compression": [
            "zlib"
        ],
        "tls_signature_hashes": [
            "ecdsa_secp256r1_sha256",
            "rsa_pss_rsae_sha256",
            "rsa_pkcs1_sha256",
            "ecdsa_secp384r1_sha384",
            "rsa_pss_rsae_sha384",
            "rsa_pss_rsae_sha384",
            "rsa_pkcs1_sha384",
            "rsa_pss_rsae_sha512",
            "rsa_pkcs1_sha512",
            "rsa_pkcs1_sha1"
        ],
        "tls_key_shares_limit": 2,
        "tls_supported_groups": [
            "X25519MLKEM768",
            "X25519",
            "P-256",
            "P-384",
            "P-521"
        ],
        "tls_session_ticket": False,
        "tls_extension_order": "0-23-65281-10-11-16-5-13-18-51-45-43-27",
        "tls_delegated_credentials": [],
        "tls_record_size_limit": None,
        "tls_grease": True,
        "tls_signed_cert_timestamps": True,
        "tls_permute_extensions": False,
        "headers": {
            "sec-fetch-dest": "document",
            "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "sec-fetch-site": "none",
            "sec-fetch-mode": "navigate",
            "accept-language": "en-US,en;q=0.9",
            "priority": "u=0, i"
        },
        "header_order": "sec-fetch-dest,user-agent,accept,sec-fetch-site,sec-fetch-mode,accept-language,priority,accept-encoding",
        "http2_settings": "2:0;3:100;4:2097152;9:1",
        "http2_window_update": 10420225,
        "http2_pseudo_headers_order": "msap",
        "http2_stream_weight": None,
        "http2_stream_exclusive": None,
        "http2_no_priority": True
    },
    "captured": "2026-12-26"
}
