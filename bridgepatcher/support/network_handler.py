"""
network_handler.py: Library dedicated to Network Handling tasks including downloading files
Refactored: Thread-safe, non-blocking shutdown, and full diagnostic logging preserved.
"""

import os
import ssl
import time
import http.client
import requests
import urllib3
import logging
import enum
import hashlib
import subprocess
import tempfile
from typing import Optional, Tuple
from pathlib import Path
from urllib.parse import urlsplit
from . import utilities
from .. import constants
from ..datasets import safari_tls_data

# Every request goes out with the same Safari user agent, ending in BridgePatcher/<version>,
# including the AppleDB catalog (sucatalog/products_appledb.py), the T2 Wi-Fi firmware
# download (support/t2_wifi_firmware.py) and every web view in the GUI (set_web_view_user_agent()).
# .github/scripts/update_user_agents.py keeps the browser version current.
USER_AGENT = f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3 Safari/605.1.15/BridgePatcher/{constants.Constants().patcher_version}"

SAFARI_USER_AGENT = USER_AGENT

# Every HTTPS request is sent with the TLS and HTTP/2 handshake of Safari (curl_cffi), to match the
# user agent above: bot protection (Cloudflare, Akamai, ...) can tell Python's own TLS client apart
# from a browser by its handshake alone (its JA3/JA4 fingerprint), whatever the User-Agent says.
# Certificates are verified as usual. Python's own TLS client is only used without curl_cffi, for
# requests curl_cffi can't send the same way, and for hosts Safari's handshake can't connect to.
# The handshake is the one captured from the real Safari (datasets/safari_tls_data.py, kept current
# by the update-user-agents workflow); before the first capture, curl_cffi's built-in Safari profile.
BROWSER_TLS_TARGET = "safari"
# libcurl error codes for certificate problems (CURLE_PEER_FAILED_VERIFICATION, CURLE_SSL_CACERT_BADFILE)
_CURL_CERTIFICATE_ERRORS = (60, 77)
# Hosts Safari's handshake couldn't connect to, which get Python's TLS client from then on
_PYTHON_TLS_HOSTS = set()
_browser_tls_missing_logged = False
_browser_tls_profile = None


def _get_browser_tls_profile() -> Tuple[object, Optional[str]]:
    """
    (impersonate, accept_encoding) for curl_cffi: the captured Safari fingerprint, or the built-in profile
    """
    global _browser_tls_profile

    if _browser_tls_profile is not None:
        return _browser_tls_profile
    _browser_tls_profile = (BROWSER_TLS_TARGET, None)
    data = safari_tls_data.SAFARI_TLS
    if data:
        try:
            from curl_cffi.fingerprints import Fingerprint
            _browser_tls_profile = (Fingerprint(**data["fingerprint"]), data["accept_encoding"] or None)
            logging.info(f"- Using the TLS handshake captured from Safari {data['safari_version']}")
        except (ImportError, TypeError, KeyError) as error:
            logging.warning(f"- Can't use the captured Safari TLS handshake ({error}), using curl_cffi's built-in Safari profile")
    return _browser_tls_profile


class _BrowserTLSStream:
    """
    File-like body of a curl_cffi response, for requests.Response.raw

    The body is read lazily, so streamed downloads stay streamed. Network errors
    while reading are raised as requests exceptions, like urllib3's.
    """

    def __init__(self, session, response) -> None:
        self._session  = session
        self._response = response
        self._chunks   = response.iter_content()
        self._buffer   = b""
        self.closed    = False

    def read(self, amt: int | None = None, **kwargs) -> bytes:
        from curl_cffi import CurlError
        from curl_cffi.requests.exceptions import RequestException

        try:
            while not self.closed and (amt is None or len(self._buffer) < amt):
                chunk = next(self._chunks, None)
                if chunk is None:
                    self.close()
                    break
                self._buffer += chunk
        except (CurlError, RequestException) as error:
            self.close()
            raise requests.exceptions.ConnectionError(f"Safari TLS transfer failed: {error}") from error

        if amt is None:
            data, self._buffer = self._buffer, b""
        else:
            data, self._buffer = self._buffer[:amt], self._buffer[amt:]
        return data

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self._response.close()
        self._session.close()


class BrowserTLSAdapter(requests.adapters.HTTPAdapter):
    """
    HTTPAdapter that sends requests with Safari's TLS handshake

    Everything else (redirects, cookies, exceptions, the Response object) stays
    requests' own, so callers don't need to know which handshake was used.
    """

    def send(self, request: requests.PreparedRequest, stream: bool = False, timeout=None, verify=True, cert=None, proxies=None) -> requests.Response:
        global _browser_tls_missing_logged

        host = (urlsplit(request.url).hostname or "").lower()
        if host not in _PYTHON_TLS_HOSTS and self._can_send_browser_tls(request, timeout, cert):
            try:
                return self._send_browser_tls(request, timeout, verify, proxies)
            except ImportError as error:
                if not _browser_tls_missing_logged:
                    _browser_tls_missing_logged = True
                    logging.warning(f"- curl_cffi is not available ({error}), using Python's TLS handshake")
            except requests.exceptions.SSLError:
                raise
            except requests.exceptions.ConnectionError as error:
                logging.warning(f"- Safari TLS handshake to {host} failed ({error}), using Python's TLS handshake for this host")
                _PYTHON_TLS_HOSTS.add(host)

        return super().send(request, stream=stream, timeout=timeout, verify=verify, cert=cert, proxies=proxies)

    @staticmethod
    def _can_send_browser_tls(request: requests.PreparedRequest, timeout, cert) -> bool:
        """
        Whether curl_cffi can send this request exactly as requests would
        """
        if cert is not None:
            return False
        if request.body is not None and not isinstance(request.body, (bytes, str)):
            return False  # a file or generator body can only be read once, so no retry with Python's TLS
        if timeout is None or isinstance(timeout, (int, float)):
            return True
        return isinstance(timeout, tuple) and len(timeout) == 2 and None not in timeout

    def _send_browser_tls(self, request: requests.PreparedRequest, timeout, verify, proxies) -> requests.Response:
        """
        Send request with Safari's TLS and HTTP/2 handshake and wrap the answer in a requests.Response

        Raises ImportError without curl_cffi, and requests' own exceptions for network errors.
        """
        from curl_cffi import CurlError
        from curl_cffi import requests as browser_tls

        # curl decodes the body itself, so it sets Accept-Encoding; the transfer runs in
        # stream mode, where curl_cffi's timeouts are stall timeouts, like requests' read timeout
        headers = {key: value for key, value in request.headers.items() if key.lower() not in ("accept-encoding", "connection", "content-length")}
        proxy = requests.utils.select_proxy(request.url, proxies) if proxies else None

        impersonate, accept_encoding = _get_browser_tls_profile()
        options = {"accept_encoding": accept_encoding} if accept_encoding else {}
        session = browser_tls.Session(impersonate=impersonate)
        try:
            curl_response = session.request(
                request.method, request.url,
                headers=headers,
                data=request.body,
                timeout=timeout,
                verify=verify,
                proxy=proxy,
                allow_redirects=False,  # requests follows redirects itself, through this adapter again
                stream=True,
                **options,
            )
        except CurlError as error:
            session.close()
            if getattr(error, "code", None) in _CURL_CERTIFICATE_ERRORS:
                raise requests.exceptions.SSLError(f"Safari TLS handshake: {error}", request=request) from error
            raise requests.exceptions.ConnectionError(f"Safari TLS handshake: {error}", request=request) from error
        except Exception as error:
            session.close()
            raise requests.exceptions.ConnectionError(f"Safari TLS handshake: {error}", request=request) from error

        response = requests.Response()
        response.status_code = curl_response.status_code
        response.reason      = getattr(curl_response, "reason", "")
        response.url         = request.url
        response.request     = request
        response.connection  = self
        response.raw         = _BrowserTLSStream(session, curl_response)
        response.headers     = requests.structures.CaseInsensitiveDict()
        for key, value in curl_response.headers.multi_items():
            response.headers[key] = f"{response.headers[key]}, {value}" if key in response.headers else value
        if response.headers.pop("Content-Encoding", None):
            # The length is the compressed one, the body is already decoded
            response.headers.pop("Content-Length", None)
        response.encoding = requests.utils.get_encoding_from_headers(response.headers)
        return response


# Apple's root certificates (Apple Root CA, G2, G3) as macOS ships them. The System Roots
# keychain is part of the sealed system volume, so nothing on the Mac can swap them.
APPLE_ROOT_KEYCHAIN = "/System/Library/Keychains/SystemRootCertificates.keychain"
_apple_root_ca_bundle = None


def apple_root_ca_bundle() -> Optional[str]:
    """
    Path of a PEM file with Apple's root certificates, for verify= on requests to Apple
    services whose certificates chain to Apple Root CA (e.g. gdmf.apple.com), which certifi
    doesn't include. Written once per run to a private temporary folder.
    Returns None if the certificates can't be read (the caller then uses macOS's own curl).
    """
    global _apple_root_ca_bundle

    if _apple_root_ca_bundle and Path(_apple_root_ca_bundle).is_file():
        return _apple_root_ca_bundle
    try:
        result = subprocess.run(
            ["/usr/bin/security", "find-certificate", "-a", "-c", "Apple Root CA", "-p", APPLE_ROOT_KEYCHAIN],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        logging.warning(f"- Could not read Apple's root certificates: {error}")
        return None
    pem = result.stdout
    if result.returncode != 0 or b"-----BEGIN CERTIFICATE-----" not in pem:
        logging.warning(f"- Could not read Apple's root certificates (security exited with {result.returncode})")
        return None

    path = Path(tempfile.mkdtemp(prefix="bridgepatcher-apple-roots-"), "AppleRootCA.pem")
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as bundle:
        bundle.write(pem)
    _apple_root_ca_bundle = str(path)
    return _apple_root_ca_bundle


def new_session() -> requests.Session:
    """
    requests.Session with the app's user agent and Safari's TLS handshake (BrowserTLSAdapter)

    requests.Session isn't thread-safe: code running in its own threads creates its own session.
    """
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    session.mount("https://", BrowserTLSAdapter())
    return session


SESSION = new_session()


def set_web_view_user_agent(web_view, name: str) -> None:
    """
    Give a wx.html2.WebView Safari's user agent instead of the plain WebKit one

    Call it before the first page loads. name is only used in the log.
    """
    if not web_view.SetUserAgent(SAFARI_USER_AGENT):
        logging.warning(f"- Could not set the {name} user agent, using the web view's default")


def open_web_link(url: str, name: str) -> None:
    """
    Open a link clicked in a wx.html2.WebView in the default browser

    Only https links are handed to Launch Services, never unencrypted http,
    file: or app URL schemes, since the page may come from the internet.
    name is only used in the log.
    """
    try:
        scheme = urlsplit(url).scheme
    except ValueError:
        scheme = ""
    if scheme != "https":
        logging.warning(f"- Not opening link from the {name}: {url}")
        return
    # /usr/bin/open instead of webbrowser.open(), see gui_install_oc.py
    try:
        subprocess.run(["/usr/bin/open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        logging.warning(f"Could not open {url} in the browser ({error}), please open it manually")

class DownloadStatus(enum.Enum):
    INACTIVE:    str = "Inactive"
    DOWNLOADING: str = "Downloading"
    ERROR:       str = "Error"
    COMPLETE:    str = "Complete"

class NetworkUtilities:
    def __init__(self, url: str = None) -> None:
        self.url = url or "https://github.com"

    def verify_network_connection(self) -> bool:
        try:
            SESSION.head(self.url, timeout=5, allow_redirects=True)
            return True
        except (requests.exceptions.Timeout, requests.exceptions.TooManyRedirects,
                requests.exceptions.ConnectionError, requests.exceptions.HTTPError):
            return False

    def validate_link(self) -> bool:
        try:
            response = SESSION.head(self.url, timeout=5, allow_redirects=True)
            response.raise_for_status()
            return True
        except (requests.exceptions.Timeout, requests.exceptions.TooManyRedirects,
                requests.exceptions.ConnectionError, requests.exceptions.HTTPError):
            return False

    def get(self, url: str, **kwargs) -> requests.Response:
        try:
            return SESSION.get(url, **kwargs)
        except (requests.exceptions.Timeout, requests.exceptions.TooManyRedirects,
                requests.exceptions.ConnectionError, requests.exceptions.HTTPError) as error:
            logging.warning(f"Error calling requests.get: {error}")
            return requests.Response()

    def post(self, url: str, **kwargs) -> requests.Response:
        try:
            return SESSION.post(url, **kwargs)
        except (requests.exceptions.Timeout, requests.exceptions.TooManyRedirects,
                requests.exceptions.ConnectionError, requests.exceptions.HTTPError) as error:
            logging.warning(f"Error calling requests.post: {error}")
            return requests.Response()

class DownloadObject:
    # A single stalled socket read or mid-stream TCP reset (common on
    # swcdn.apple.com over multi-GB transfers and on cross-border links to
    # GitHub's CDN) should not discard an otherwise-healthy download.
    # MAX_DOWNLOAD_RETRIES bounds *consecutive* failures that make no forward
    # progress; any resume that advances past the previous high-water mark
    # resets the consecutive counter, bounded overall by MAX_TOTAL_RESUMES.
    MAX_DOWNLOAD_RETRIES = 5
    MAX_TOTAL_RESUMES = 250
    RETRY_BACKOFF_BASE_SECONDS = 3
    PROGRESS_RESUME_WAIT_SECONDS = 1
    CHUNK_SIZE = 64 * 1024
    STREAM_TIMEOUT = (15, 30)

    def __init__(self, url: str, path: str, checksum_algo: Optional["hashlib._Hash"] = None,
                 fallback_url: Optional[str] = None, fallback_headers: Optional[dict] = None) -> None:
        """
        Parameters:
            url (str): URL to download
            path (str): Where to save the file
            checksum_algo: hashlib object fed with every downloaded byte
            fallback_url (str): Second URL serving the same bytes, switched to (resuming
                where the first one stopped) after a zero-progress failure of the first one.
                For GitHub release assets this is the API asset URL, see
                updates.release_asset_api_url().
            fallback_headers (dict): Extra request headers for fallback_url
        """
        try:
            self.url = url
            self.fallback_url = fallback_url
            self.fallback_headers = dict(fallback_headers or {})
            self._active_url = url
            self._active_headers: dict = {}
            self._range_validator: Optional[str] = None
            self.status = DownloadStatus.INACTIVE
            self.error_msg = ""
            self.filename = self._get_filename()
            self.filepath = Path(path)
            self.total_file_size = 0.0
            self.downloaded_file_size = 0.0
            self.start_time = time.time()
            self.error = False
            self.should_stop = False
            self.download_complete = False
            self.has_network = self._detect_network()
            self._checksum_algo_name: Optional[str] = getattr(checksum_algo, "name", None) if checksum_algo is not None else None
            self._checksum_storage = checksum_algo
            self.checksum = None
            if self.has_network:
                self._populate_file_size()
        except Exception as e:
            logging.error("Wir haben einen Problem, einige Aktualisierungsparametern zu setzen")
            logging.error("We have an issue to set some update parameters")
            logging.exception("Stack Trace:")
            logging.info("Bitte suchen Sie manuell nach Updates.")
            logging.info("Please check for updates manually.")


    def _detect_network(self) -> bool:
        """
        Whether the server(s) of this download can be reached at all

        Checks the host (e.g. https://github.com/), not the file's own URL. A file URL
        can be slow to answer without the network being down: github.com's
        ".../releases/download/..." redirect regularly takes 10 seconds or more, and
        sometimes answers 504. A HEAD of it with a 5 second timeout failed, so the
        download was refused with "No network connection detected before download"
        even though everything else worked. Slow or failing file URLs are handled by
        the retries in _download() instead.
        """
        for url in (self.url, self.fallback_url):
            if not url:
                continue
            parts = urlsplit(url)
            if not parts.scheme or not parts.netloc:
                continue
            if NetworkUtilities(f"{parts.scheme}://{parts.netloc}/").verify_network_connection():
                return True
        return False

    @staticmethod
    def _is_transient_http_error(error: Exception) -> bool:
        """
        Server-side or rate-limit errors (5xx, 408, 429) that are worth retrying
        """
        response = getattr(error, "response", None)
        status = getattr(response, "status_code", None)
        return isinstance(status, int) and (status >= 500 or status in (408, 429))

    def _is_retryable_http_error(self, error: requests.exceptions.HTTPError) -> bool:
        if self._is_transient_http_error(error):
            return True
        # An unauthenticated api.github.com fallback URL can return 403 when the
        # IP's 60 req/hr quota is exhausted; switching back to the primary URL
        # avoids failing the whole download.
        response = getattr(error, "response", None)
        status = getattr(response, "status_code", None)
        return status == 403 and bool(self.fallback_url) and self._active_url == self.fallback_url and self.url != self.fallback_url

    def _switch_to_fallback(self) -> bool:
        """
        Alternate between primary and fallback download URLs when one stalls
        """
        if not self.fallback_url or self.fallback_url == self.url:
            return False
        self._range_validator = None
        if self._active_url != self.fallback_url:
            logging.warning(f"Wechsle zur alternativen Download-Adresse: {self.fallback_url}")
            logging.warning(f"Switching to the alternative download URL: {self.fallback_url}")
            self._active_url = self.fallback_url
            self._active_headers = dict(self.fallback_headers)
            return True
        logging.warning(f"Wechsle zurück zur primären Download-Adresse: {self.url}")
        logging.warning(f"Switching back to the primary download URL: {self.url}")
        self._active_url = self.url
        self._active_headers = {}
        return True

    @staticmethod
    def _parse_content_range(header: Optional[str]) -> Optional[Tuple[int, Optional[int]]]:
        """
        Parse an RFC 9110 byte Content-Range header into (start, total).
        Returns None if the header is missing or malformed.
        """
        if not header:
            return None
        text = header.strip()
        if not text.lower().startswith("bytes "):
            return None
        range_part, sep, total_part = text[6:].strip().partition("/")
        if not sep or "-" not in range_part:
            return None
        start_str, _, end_str = range_part.partition("-")
        if not (start_str.isdigit() and end_str.isdigit()):
            return None
        start = int(start_str)
        end = int(end_str)
        if end < start:
            return None
        if total_part == "*":
            return start, None
        if not total_part.isdigit():
            return None
        total = int(total_part)
        if end >= total:
            return None
        return start, total

    @staticmethod
    def _parse_unsatisfiable_total(header: Optional[str]) -> Optional[int]:
        """
        Parse total size from a 416 Content-Range header (e.g. 'bytes */12345').
        """
        if not header:
            return None
        text = header.strip()
        if not text.lower().startswith("bytes "):
            return None
        range_part, sep, total_part = text[6:].strip().partition("/")
        if sep and range_part.strip() == "*" and total_part.isdigit():
            return int(total_part)
        return None

    def _reset_download_state(self, unlink_file: bool = False) -> None:
        self.downloaded_file_size = 0.0
        self._range_validator = None
        if self._checksum_algo_name:
            self._checksum_storage = hashlib.new(self._checksum_algo_name)
        elif self._checksum_storage is not None:
            self._checksum_storage = self._checksum_storage.__class__()
        if unlink_file:
            try:
                if self.filepath.exists():
                    self.filepath.unlink()
            except OSError:
                pass

    def _sleep_interruptible(self, seconds: float) -> None:
        deadline = time.monotonic() + seconds
        while not self.should_stop and time.monotonic() < deadline:
            time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))

    # --- RESTORED DIAGNOSTIC/HELPER METHODS ---
    def _get_filename(self) -> str:
        """
        Get the filename from the URL

        Returns:
            str: Filename
        """
        # Diagnostic: Log the result to ensure URL parsing isn't failing
        # due to unexpected URL structures
        filename = Path(self.url).name
        logging.debug(f"Resolved filename from URL: {filename}")
        return filename

    def _populate_file_size(self) -> None:
        """
        Get the file size of the file to be downloaded

        If unable to get file size, set to zero.
        Uses a HEAD request to identify the Content-Length header.
        """
        logging.info(f"Probieren, zu ermitteln der Datei-Größe für: {self.url}")
        logging.debug(f"Attempting to determine file size for: {self.url}")

        try:
            # We use SESSION (global) for consistency with your original code
            # Timeout is strictly defined to prevent hanging during the check.
            # 10s (rather than the previous 5s) gives a HEAD + cross-host redirect
            # (e.g. github.com -> release-assets.githubusercontent.com) more slack
            # on higher-latency or slower links before we give up on a real size.
            result = SESSION.head(self.url, allow_redirects=True, timeout=10)
            # An error page's Content-Length (e.g. 0 for a 504) is not the file's size
            result.raise_for_status()

            if 'Content-Length' in result.headers:
                self.total_file_size = float(result.headers['Content-Length'])
                logging.info(f"Datei-Größe bestätigt: {self.total_file_size} bytes")
                logging.info(f"File size confirmed: {self.total_file_size} bytes")
            else:
                # This provides the diagnostic insight you need—did the server
                # actually return a length or is it missing?
                logging.warning(f"Content-Length-Header fehlt für {self.url}")
                logging.warning(f"Content-Length header missing for {self.url}")
                raise Exception("Content-Length missing from headers")

        except Exception as e:
            # Diagnostic: Now you will know if the file size failed due to
            # a network timeout or an unexpected response
            logging.error(f"Beim Ermitteln der Datei-Größe ist ein Fehler aufgetreten für {self.url}: {str(e)}")
            logging.error(f"Error determining file size for {self.url}: {str(e)}")
            logging.error("Die Gesamtdateigröße wird auf 0,0 zurückgesetzt.")
            logging.error("Defaulting total_file_size to 0.0")
            self.total_file_size = 0.0
            # NOTE: with total_file_size == 0.0, get_percent() permanently returns
            # -1, so the UI (gui_download.py) falls back to an indeterminate,
            # continuously-pulsing progress bar for the entire download, with no
            # ETA and no percentage ever shown - easy to mistake for a hung/looping
            # download even though bytes may still be arriving underneath. Flag
            # this loudly so it is unambiguous in the log which code path is active.
            logging.warning(
                "total_file_size could not be determined - the download UI will show "
                "an indeterminate/pulsing progress bar instead of a percentage for this file."
            )

    def get_percent(self) -> float:
        if self.total_file_size == 0.0:
            return -1
        return min(self.downloaded_file_size / self.total_file_size * 100, 100.0)

    def get_speed(self) -> float:
        elapsed = time.time() - self.start_time
        return self.downloaded_file_size / elapsed if elapsed > 0 else 0

    def get_time_remaining(self) -> float:
        if self.total_file_size == 0.0: return -1
        speed = self.get_speed()
        return -1 if speed <= 0 else (self.total_file_size - self.downloaded_file_size) / speed

    def is_active(self) -> bool: return self.status == DownloadStatus.DOWNLOADING

    # --- STABILIZED CORE ---
    def stop(self) -> None:
        """Non-blocking signal. No longer waits for thread."""
        self.should_stop = True

    def download(self, display_progress: bool = False, spawn_thread: bool = True) -> None:
        """Call this from your UI. If spawn_thread is False, it runs synchronously."""
        # Set status synchronously before the worker thread is scheduled, so callers
        # polling is_active() right after this call never see the pre-thread INACTIVE
        # state and mistake "not started yet" for "failed".
        self.status = DownloadStatus.DOWNLOADING
        if spawn_thread:
            import threading
            threading.Thread(target=self._download, args=(display_progress,), daemon=True).start()
        else:
            self._download(display_progress)

    def _download(self, display_progress: bool = False) -> None:
        """
        Download with full diagnostic tracing.
        """
        utilities.disable_sleep_while_running()
        self.status = DownloadStatus.DOWNLOADING
        logging.info(f"Herunterladen wird gestartet: URL={self.url}, Target={self.filepath}")
        logging.info(f"Initiating download: URL={self.url}, Target={self.filepath}")

        try:
            # Stage 1: Network Check
            # Only a hint: if the pre-check failed, the download is still attempted
            # (with retries), so a slow pre-check can't block a working download.
            if not self.has_network:
                self.has_network = self._detect_network()
            if not self.has_network:
                logging.warning("Netzwerkprüfung fehlgeschlagen, versuche den Download trotzdem")
                logging.warning("Network pre-check failed, attempting the download anyway")

            # Stage 2: Filesystem Check
            if not self._prepare_working_directory(self.filepath):
                raise IOError(f"Could not prepare working directory: {self.error_msg}")

            # Stage 3: Request Execution with progress-aware HTTP Range resume.
            # Transient mid-stream drops that made net forward progress reset the
            # consecutive failure counter so large downloads survive repeated TCP
            # resets on slow or cross-border links, while zero-progress failures
            # still terminate after MAX_DOWNLOAD_RETRIES attempts.
            consecutive_failures = 0
            total_resumes = 0
            high_water_mark = 0.0
            while True:
                if self.should_stop:
                    raise InterruptedError("Download manually aborted.")
                try:
                    self._download_stream()
                    break
                except (
                    requests.exceptions.Timeout,
                    requests.exceptions.ConnectionError,
                    requests.exceptions.ChunkedEncodingError,
                    requests.exceptions.ContentDecodingError,
                    requests.exceptions.HTTPError,
                    urllib3.exceptions.HTTPError,
                    http.client.HTTPException,
                    ssl.SSLError,
                ) as transient_error:
                    if self.should_stop:
                        raise
                    if isinstance(transient_error, requests.exceptions.HTTPError) and not self._is_retryable_http_error(transient_error):
                        raise

                    if self.downloaded_file_size > high_water_mark:
                        high_water_mark = self.downloaded_file_size
                        consecutive_failures = 0
                        total_resumes += 1
                        if total_resumes > self.MAX_TOTAL_RESUMES:
                            logging.error(f"Maximale Anzahl an Fortsetzungen ({self.MAX_TOTAL_RESUMES}) erreicht, gebe auf.")
                            logging.error(f"Exhausted maximum resumes ({self.MAX_TOTAL_RESUMES}), giving up.")
                            raise
                        wait = self.PROGRESS_RESUME_WAIT_SECONDS
                        logging.warning(
                            f"Verbindung beim Herunterladen unterbrochen (Fortsetzung {total_resumes}/{self.MAX_TOTAL_RESUMES}), "
                            f"setze in {wait}s bei Byte {int(self.downloaded_file_size)} fort: {transient_error}"
                        )
                        logging.warning(
                            f"Connection interrupted while downloading (resume {total_resumes}/{self.MAX_TOTAL_RESUMES}), "
                            f"resuming in {wait}s from byte {int(self.downloaded_file_size)}: {transient_error}"
                        )
                    else:
                        consecutive_failures += 1
                        if consecutive_failures > self.MAX_DOWNLOAD_RETRIES:
                            logging.error(f"Maximale Anzahl an Wiederholungsversuchen ({self.MAX_DOWNLOAD_RETRIES}) erreicht, gebe auf.")
                            logging.error(f"Exhausted maximum retries ({self.MAX_DOWNLOAD_RETRIES}), giving up.")
                            raise
                        # Only alternate URLs on zero-progress failures so mid-stream
                        # resumes on a working primary URL do not burn api.github.com's
                        # unauthenticated hourly rate limit.
                        switched = self._switch_to_fallback()
                        wait = 1 if switched else min(self.RETRY_BACKOFF_BASE_SECONDS * (2 ** (consecutive_failures - 1)), 30)
                        logging.warning(
                            f"Netzwerkfehler beim Herunterladen (Versuch {consecutive_failures}/{self.MAX_DOWNLOAD_RETRIES}), "
                            f"setze in {wait}s bei Byte {int(self.downloaded_file_size)} fort: {transient_error}"
                        )
                        logging.warning(
                            f"Transient network error while downloading (attempt {consecutive_failures}/{self.MAX_DOWNLOAD_RETRIES}), "
                            f"resuming in {wait}s from byte {int(self.downloaded_file_size)}: {transient_error}"
                        )
                    self._sleep_interruptible(wait)

            # The retry/resume refactor above updates the running hash incrementally
            # in _download_stream(), but never finalized it into self.checksum - so
            # this stayed None forever and every _validate_installer() comparison
            # against the expected checksum failed unconditionally, even for a
            # perfectly good download. Finalize it here, once, after a full success.
            if self._checksum_storage:
                self.checksum = self._checksum_storage.hexdigest()

            self.download_complete = True
            self.status = DownloadStatus.COMPLETE
            logging.info(f"Herunterladen vollständig abgeschlossen: {self.filename}")
            logging.info(f"Successfully finished download: {self.filename}")

        except Exception as e:
            self.error = True
            self.error_msg = str(e)
            self.status = DownloadStatus.ERROR

            # CRITICAL: This will log the entire stack trace (file, line number, and function)
            # You will no longer have to guess where the crash occurred.
            logging.info("FATALES FEHLER WÄHREND HERUNTERLADEN:")
            logging.exception(f"FATAL DOWNLOAD ERROR: {self.url} | Error: {self.error_msg}")

        finally:
            # NOTE: status is intentionally NOT overwritten here anymore - it was
            # unconditionally reset to COMPLETE even after the except block above
            # had just set it to ERROR, silently erasing the failure for any caller
            # that inspects .status instead of .error/.download_complete.
            utilities.enable_sleep_after_running()
            logging.info("Netzwerkressourcen freigegeben und Energiespareinstellungen wiederhergestellt.")
            logging.info("Network resources released and sleep settings restored.")

    def _download_stream(self) -> None:
        """
        Opens the network stream and writes chunks to disk.

        If bytes have already been written from a previous attempt, resumes
        via a Range header instead of restarting the file from scratch.
        Raises the underlying exception on any network problem or user
        abort - the caller in _download() decides whether that's worth
        retrying.
        """
        logging.info("Netzwerkstream wird geöffnet...")
        logging.info("Opening network stream...")
        logging.debug("Opening network stream...")

        headers = dict(self._active_headers)
        offset = int(self.downloaded_file_size)
        mode = 'wb'
        if offset > 0:
            headers['Range'] = f"bytes={offset}-"
            if self._range_validator:
                headers['If-Range'] = self._range_validator
            mode = 'ab'

        # Talk to the session directly here (rather than through
        # NetworkUtilities.get, which swallows connection/timeout errors
        # into an empty Response) so transient failures surface as real
        # exceptions that the retry loop in _download() can catch.
        logging.info(f"Download-Adresse: {self._active_url}")
        logging.info(f"Download URL: {self._active_url}")
        with SESSION.get(self._active_url, stream=True, timeout=self.STREAM_TIMEOUT, headers=headers) as response:
            if response.status_code == 416 and offset > 0:
                unsatisfiable_total = self._parse_unsatisfiable_total(response.headers.get("Content-Range"))
                if unsatisfiable_total is not None and offset == unsatisfiable_total:
                    if self.total_file_size == 0.0:
                        self.total_file_size = float(unsatisfiable_total)
                    return
                if self.total_file_size > 0 and offset == int(self.total_file_size):
                    return
                logging.warning(
                    f"HTTP 416 bei Byte {offset} (Content-Range: {response.headers.get('Content-Range')}), "
                    "starte Download von vorn."
                )
                logging.warning(
                    f"HTTP 416 at byte {offset} (Content-Range: {response.headers.get('Content-Range')}), "
                    "restarting download from byte 0."
                )
                self._reset_download_state(unlink_file=True)
                raise requests.exceptions.ConnectionError(
                    f"HTTP 416 Range Not Satisfiable at offset {offset}"
                )

            # 200 = full response, 206 = partial/resumed response.
            if response.status_code not in (200, 206):
                raise requests.exceptions.HTTPError(f"HTTP Status Code {response.status_code}", response=response)

            compressed = bool(response.headers.get("Content-Encoding"))
            validator = response.headers.get("ETag") or response.headers.get("Last-Modified")
            if response.status_code != 206 or validator:
                self._range_validator = validator

            if response.status_code == 206:
                parsed = self._parse_content_range(response.headers.get("Content-Range"))
                if parsed is None or parsed[0] != offset:
                    logging.warning(
                        f"Unerwarteter Content-Range-Header ({response.headers.get('Content-Range')}) "
                        f"für Offset {offset}, starte Download neu."
                    )
                    logging.warning(
                        f"Unexpected Content-Range header ({response.headers.get('Content-Range')}) "
                        f"for offset {offset}, restarting download from byte 0."
                    )
                    self._reset_download_state(unlink_file=True)
                    raise requests.exceptions.ConnectionError(
                        f"Unexpected Content-Range header: {response.headers.get('Content-Range')}"
                    )
                if parsed[1] is not None:
                    if self.total_file_size > 0 and parsed[1] != int(self.total_file_size):
                        logging.warning(
                            f"Dateigröße hat sich während des Downloads geändert "
                            f"({int(self.total_file_size)} -> {parsed[1]}), starte neu."
                        )
                        logging.warning(
                            f"Remote file size changed during download "
                            f"({int(self.total_file_size)} -> {parsed[1]}), restarting from byte 0."
                        )
                        self.total_file_size = float(parsed[1])
                        self._reset_download_state(unlink_file=True)
                        raise requests.exceptions.ConnectionError("Remote file size changed during resume")
                    if self.total_file_size == 0.0:
                        self.total_file_size = float(parsed[1])
                        logging.info(f"File size from the download response: {self.total_file_size} bytes")
            else:
                if offset > 0:
                    # Server ignored our Range request (or If-Range detected a
                    # changed file) and is resending from byte 0.
                    logging.warning("Server hat Range-Anfrage ignoriert, Download wird neu gestartet.")
                    logging.warning("Server ignored Range request, restarting download from scratch.")
                    mode = 'wb'
                    self._reset_download_state()
                    self._range_validator = validator
                # The size pre-check (HEAD) can fail on a slow redirect; the GET's own
                # Content-Length still gives the size so the progress bar shows a percentage.
                if not compressed and "Content-Length" in response.headers:
                    try:
                        cl = float(response.headers["Content-Length"])
                        if cl > 0 and (self.total_file_size == 0.0 or offset > 0):
                            self.total_file_size = cl
                            logging.info(f"File size from the download response: {self.total_file_size} bytes")
                    except ValueError:
                        pass

            expected_response_length: Optional[int] = None
            if not compressed and "Content-Length" in response.headers:
                try:
                    expected_response_length = int(response.headers["Content-Length"])
                except ValueError:
                    expected_response_length = None

            bytes_this_response = 0
            with open(self.filepath, mode) as file:
                for chunk in response.iter_content(chunk_size=self.CHUNK_SIZE):
                    if self.should_stop:
                        logging.warning(f"Herunterladen gestoppt von Benutzer auf {self.downloaded_file_size} bytes.")
                        logging.warning(f"Download stopped by user at {self.downloaded_file_size} bytes.")
                        raise InterruptedError("Download manually aborted.")

                    if chunk:
                        file.write(chunk)
                        chunk_len = len(chunk)
                        bytes_this_response += chunk_len
                        self.downloaded_file_size += chunk_len
                        if self._checksum_storage:
                            self._checksum_storage.update(chunk)
                file.flush()

            # Catch silent mid-stream TCP FIN truncation that urllib3/requests
            # might otherwise treat as a clean EOF.
            if not compressed:
                if self.total_file_size > 0:
                    if self.downloaded_file_size < self.total_file_size:
                        raise requests.exceptions.ConnectionError(
                            f"Incomplete transfer: received {int(self.downloaded_file_size)} of {int(self.total_file_size)} bytes"
                        )
                    if self.downloaded_file_size > self.total_file_size:
                        self._reset_download_state(unlink_file=True)
                        raise requests.exceptions.ConnectionError(
                            f"Corrupt transfer size: exceeded expected {int(self.total_file_size)} bytes"
                        )
                elif expected_response_length is not None and bytes_this_response < expected_response_length:
                    raise requests.exceptions.ConnectionError(
                        f"Incomplete response: received {bytes_this_response} of {expected_response_length} bytes"
                    )

    def _prepare_working_directory(self, path: Path) -> bool:
        try:
            if path.exists(): path.unlink()
            path.parent.mkdir(parents=True, exist_ok=True)
            return True
        except Exception as e:
            self.error_msg = str(e)
            return False
