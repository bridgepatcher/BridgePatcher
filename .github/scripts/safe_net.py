#!/usr/bin/env python3
"""Requests to websites nobody here controls, and running programs on what comes from them, for the
typosquat watches.

open_url() is urllib.request.urlopen() for addresses chosen by someone else (lookalike websites, their
redirects, scripts and downloads):
  - it only connects to public addresses, checked on the address it connects to, so neither a redirect nor
    a DNS answer that changes in between can lead it into the runner's own network
  - it only speaks HTTP and HTTPS (urllib also follows redirects to ftp:// by default)
  - the whole answer has to arrive within a deadline: a socket timeout alone starts again with every byte,
    so a website could keep a scan waiting for hours by sending one now and then
clean_env() is the environment for programs that handle such files: without this workflow's tokens."""

import http.client
import ipaddress
import os
import socket
import threading
import time
import urllib.parse
import urllib.request
import weakref

# Public by its number, but Azure's (GitHub's runners) internal service address
CLOUD_INTERNAL = {"168.63.129.16"}
PAGE_DEADLINE = 45
# Variables clean_env() leaves out: tokens, and the files that change the rest of the job
SECRET_ENV = ("GH_TOKEN", "GITHUB_TOKEN", "TYPOSQUAT_PAT", "BRAVE_SEARCH_API_KEY", "BRAVE_API_KEY",
              "GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE")


class NotPublic(OSError):
    """The address isn't a public one, so it isn't connected to."""


def is_public(ip):
    try:
        address = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return False
    address = getattr(address, "ipv4_mapped", None) or address
    return address.is_global and not address.is_multicast and str(address) not in CLOUD_INTERNAL


def public_addresses(host, port):
    """getaddrinfo()'s results for host that are public. Raises NotPublic when it only has others."""
    found = [info for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM) if is_public(info[4][0])]
    if not found:
        raise NotPublic(f"{host} doesn't lead to a public address")
    return found


def _connect(address, timeout=None, source_address=None):
    """socket.create_connection() to public addresses only."""
    error = None
    for family, kind, proto, _name, target in public_addresses(*address):
        sock = socket.socket(family, kind, proto)
        try:
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(target)
            return sock
        except OSError as e:
            error = e
            sock.close()
    raise error


# ---------------------------------------------------------------- deadline --
# One thread ends the connections that are past their deadline: (when, weak reference to the socket)
_open, _lock, _started = [], threading.Lock(), []


def _end_late():
    while True:
        time.sleep(0.5)
        now = time.monotonic()
        with _lock:
            late = [ref for when, ref in _open if when <= now]
            _open[:] = [(when, ref) for when, ref in _open if when > now and ref() is not None]
        for ref in late:
            sock = ref()
            if sock is not None:
                try:
                    # Not SSLSocket.shutdown(), which takes the TLS state away from the thread that's reading
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)
                except OSError:
                    continue  # it's closed already


def _limit(sock, deadline):
    with _lock:
        _open.append((time.monotonic() + deadline, weakref.ref(sock)))
        if not _started:
            _started.append(True)
            threading.Thread(target=_end_late, daemon=True).start()


def _guarded(base, deadline):
    class Connection(base):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._create_connection = _connect

        def connect(self):
            super().connect()
            _limit(self.sock, deadline)
    return Connection


class _HTTP(urllib.request.HTTPHandler):
    def __init__(self, deadline):
        super().__init__()
        self._deadline = deadline

    def http_open(self, req):
        return self.do_open(_guarded(http.client.HTTPConnection, self._deadline), req)


class _HTTPS(urllib.request.HTTPSHandler):
    def __init__(self, deadline, context):
        super().__init__(context=context)
        self._deadline = deadline

    def https_open(self, req):
        return self.do_open(_guarded(http.client.HTTPSConnection, self._deadline), req, context=self._context)


def open_url(req, timeout=15, context=None, deadline=PAGE_DEADLINE):
    """urlopen() for an address someone else chose (see above). deadline: seconds for each answer."""
    opener = urllib.request.OpenerDirector()
    for handler in (_HTTP(deadline), _HTTPS(deadline, context), urllib.request.UnknownHandler(),
                    urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPRedirectHandler(),
                    urllib.request.HTTPErrorProcessor()):
        opener.add_handler(handler)
    return opener.open(req, timeout=timeout)


def read_limited(response, limit):
    """The whole answer. Raises ValueError when it's bigger than limit bytes."""
    data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"the answer is bigger than {limit // (1024 * 1024)} MB")
    return data


class KeepTokens(urllib.request.HTTPRedirectHandler):
    """Doesn't send a request's tokens on to another host it's redirected to (urllib does)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        old, there = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        if new is not None and (old.scheme, old.netloc) != (there.scheme, there.netloc):
            for name in ("Authorization", "X-subscription-token"):  # as urllib writes them
                new.headers.pop(name, None)
        return new


def clean_env(**extra):
    """This process's environment without SECRET_ENV, plus extra."""
    return {**{k: v for k, v in os.environ.items() if k not in SECRET_ENV}, **extra}
