#!/usr/bin/env python3
"""
check_package_licenses.py: Compare licence files of the packages in .bridgepatcher-venv with PyPI

Used by the Attribution guard: a licence file in a package's dist-info folder has to have the
same text as in the release of that version on PyPI. It's looked up in the wheels that fit the
venv's Python on macOS (a universal2 wheel made with delocate-merge holds the files of one of
them) and, if none has it, in the source release. Downloads are checked against the SHA-256
PyPI lists. Nothing that is downloaded gets extracted to disk or run.

Line endings are ignored, since git stores text files with LF (.gitattributes).

Reads a JSON list of {"path": <path in the repository>, "content": <base64>} from stdin and
writes {<path>: {"status": ..., "detail": ...}} to stdout. Status is one of:
  same         the text on PyPI
  different    not the text on PyPI
  missing      the release on PyPI has no such file, or PyPI has no such release
  unverified   PyPI couldn't be read, so nothing is known
"""
import base64
import functools
import hashlib
import io
import json
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from user_agent import user_agent

PYPI_JSON = "https://pypi.org/pypi/{}/{}/json"
DOWNLOAD_PREFIX = "https://files.pythonhosted.org/"
DIST_INFO_RE = re.compile(
    r"\.bridgepatcher-venv/lib/python(?P<python>\d+\.\d+)/site-packages/"
    r"(?P<name>[A-Za-z0-9._-]+)-(?P<version>[A-Za-z0-9.!+_]+)\.dist-info/(?P<file>.+)")
MAX_DOWNLOAD = 200_000_000
MAX_LICENSE = 5_000_000
ATTEMPTS = 3


class Unverified(Exception):
    """PyPI couldn't be read"""


def fetch(url: str) -> bytes | None:
    """Contents of url, None if it doesn't exist."""
    for attempt in range(1, ATTEMPTS + 1):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": user_agent()})
            with urllib.request.urlopen(request, timeout=60) as response:
                data = response.read(MAX_DOWNLOAD + 1)
            if len(data) > MAX_DOWNLOAD:
                raise Unverified(f"{url} is too large")
            return data
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            error = e
        except OSError as e:
            error = e
        if attempt < ATTEMPTS:
            time.sleep(5 * attempt)
    raise Unverified(f"couldn't read {url}: {error}")


@functools.cache
def release_files(name: str, version: str) -> list | None:
    """Files of a release on PyPI, None if there's no such release."""
    data = fetch(PYPI_JSON.format(urllib.parse.quote(name, safe=""), urllib.parse.quote(version, safe="")))
    return None if data is None else json.loads(data)["urls"]


@functools.lru_cache(maxsize=4)
def download(url: str, sha256: str) -> bytes:
    if not url.startswith(DOWNLOAD_PREFIX):
        raise Unverified(f"unexpected download address {url}")
    data = fetch(url)
    if data is None:
        raise Unverified(f"{url} doesn't exist")
    if hashlib.sha256(data).hexdigest() != sha256:
        raise Unverified(f"{url} doesn't match the SHA-256 on PyPI")
    return data


def fitting_wheels(files: list, python: str) -> list:
    """Wheels of a release that run on macOS with this Python, universal2 and pure Python ones first."""
    cpython = "cp" + python.replace(".", "")
    wheels = []
    for f in files:
        if f["packagetype"] != "bdist_wheel":
            continue
        interpreter, abi, platform = f["filename"].removesuffix(".whl").split("-")[-3:]
        fits = cpython in interpreter.split(".") or "py3" in interpreter.split(".") or "abi3" in abi.split(".")
        if fits and (platform == "any" or "macosx" in platform):
            wheels.append(f)
    return sorted(wheels, key=lambda f: not f["filename"].endswith(("-any.whl", "universal2.whl")))


def wheel_license(data: bytes, file: str) -> bytes | None:
    """A file of a wheel's dist-info folder, None if it has no such file."""
    with zipfile.ZipFile(io.BytesIO(data)) as wheel:
        for info in wheel.infolist():
            folder, _, rest = info.filename.partition("/")
            if folder.endswith(".dist-info") and rest == file and info.file_size <= MAX_LICENSE:
                return wheel.read(info)
    return None


def source_licenses(data: bytes, file: str) -> list:
    """Files of a source release a wheel built from it would have as file in its dist-info folder."""
    path = file.removeprefix("licenses/")
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as source:
            return [source.read(info) for info in source.infolist()
                    if info.filename.partition("/")[2] == path and info.file_size <= MAX_LICENSE]
    with tarfile.open(fileobj=io.BytesIO(data)) as source:
        return [source.extractfile(member).read() for member in source
                if member.isfile() and member.name.partition("/")[2] == path and member.size <= MAX_LICENSE]


def normalized(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n")


def check(path: str, content: bytes) -> tuple:
    """(status, detail) of a licence file, see the top of this script."""
    match = DIST_INFO_RE.fullmatch(path)
    if match is None:
        return "missing", "not a file of an installed package"
    name, version, file = match["name"], match["version"], match["file"]
    files = release_files(name, version)
    if files is None:
        return "missing", f"PyPI has no {name} {version}"

    compared = []
    for wheel in fitting_wheels(files, match["python"]):
        published = wheel_license(download(wheel["url"], wheel["digests"]["sha256"]), file)
        if published is None:
            continue
        if normalized(published) == normalized(content):
            return "same", wheel["filename"]
        compared.append(wheel["filename"])
    if not compared:
        for source in (f for f in files if f["packagetype"] == "sdist"):
            for published in source_licenses(download(source["url"], source["digests"]["sha256"]), file):
                if normalized(published) == normalized(content):
                    return "same", source["filename"]
                compared.append(source["filename"])
    if compared:
        return "different", f"compared with {', '.join(dict.fromkeys(compared))}"
    return "missing", f"{name} {version} on PyPI has no {file}"


def main() -> int:
    results = {}
    for entry in json.load(sys.stdin):
        try:
            status, detail = check(entry["path"], base64.b64decode(entry["content"]))
        except (Unverified, ValueError, KeyError, zipfile.BadZipFile, tarfile.TarError) as e:
            status, detail = "unverified", f"{type(e).__name__}: {e}"
        results[entry["path"]] = {"status": status, "detail": detail}
    json.dump(results, sys.stdout, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
