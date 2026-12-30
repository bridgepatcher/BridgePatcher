"""
t2_wifi_firmware.py: SSV-safe donor Wi-Fi firmware verification and staging for dropped T2 Macs.

Copies user-owned Apple Broadcom firmware from an existing local pre-Tahoe macOS volume,
explicit donor folder, official Apple macOS installer (.app/.pkg/.dmg/.zip), or directly
from Apple's official macOS update CDN (HTTP Range partial fetch of only the required
firmware slices) into /usr/local/share/firmware/wifi/<subdir>/ after verifying every
file's byte length and SHA-256 digest against the manifest in t2_wifi_data.py.

Never modifies /System or /usr/share: APFS Signed System Volume (SSV) and SIP remain intact.
"""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import io
import json
import logging
import lzma
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator
from urllib.parse import urlsplit

import requests

from ..datasets import t2_wifi_data
from . import network_handler, subprocess_wrapper, utilities


LOCAL_WIFI_FIRMWARE_ROOT = Path("usr/local/share/firmware/wifi")
SYSTEM_WIFI_FIRMWARE_ROOT = Path("usr/share/firmware/wifi")
BROADCOM_VENDOR_ID = 0x14E4

_XAR_MAGIC = b"xar!"
_XAR_MAX_TOC_COMPRESSED = 8 * 1024 * 1024
_XAR_MAX_TOC_UNCOMPRESSED = 16 * 1024 * 1024
_PBZX_MAGIC = b"pbzx"
_XZ_MAGIC = b"\xfd7zXZ\x00"
_AA_MAGIC_RE = re.compile(rb"(?:YAA1|AA01)")
_AA_TYPES = frozenset(b"FDLHMBCPS")
_PBZX_MAX_BLOCK = 256 * 1024 * 1024
_AA_BIN = Path("/usr/bin/aa")
# Directories and regular files only: /usr/bin/aa never creates symlinks,
# devices, FIFOs, or sockets on disk; intra-archive symlinks are parsed from
# the YAA1 header stream, validated, and materialized as regular files.
_AA_EXTRACT_ARGS = ("extract", "-afsc-none", "-include-type", "df")
_MAX_SYMLINK_HOPS = 16
_AA_FIXED_FIELD_SIZES: dict[int, int] = {
    ord("*"): 0,
    ord("1"): 1,
    ord("2"): 2,
    ord("4"): 4,
    ord("8"): 8,
    ord("F"): 4,
    ord("G"): 20,
    ord("H"): 32,
    ord("I"): 48,
    ord("J"): 64,
    ord("S"): 8,
    ord("T"): 12,
}
_HDIUTIL_BIN = Path("/usr/bin/hdiutil")
_CURL_BIN = Path("/usr/bin/curl")
_INSTALLER_PKG_MIN_HEADROOM = 64 * 1024 * 1024
_INSTALLER_PRIORITY_TOKENS = ("sequoia", "sonoma", "ventura", "monterey")
_INSTALLER_SKIP_TOKENS = ("tahoe", "golden")
_YAA_MAX_HDR_BYTES = 4096
_PBZX_PROBE_READ_BYTES = 196_608
_PBZX_PROBE_DECOMP_BYTES = 2 * 1024 * 1024
_PALLAS_ASSETS_URL = "https://gdmf.apple.com/v2/assets"
_PALLAS_PUBLIC_AUDIENCE = "60b55e25-a8ed-4f45-826c-c1495a4ccc65"
_HTTP_TIMEOUT = 30
_REMOTE_BATCH_SIZE = 4


@dataclass(frozen=True)
class FirmwareVerificationResult:
    ok: bool
    subdir: str
    directory: Path
    matched_files: int
    expected_files: int
    errors: tuple[str, ...]
    revision: str = ""


def get_model_wifi_spec(model: str) -> tuple[str, str, bool] | None:
    """
    Returns (chip_name, firmware_subdir, verified) for a dropped-Wi-Fi T2 model,
    or None if the model's Wi-Fi driver and firmware still ship natively in Tahoe.
    """
    if model in t2_wifi_data.T2_DROPPED_WIFI_VERIFIED_MODELS:
        chip, subdir = t2_wifi_data.T2_DROPPED_WIFI_VERIFIED_MODELS[model]
        return chip, subdir, True
    if model in t2_wifi_data.T2_DROPPED_WIFI_PENDING_MODELS:
        chip, subdir = t2_wifi_data.T2_DROPPED_WIFI_PENDING_MODELS[model]
        return chip, subdir, False
    return None


def get_verified_host_wifi_spec(computer) -> tuple[str, str, str] | None:
    """
    Returns (model, chip_name, firmware_subdir) only when the running Mac is a
    hardware-verified dropped-Wi-Fi T2 model with the matching Broadcom PCI card.
    Returns None on all other Macs.
    """
    if computer is None or not getattr(computer, "real_model", None):
        return None
    model = computer.real_model
    spec = get_model_wifi_spec(model)
    if spec is None or not spec[2]:
        return None
    chip, subdir, _ = spec
    hardware_ok, _ = check_host_hardware(model, computer)
    if not hardware_ok:
        return None
    return model, chip, subdir


def check_host_hardware(model: str, computer) -> tuple[bool, str]:
    """
    Confirm the running Mac is the hardware the dropped T2 Wi-Fi support is meant for:
    its real (unspoofed) model is model, it has a T2 chip, and its Wi-Fi card is the
    expected Broadcom chip. Returns (ok, message).

    Firmware staging writes as root, so it must never act for a different Mac than the
    one it runs on (for example via --model or a spoofed SMBIOS).
    """
    spec = get_model_wifi_spec(model)
    if spec is None:
        return False, f"{model} is not a T2 Mac with dropped Tahoe Wi-Fi support."
    chip, _, _ = spec

    if computer is None or not computer.real_model:
        return False, "Unable to detect this Mac's model."

    if computer.real_model != model:
        return False, f"This Mac is a {computer.real_model}, not a {model}; T2 Wi-Fi support for {model} only runs on a {model}."

    if not computer.t2_chip or not utilities.is_t2_mac(computer.real_model):
        return False, f"No T2 chip detected on this {computer.real_model}."

    expected_device_id = t2_wifi_data.T2_DROPPED_WIFI_CHIP_DEVICE_IDS[chip]
    wifi = computer.wifi
    if wifi is None:
        return False, f"No Wi-Fi card detected; expected {chip} (pci{BROADCOM_VENDOR_ID:x},{expected_device_id:x})."
    if wifi.vendor_id != BROADCOM_VENDOR_ID or wifi.device_id != expected_device_id:
        found = f"pci{wifi.vendor_id:x},{wifi.device_id:x}"
        return False, f"Wi-Fi card {found} is not the expected {chip} (pci{BROADCOM_VENDOR_ID:x},{expected_device_id:x})."

    return True, f"Detected {model} with {chip} (pci{BROADCOM_VENDOR_ID:x},{expected_device_id:x})."


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def get_verified_manifests(subdir: str) -> list[tuple[str, dict[str, tuple[str, int]]]]:
    """
    Return all verified (revision_label, manifest) pairs for subdir.
    Each revision manifest is evaluated atomically; mixed-revision directories are rejected.
    """
    revisions: list[tuple[str, dict[str, tuple[str, int]]]] = []
    rev_map = getattr(t2_wifi_data, "T2_WIFI_VERIFIED_MANIFEST_REVISIONS", {}).get(subdir)
    if isinstance(rev_map, dict):
        for rev_name, manifest in rev_map.items():
            if manifest:
                revisions.append((rev_name, manifest))
    legacy = t2_wifi_data.T2_WIFI_VERIFIED_MANIFESTS.get(subdir)
    if legacy and not any(existing == legacy for _, existing in revisions):
        revisions.append(("default", legacy))
    return revisions


def _resolve_manifest_by_revision(subdir: str, revision: str) -> dict[str, tuple[str, int]]:
    for rev_name, manifest in get_verified_manifests(subdir):
        if rev_name == revision:
            return manifest
    raise ValueError(f"Unknown verified manifest revision {revision!r} for {subdir}")


def _verify_against_manifest(
    subdir: str,
    firmware_dir: Path,
    resolved_root: Path,
    revision: str,
    manifest: dict[str, tuple[str, int]],
    file_cache: dict[str, tuple[str | None, int, str]],
) -> FirmwareVerificationResult:
    matched = 0
    errors: list[str] = []

    for filename, (expected_sha, expected_size) in manifest.items():
        cached = file_cache.get(filename)
        if cached is None:
            candidate = firmware_dir / filename
            if not candidate.exists():
                cached = (f"Missing {filename}", 0, "")
            else:
                try:
                    resolved_file = candidate.resolve(strict=True)
                except OSError as exc:
                    cached = (f"Unresolvable {filename}: {exc}", 0, "")
                else:
                    if not _is_within(resolved_file, resolved_root):
                        cached = (f"Rejected escaping symlink for {filename} -> {resolved_file}", 0, "")
                    elif not resolved_file.is_file():
                        cached = (f"Not a regular file: {filename}", 0, "")
                    else:
                        try:
                            data = resolved_file.read_bytes()
                        except OSError as exc:
                            cached = (f"Unreadable {filename}: {exc}", 0, "")
                        else:
                            cached = (None, len(data), _sha256_bytes(data))
            file_cache[filename] = cached

        read_err, actual_size, digest = cached
        if read_err is not None:
            errors.append(read_err)
            continue
        if actual_size != expected_size:
            errors.append(f"Size mismatch for {filename}: got {actual_size}, expected {expected_size}")
            continue
        if digest != expected_sha:
            errors.append(f"SHA-256 mismatch for {filename}: got {digest[:12]}..., expected {expected_sha[:12]}...")
            continue
        matched += 1

    ok = len(errors) == 0 and matched == len(manifest)
    return FirmwareVerificationResult(
        ok=ok,
        subdir=subdir,
        directory=firmware_dir,
        matched_files=matched,
        expected_files=len(manifest),
        errors=tuple(errors),
        revision=revision if ok else "",
    )


def verify_firmware_dir(subdir: str, firmware_dir: Path, revision: str | None = None) -> FirmwareVerificationResult:
    """
    Cryptographically verify that firmware_dir contains every file listed in one
    complete verified SHA-256 manifest revision for subdir, rejecting escaping
    symlinks, mixed revisions, and mismatches. With revision, only that one is accepted.
    """
    revisions = [
        entry for entry in get_verified_manifests(subdir) if revision is None or entry[0] == revision
    ]
    if not revisions:
        return FirmwareVerificationResult(
            ok=False,
            subdir=subdir,
            directory=firmware_dir,
            matched_files=0,
            expected_files=0,
            errors=(f"No verified SHA-256 manifest available for {subdir}",),
        )

    primary_len = len(revisions[0][1])
    if not firmware_dir.is_dir():
        return FirmwareVerificationResult(
            ok=False,
            subdir=subdir,
            directory=firmware_dir,
            matched_files=0,
            expected_files=primary_len,
            errors=(f"Directory does not exist: {firmware_dir}",),
        )

    try:
        resolved_root = firmware_dir.resolve(strict=True)
    except OSError as exc:
        return FirmwareVerificationResult(
            ok=False,
            subdir=subdir,
            directory=firmware_dir,
            matched_files=0,
            expected_files=primary_len,
            errors=(f"Unable to resolve {firmware_dir}: {exc}",),
        )

    file_cache: dict[str, tuple[str | None, int, str]] = {}
    best_failure: FirmwareVerificationResult | None = None
    for rev_name, manifest in revisions:
        result = _verify_against_manifest(subdir, firmware_dir, resolved_root, rev_name, manifest, file_cache)
        if result.ok:
            return result
        if best_failure is None or result.matched_files > best_failure.matched_files:
            best_failure = result

    assert best_failure is not None
    return best_failure


def resolve_target_root(target_root: Path, require_mounted_volume: bool = True) -> Path:
    """
    Resolve a staging target root safely.

    For '/' returns Path('/'). For a mounted APFS System volume (e.g. /Volumes/Tahoe),
    automatically switches to its writable sibling Data volume (/Volumes/Tahoe - Data)
    when present so SSV is never touched.

    When require_mounted_volume is True (default for privileged staging), targets
    other than '/' must be an existing, non-symlink mounted volume under /Volumes/
    so callers cannot direct privileged root file operations at arbitrary user-owned
    directories.
    """
    if target_root == Path("/"):
        return Path("/")

    if target_root.is_symlink():
        raise ValueError(f"Refusing symlink target root: {target_root}")

    resolved = target_root.resolve()
    if resolved == Path("/"):
        return Path("/")

    if _is_within(resolved, Path("/System/Library")) or _is_within(resolved, Path("/usr/share")):
        raise ValueError(f"Refusing to stage firmware under protected system path: {resolved}")

    if require_mounted_volume:
        volumes_root = Path("/Volumes").resolve()
        if resolved == volumes_root or not _is_within(resolved, volumes_root) or not os.path.ismount(resolved):
            raise ValueError(
                f"Refusing to stage firmware outside '/' or a mounted volume under /Volumes: {resolved}"
            )

    sibling_data = resolved.parent / f"{resolved.name} - Data"
    is_system_vol = (resolved / "System/Library/CoreServices/SystemVersion.plist").is_file()
    if is_system_vol:
        if sibling_data.is_dir() and not sibling_data.is_symlink():
            resolved_sibling = sibling_data.resolve()
            if not require_mounted_volume or os.path.ismount(resolved_sibling):
                logging.info(f"- Target {resolved} is a sealed System volume; targeting Data volume {sibling_data}")
                return resolved_sibling
        if not os.access(resolved, os.W_OK):
            raise ValueError(
                f"{resolved} is a read-only macOS System volume and its Data volume "
                f"({sibling_data.name}) is not mounted. Mount or select the Data volume directly."
            )

    return resolved


def staged_firmware_dir(model: str, target_root: Path = Path("/")) -> Path | None:
    """
    Returns the expected /usr/local/share/firmware/wifi/<subdir> path for a verified model.
    """
    spec = get_model_wifi_spec(model)
    if spec is None or not spec[2]:
        return None
    _, subdir, _ = spec
    resolved_target = resolve_target_root(target_root)
    return resolved_target / LOCAL_WIFI_FIRMWARE_ROOT / subdir


def is_firmware_staged(model: str, target_root: Path = Path("/")) -> bool:
    """
    Returns True if verified SSV-safe Wi-Fi firmware is already staged for model.
    """
    spec = get_model_wifi_spec(model)
    if spec is None or not spec[2]:
        return False
    dest = staged_firmware_dir(model, target_root=target_root)
    if dest is None or not dest.is_dir():
        return False
    return verify_firmware_dir(spec[1], dest).ok


def newest_firmware_revision(model: str) -> str | None:
    """
    Returns the newest verified firmware revision for model (listed first in t2_wifi_data.py).
    """
    spec = get_model_wifi_spec(model)
    revisions = get_verified_manifests(spec[1]) if spec is not None and spec[2] else []
    return revisions[0][0] if revisions else None


def is_firmware_outdated(model: str, target_root: Path = Path("/")) -> bool:
    """
    Returns True if intact firmware is staged for model, but from an older verified revision.
    """
    dest = staged_firmware_dir(model, target_root=target_root)
    if dest is None or not dest.is_dir():
        return False
    result = verify_firmware_dir(get_model_wifi_spec(model)[1], dest)
    return result.ok and result.revision != newest_firmware_revision(model)


def _expand_source_candidates(subdir: str, explicit_source: Path | None) -> list[Path]:
    if explicit_source is not None:
        base = explicit_source.expanduser()
        return [
            base,
            base / subdir,
            base / SYSTEM_WIFI_FIRMWARE_ROOT / subdir,
            base / LOCAL_WIFI_FIRMWARE_ROOT / subdir,
        ]

    candidates: list[Path] = [
        Path("/") / SYSTEM_WIFI_FIRMWARE_ROOT / subdir,
        Path("/") / LOCAL_WIFI_FIRMWARE_ROOT / subdir,
    ]
    volumes_dir = Path("/Volumes")
    if volumes_dir.is_dir():
        try:
            for entry in sorted(volumes_dir.iterdir()):
                if not entry.is_dir():
                    continue
                candidates.append(entry / SYSTEM_WIFI_FIRMWARE_ROOT / subdir)
                candidates.append(entry / LOCAL_WIFI_FIRMWARE_ROOT / subdir)
        except OSError:
            pass
    return candidates


def _installer_shared_support_dmg(path: Path) -> Path | None:
    if path.is_dir() and path.suffix.lower() == ".app":
        dmg = path / "Contents/SharedSupport/SharedSupport.dmg"
        if dmg.is_file():
            return dmg
    return None


def _parse_xar_shared_support(pkg_path: Path) -> tuple[int, int] | None:
    """
    Locate uncompressed SharedSupport.dmg inside an Apple InstallAssistant.pkg XAR archive.
    Returns (file_offset, byte_length), or None if not present.
    """
    try:
        pkg_size = pkg_path.stat().st_size
        with pkg_path.open("rb") as fh:
            hdr = fh.read(28)
            if len(hdr) < 28:
                return None
            magic, hlen, _ver, toc_c, toc_u, _cksum = struct.unpack(">4sHHQQI", hdr)
            if (
                magic != _XAR_MAGIC
                or hlen < 28
                or toc_c == 0
                or toc_c > _XAR_MAX_TOC_COMPRESSED
                or toc_u > _XAR_MAX_TOC_UNCOMPRESSED
                or hlen + toc_c > pkg_size
            ):
                return None
            fh.seek(hlen)
            raw_toc = fh.read(toc_c)
    except OSError:
        return None

    try:
        decomp = zlib.decompressobj()
        toc_bytes = decomp.decompress(raw_toc, _XAR_MAX_TOC_UNCOMPRESSED + 1)
        if len(toc_bytes) > _XAR_MAX_TOC_UNCOMPRESSED:
            return None
        toc_text = toc_bytes.decode("utf-8", errors="replace")
    except zlib.error:
        return None

    file_match = re.search(
        r"<file\b[^>]*>(?:(?!</?file\b).)*?<name>SharedSupport\.dmg</name>(?:(?!</?file\b).)*?</file>",
        toc_text,
        re.S,
    )
    if not file_match:
        return None
    file_block = file_match.group(0)
    if "<type>file</type>" not in file_block:
        return None
    data_match = re.search(r"<data\b[^>]*>(.*?)</data>", file_block, re.S)
    if not data_match:
        return None
    data_block = data_match.group(1)

    off_m = re.search(r"<offset>(\d+)</offset>", data_block)
    len_m = re.search(r"<length>(\d+)</length>", data_block)
    size_m = re.search(r"<size>(\d+)</size>", data_block)
    enc_m = re.search(r"""<encoding\b[^>]*\bstyle=["']([^"']+)["']""", data_block)
    if not (off_m and len_m and size_m and enc_m):
        return None

    offset = int(off_m.group(1))
    length = int(len_m.group(1))
    size = int(size_m.group(1))
    if enc_m.group(1) != "application/octet-stream" or length <= 0 or length != size:
        return None

    abs_offset = hlen + toc_c + offset
    if abs_offset + length > pkg_size:
        return None
    return abs_offset, length


def is_installer_source(path: Path) -> bool:
    """
    Return True if path looks like an official Apple macOS installer artifact
    from which Wi-Fi firmware can be extracted:
      - Install macOS *.app bundle with Contents/SharedSupport/SharedSupport.dmg
      - SharedSupport.dmg (.dmg)
      - InstallAssistant.pkg (.pkg containing SharedSupport.dmg)
      - MobileAsset macOS software update archive (.zip)
    """
    try:
        expanded = path.expanduser()
    except OSError:
        return False
    if _installer_shared_support_dmg(expanded) is not None:
        return True
    if not expanded.is_file():
        return False
    suffix = expanded.suffix.lower()
    if suffix == ".dmg":
        return True
    if suffix == ".pkg":
        return _parse_xar_shared_support(expanded) is not None
    if suffix == ".zip":
        return zipfile.is_zipfile(expanded)
    return False


def installer_hint_for_subdir(subdir: str) -> str:
    """Short human-readable description of which official macOS installer ships verified firmware for subdir."""
    revs = [name.split(" (", 1)[0] for name, _ in get_verified_manifests(subdir) if name and name != "default"]
    if not revs:
        return "a pre-Tahoe macOS installer"
    if len(revs) == 1:
        return f"a {revs[0]} installer"
    return f"a {' or '.join(revs)} installer"


def find_local_installer_sources(subdir: str | None = None) -> list[Path]:
    """
    Fast, read-only scan of /Applications for local pre-Tahoe macOS installer bundles
    (e.g. /Applications/Install macOS Sequoia.app) ordered by verified OS relevance for subdir.
    """
    apps_dir = Path("/Applications")
    if not apps_dir.is_dir():
        return []

    skip_tokens = set(_INSTALLER_SKIP_TOKENS)
    priority_tokens = list(_INSTALLER_PRIORITY_TOKENS)
    if subdir is not None:
        rev_names = [name.lower() for name, _ in get_verified_manifests(subdir) if name and name != "default"]
        preferred = [tok for tok in _INSTALLER_PRIORITY_TOKENS if any(tok in rn for rn in rev_names)]
        if preferred:
            # Skip newer pre-Tahoe releases that dropped this chip (e.g. Sequoia dropped C-4355__s-C1)
            newest_supported_idx = _INSTALLER_PRIORITY_TOKENS.index(preferred[0])
            skip_tokens.update(_INSTALLER_PRIORITY_TOKENS[:newest_supported_idx])
            priority_tokens = preferred + [
                tok for tok in _INSTALLER_PRIORITY_TOKENS[newest_supported_idx:] if tok not in preferred
            ]

    found: list[tuple[int, str, Path]] = []
    try:
        for entry in apps_dir.iterdir():
            if not entry.name.startswith("Install macOS ") or entry.suffix.lower() != ".app":
                continue
            low = entry.name.lower()
            if any(tok in low for tok in skip_tokens):
                continue
            if _installer_shared_support_dmg(entry) is None:
                continue
            rank = len(priority_tokens)
            for idx, tok in enumerate(priority_tokens):
                if tok in low:
                    rank = idx
                    break
            found.append((rank, entry.name, entry))
    except OSError:
        return []

    found.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in found]


def _parse_yaa_headers(data: bytes) -> Iterator[tuple[int, str]]:
    """Yield (offset, utf8_path) for valid YAA1/AA01 Apple Archive headers in data."""
    total = len(data)
    match = _AA_MAGIC_RE.search(data)
    while match is not None:
        pos = match.start()
        if pos + 11 <= total:
            hdr_sz = struct.unpack("<H", data[pos + 4 : pos + 6])[0]
            if 12 <= hdr_sz <= 4096 and pos + hdr_sz <= total:
                typ_pos = data.find(b"TYP1", pos + 6, pos + hdr_sz)
                if typ_pos != -1 and typ_pos + 5 <= pos + hdr_sz and data[typ_pos + 4] in _AA_TYPES:
                    pat_pos = data.find(b"PATP", pos + 6, pos + hdr_sz)
                    if pat_pos != -1 and pat_pos + 6 <= pos + hdr_sz:
                        plen = struct.unpack("<H", data[pat_pos + 4 : pat_pos + 6])[0]
                        if pat_pos + 6 + plen <= pos + hdr_sz:
                            try:
                                pstr = data[pat_pos + 6 : pat_pos + 6 + plen].decode("utf-8")
                            except UnicodeDecodeError:
                                pstr = None
                            if pstr is not None:
                                yield pos, pstr
                                match = _AA_MAGIC_RE.search(data, pos + hdr_sz)
                                continue
        match = _AA_MAGIC_RE.search(data, pos + 4)


def _zip_member_data_offset(raw_fh, info: zipfile.ZipInfo) -> int:
    raw_fh.seek(info.header_offset)
    lh = raw_fh.read(30)
    if len(lh) < 30 or lh[:4] != b"PK\x03\x04":
        raise ValueError(f"Invalid ZIP local header for {info.filename}")
    fn_len, ex_len = struct.unpack("<HH", lh[26:30])
    return info.header_offset + 30 + fn_len + ex_len


def _list_pbzx_blocks(raw_fh, data_off: int, data_len: int) -> list[tuple[int, int]]:
    if data_len < 12:
        return []
    raw_fh.seek(data_off)
    if raw_fh.read(4) != _PBZX_MAGIC:
        return []
    blocks: list[tuple[int, int]] = []
    cur = 12
    while cur + 16 <= data_len:
        raw_fh.seek(data_off + cur)
        hdr = raw_fh.read(16)
        if len(hdr) < 16:
            break
        _flags, clen = struct.unpack(">QQ", hdr)
        if clen == 0 or clen > _PBZX_MAX_BLOCK or cur + 16 + clen > data_len:
            break
        blocks.append((data_off + cur + 16, clen))
        cur += 16 + clen
    return blocks


def _decompress_pbzx_block(raw_fh, block_off: int, block_len: int) -> bytes:
    raw_fh.seek(block_off)
    chunk = raw_fh.read(block_len)
    if chunk[:6] == _XZ_MAGIC:
        return lzma.decompress(chunk)
    return chunk


def _aa_extract_cmd(out_dir: Path, include_paths: list[str]) -> list[str]:
    if not _AA_BIN.is_file():
        raise ValueError(f"macOS Apple Archive tool {_AA_BIN} is not available on this host.")
    cmd = [str(_AA_BIN), *_AA_EXTRACT_ARGS, "-d", str(out_dir)]
    for path_prefix in include_paths:
        cmd.extend(["-include-path", path_prefix])
    return cmd


def _copy_regular_file_no_follow(src: Path, dst: Path) -> None:
    """
    Copy regular file src into a new file dst (mode 0o644) without following a
    symlink at either end. dst must not exist yet.
    """
    with os.fdopen(os.open(src, os.O_RDONLY | os.O_NOFOLLOW), "rb") as src_fh:
        if not stat.S_ISREG(os.fstat(src_fh.fileno()).st_mode):
            raise ValueError(f"Rejected non-regular file: {src}")
        dst_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(dst_fd, "wb") as dst_fh:
            shutil.copyfileobj(src_fh, dst_fh)


def _path_matches_prefixes(rel_path: str, prefixes: list[str] | None) -> bool:
    if not prefixes:
        return True
    norm_prefixes = [p.strip("/") for p in prefixes if p.strip("/")]
    if not norm_prefixes:
        return True
    return any(rel_path == pfx or rel_path.startswith(pfx + "/") for pfx in norm_prefixes)


def _resolve_archive_symlink_target(
    rel_parts: tuple[str, ...],
    raw_target: str,
    allowed_prefixes: list[str] | None = None,
) -> str:
    """
    Resolve a relative symlink target lexically within the archive root (and
    within allowed_prefixes when provided), rejecting absolute targets,
    backslashes, NUL bytes, trailing slashes, self-links, and '..' escapes.
    """
    rel_str = "/".join(rel_parts)
    if (
        not raw_target
        or "\x00" in raw_target
        or "\\" in raw_target
        or raw_target.startswith("/")
        or raw_target.endswith("/")
    ):
        raise ValueError(f"Rejected unsafe symlink in archive: {rel_str} -> {raw_target!r}")

    resolved_parts = list(rel_parts[:-1])
    for token in raw_target.split("/"):
        if token == "":
            raise ValueError(f"Rejected malformed symlink target in archive: {rel_str} -> {raw_target!r}")
        if token == ".":
            continue
        if token == "..":
            if not resolved_parts:
                raise ValueError(f"Rejected escaping symlink in archive: {rel_str} -> {raw_target!r}")
            resolved_parts.pop()
        else:
            resolved_parts.append(token)

    if not resolved_parts:
        raise ValueError(f"Rejected root-targeting symlink in archive: {rel_str} -> {raw_target!r}")

    target_rel = "/".join(resolved_parts)
    if target_rel == rel_str:
        raise ValueError(f"Rejected self-referential symlink in archive: {rel_str}")
    if not _path_matches_prefixes(target_rel, allowed_prefixes):
        raise ValueError(f"Rejected out-of-scope symlink target in archive: {rel_str} -> {target_rel}")
    return target_rel


def _decode_yaa_header(hdr: bytes | memoryview) -> tuple[str, str | None, str | None, int]:
    """
    Decode one raw YAA1/AA01 header and return (entry_type, pat, lnk, blob_payload_bytes).
    """
    hdr_len = len(hdr)
    pos = 6
    typ_char = ""
    pat_str: str | None = None
    lnk_str: str | None = None
    blob_total = 0

    while pos < hdr_len:
        if pos + 4 > hdr_len:
            raise ValueError("Truncated Apple Archive field tag")
        key = bytes(hdr[pos : pos + 3])
        sub = hdr[pos + 3]
        pos += 4

        fixed = _AA_FIXED_FIELD_SIZES.get(sub)
        if fixed is not None:
            if pos + fixed > hdr_len:
                raise ValueError("Truncated Apple Archive header field")
            if key == b"TYP" and fixed in (1, 2, 4, 8):
                val = int.from_bytes(hdr[pos : pos + fixed], "little")
                typ_char = chr(val) if 0 < val < 128 else ""
            pos += fixed
        elif sub == ord("P"):
            if pos + 2 > hdr_len:
                raise ValueError("Truncated Apple Archive string length")
            slen = struct.unpack_from("<H", hdr, pos)[0]
            pos += 2
            if pos + slen > hdr_len:
                raise ValueError("Truncated Apple Archive string value")
            if key in (b"PAT", b"LNK"):
                try:
                    sval = bytes(hdr[pos : pos + slen]).decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise ValueError("Invalid UTF-8 path in Apple Archive header") from exc
                if key == b"PAT":
                    pat_str = sval
                else:
                    lnk_str = sval
            pos += slen
        elif sub == ord("A"):
            if pos + 2 > hdr_len:
                raise ValueError("Truncated Apple Archive blob16 field")
            blob_total += struct.unpack_from("<H", hdr, pos)[0]
            pos += 2
        elif sub == ord("B"):
            if pos + 4 > hdr_len:
                raise ValueError("Truncated Apple Archive blob32 field")
            blob_total += struct.unpack_from("<I", hdr, pos)[0]
            pos += 4
        elif sub == ord("C"):
            if pos + 8 > hdr_len:
                raise ValueError("Truncated Apple Archive blob64 field")
            blob_total += struct.unpack_from("<Q", hdr, pos)[0]
            pos += 8
        else:
            raise ValueError(f"Unsupported Apple Archive field subtype: {chr(sub)!r}")

    return typ_char, pat_str, lnk_str, blob_total


class _YaaEntryScanner:
    """
    Incremental YAA1/AA01 header scanner that collects symlink (TYP='L'),
    directory (TYP='D'), and regular-file (TYP='F') metadata without extracting
    symlinks to disk or buffering file data payloads.
    """

    def __init__(
        self,
        include_paths: list[str],
        allowed_prefixes: list[str] | None = None,
    ) -> None:
        self._include_paths = include_paths
        self._allowed_prefixes = allowed_prefixes if allowed_prefixes is not None else include_paths
        self._skip = 0
        self._buf = bytearray()
        self._active: bool | None = None
        self.dirs: set[str] = set()
        self.symlinks: dict[str, str] = {}

    def _record_entry(self, typ_char: str, pat_str: str | None, lnk_str: str | None) -> None:
        if typ_char == "M" or not pat_str:
            return
        if not _path_matches_prefixes(pat_str, self._include_paths):
            return
        if not _is_safe_rel_path(pat_str):
            raise ValueError(f"Rejected unsafe archive entry path: {pat_str!r}")

        parts = Path(pat_str).parts
        for idx in range(1, len(parts)):
            self.dirs.add("/".join(parts[:idx]))

        if typ_char == "D":
            self.dirs.add(pat_str)
            if pat_str in self.symlinks:
                raise ValueError(f"Rejected symlink colliding with directory in archive: {pat_str}")
            return
        if typ_char == "F":
            if pat_str in self.dirs:
                raise ValueError(f"Rejected file colliding with directory in archive: {pat_str}")
            self.symlinks.pop(pat_str, None)
            return
        if typ_char == "L":
            if pat_str in self.dirs:
                raise ValueError(f"Rejected symlink colliding with directory in archive: {pat_str}")
            target_rel = _resolve_archive_symlink_target(
                parts,
                lnk_str or "",
                allowed_prefixes=self._allowed_prefixes,
            )
            self.symlinks[pat_str] = target_rel
            return
        raise ValueError(f"Rejected unsupported archive entry ({typ_char!r}): {pat_str}")

    def feed(self, data: bytes) -> None:
        if not data or self._active is False:
            return
        mv = memoryview(data)
        pos = 0
        total = len(mv)

        while pos < total:
            if self._skip > 0:
                step = min(self._skip, total - pos)
                pos += step
                self._skip -= step
                continue

            if not self._buf:
                if total - pos < 6:
                    self._buf.extend(mv[pos:])
                    break
                magic = bytes(mv[pos : pos + 4])
                if magic not in (b"YAA1", b"AA01"):
                    if self._active is None:
                        self._active = False
                        return
                    raise ValueError("Malformed Apple Archive header magic")
                self._active = True
                hdr_sz = struct.unpack_from("<H", mv, pos + 4)[0]
                if hdr_sz < 6:
                    raise ValueError("Malformed Apple Archive header size")
                if pos + hdr_sz <= total:
                    typ_char, pat_str, lnk_str, blob_total = _decode_yaa_header(mv[pos : pos + hdr_sz])
                    self._record_entry(typ_char, pat_str, lnk_str)
                    pos += hdr_sz
                    self._skip = blob_total
                    continue
                self._buf.extend(mv[pos:])
                break

            if len(self._buf) < 6:
                take = min(6 - len(self._buf), total - pos)
                self._buf.extend(mv[pos : pos + take])
                pos += take
                if len(self._buf) < 6:
                    break
            magic = bytes(self._buf[:4])
            if magic not in (b"YAA1", b"AA01"):
                if self._active is None:
                    self._active = False
                    self._buf.clear()
                    return
                raise ValueError("Malformed Apple Archive header magic")
            self._active = True
            hdr_sz = struct.unpack_from("<H", self._buf, 4)[0]
            if hdr_sz < 6:
                raise ValueError("Malformed Apple Archive header size")
            take = min(hdr_sz - len(self._buf), total - pos)
            self._buf.extend(mv[pos : pos + take])
            pos += take
            if len(self._buf) < hdr_sz:
                break
            typ_char, pat_str, lnk_str, blob_total = _decode_yaa_header(self._buf)
            self._buf.clear()
            self._record_entry(typ_char, pat_str, lnk_str)
            self._skip = blob_total

    def finish(self) -> None:
        if self._active and (self._buf or self._skip > 0):
            raise ValueError("Truncated Apple Archive stream")


def _is_existing_dir_in_root(resolved_root: Path, rel_path: str) -> bool:
    parts = Path(rel_path).parts
    parent = _resolve_no_symlink_dir(resolved_root, parts[:-1], create_dirs=False)
    if parent is None:
        return False
    try:
        return stat.S_ISDIR(os.lstat(parent / parts[-1]).st_mode)
    except FileNotFoundError:
        return False


def _validate_symlink_graph(
    symlink_map: dict[str, str],
    known_dirs: set[str],
    resolved_root: Path,
) -> dict[str, str]:
    """
    Validate all symlink chains in symlink_map, rejecting loops, excessive depth,
    and symlinks colliding with or targeting a directory in stage_dir or work_root.
    Returns {dst_rel: terminal_target_rel}.
    """
    resolved_targets: dict[str, str] = {}
    for dst_rel, first_target in symlink_map.items():
        if dst_rel in known_dirs or _is_existing_dir_in_root(resolved_root, dst_rel):
            raise ValueError(f"Rejected symlink colliding with directory in archive: {dst_rel}")
        seen = {dst_rel}
        cur = first_target
        hops = 0
        while cur in symlink_map:
            if cur in seen or hops >= _MAX_SYMLINK_HOPS:
                raise ValueError(f"Rejected symlink loop in archive: {dst_rel}")
            seen.add(cur)
            cur = symlink_map[cur]
            hops += 1

        if cur in known_dirs or _is_existing_dir_in_root(resolved_root, cur):
            raise ValueError(f"Rejected directory symlink in archive: {dst_rel} -> {cur}")

        resolved_targets[dst_rel] = cur
    return resolved_targets


def _materialize_symlinks(work_root: Path, symlink_map: dict[str, str]) -> None:
    """
    Materialize validated intra-archive symlinks into work_root as regular files
    (mode 0o644), refreshing any existing materialized file whose target changed.
    """
    if not symlink_map:
        return
    resolved_root = work_root.resolve(strict=True)
    terminal_map = _validate_symlink_graph(symlink_map, set(), resolved_root)

    for dst_rel, src_rel in terminal_map.items():
        if not _is_safe_rel_path(src_rel) or not _is_safe_rel_path(dst_rel):
            continue
        src_parts = Path(src_rel).parts
        dst_parts = Path(dst_rel).parts

        src_parent = _resolve_no_symlink_dir(resolved_root, src_parts[:-1], create_dirs=False)
        if src_parent is None:
            continue
        src_leaf = src_parent / src_parts[-1]
        try:
            src_st = os.lstat(src_leaf)
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(src_st.st_mode):
            continue

        dst_parent = _resolve_no_symlink_dir(resolved_root, dst_parts[:-1], create_dirs=True)
        assert dst_parent is not None
        dst_leaf = dst_parent / dst_parts[-1]
        try:
            dst_st = os.lstat(dst_leaf)
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(dst_st.st_mode):
                raise ValueError(f"Rejected symlink replacing a non-file: {dst_rel}")
            if dst_st.st_size == src_st.st_size and dst_leaf.read_bytes() == src_leaf.read_bytes():
                continue
            dst_leaf.unlink()

        _copy_regular_file_no_follow(src_leaf, dst_leaf)


def _unlink_regular_file_in_root(resolved_root: Path, rel_path: str) -> None:
    parts = Path(rel_path).parts
    parent = _resolve_no_symlink_dir(resolved_root, parts[:-1], create_dirs=False)
    if parent is None:
        return
    leaf = parent / parts[-1]
    try:
        mode = os.lstat(leaf).st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISREG(mode):
        raise ValueError(f"Rejected symlink replacing a non-file: {rel_path}")
    leaf.unlink()


def _merge_extracted_tree(
    stage_dir: Path,
    work_root: Path,
    pending_symlinks: dict[str, str] | None = None,
    scanned_symlinks: dict[str, str] | None = None,
    scanned_dirs: set[str] | None = None,
) -> None:
    """
    Copy the regular files of a fresh `aa extract` output directory into work_root
    and validate/materialize safe intra-archive relative symlinks parsed from YAA1.

    `aa extract` runs with `-include-type df` in an isolated temporary directory
    outside work_root, so `/usr/bin/aa` never creates symlinks on disk. Any non-dir,
    non-regular entry in stage_dir, escaping/out-of-scope symlink, directory symlink,
    or symlink loop rejects the archive before anything is merged into work_root.
    """
    resolved_root = work_root.resolve(strict=True)
    files: list[tuple[tuple[str, ...], Path]] = []
    stage_dirs: set[str] = set(scanned_dirs) if scanned_dirs else set()
    stage_symlinks: dict[str, str] = dict(scanned_symlinks) if scanned_symlinks else {}
    walk_errors: list[OSError] = []

    for dirpath, dirnames, filenames in os.walk(stage_dir, onerror=walk_errors.append, followlinks=False):
        cur_dir = Path(dirpath)
        for name in [*dirnames, *filenames]:
            entry = cur_dir / name
            mode = os.lstat(entry).st_mode
            rel_parts = entry.relative_to(stage_dir).parts
            rel_str = "/".join(rel_parts)
            for idx in range(1, len(rel_parts)):
                stage_dirs.add("/".join(rel_parts[:idx]))
            if stat.S_ISDIR(mode):
                stage_dirs.add(rel_str)
                continue
            if not stat.S_ISREG(mode):
                raise ValueError(f"Rejected unsupported archive entry: {rel_str}")
            if rel_str in stage_symlinks:
                # Same stream later replaced an earlier regular file with a symlink.
                continue
            files.append((rel_parts, entry))
    if walk_errors:
        raise ValueError(f"Unable to inspect extracted archive directory: {walk_errors[0]}")

    combined_symlinks = dict(pending_symlinks) if pending_symlinks is not None else {}
    for rel_parts, _ in files:
        combined_symlinks.pop("/".join(rel_parts), None)
    combined_symlinks.update(stage_symlinks)
    if combined_symlinks:
        _validate_symlink_graph(combined_symlinks, stage_dirs, resolved_root)

    for rel_parts, src in files:
        rel_str = "/".join(rel_parts)
        dst_parent = _resolve_no_symlink_dir(resolved_root, rel_parts[:-1], create_dirs=True)
        assert dst_parent is not None
        dst = dst_parent / rel_parts[-1]
        try:
            dst_mode = os.lstat(dst).st_mode
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(dst_mode):
                raise ValueError(f"Rejected archive entry replacing a non-file: {rel_str}")
            dst.unlink()
        _copy_regular_file_no_follow(src, dst)
        if pending_symlinks is not None:
            pending_symlinks.pop(rel_str, None)

    for dst_rel in stage_symlinks:
        _unlink_regular_file_in_root(resolved_root, dst_rel)

    if pending_symlinks is not None:
        pending_symlinks.update(stage_symlinks)
    elif stage_symlinks:
        _materialize_symlinks(work_root, stage_symlinks)


def _run_aa_extract(
    stream: bytes,
    out_dir: Path,
    include_paths: list[str],
    pending_symlinks: dict[str, str] | None = None,
    allowed_prefixes: list[str] | None = None,
) -> None:
    scanner = _YaaEntryScanner(include_paths, allowed_prefixes=allowed_prefixes)
    scanner.feed(stream)
    scanner.finish()
    with tempfile.TemporaryDirectory(prefix="bridgepatcher-t2-aa-") as stage_str:
        stage_dir = Path(stage_str)
        cmd = _aa_extract_cmd(stage_dir, include_paths)
        res = subprocess.run(cmd, input=stream, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if res.returncode != 0:
            err = res.stderr.decode("utf-8", errors="replace").strip()
            raise ValueError(f"aa extract failed (exit {res.returncode}): {err or 'unknown error'}")
        _merge_extracted_tree(
            stage_dir,
            out_dir,
            pending_symlinks=pending_symlinks,
            scanned_symlinks=scanner.symlinks,
            scanned_dirs=scanner.dirs,
        )


def _probe_pbzx_first_path(raw_fh, block_off: int, block_len: int) -> str | None:
    """Read only the leading prefix of a pbzx block to obtain its first YAA1/AA01 path."""
    raw_fh.seek(block_off)
    chunk = raw_fh.read(min(block_len, _PBZX_PROBE_READ_BYTES))
    if chunk[:6] == _XZ_MAGIC:
        dec = lzma.LZMADecompressor()
        try:
            sample = dec.decompress(chunk, max_length=_PBZX_PROBE_DECOMP_BYTES)
        except lzma.LZMAError:
            return None
    else:
        sample = chunk
    for _, pstr in _parse_yaa_headers(sample):
        return pstr
    return None


def _find_prefix_slice_in_stored_payload(
    raw_fh,
    blocks: list[tuple[int, int]],
    prefix: str,
) -> bytes | None:
    """
    Binary-search a sorted pbzx/YAA1 payload part using lightweight leading-prefix
    probes and return only the exact contiguous YAA1/AA01 byte slice covering `prefix`.
    """
    if not blocks:
        return None

    prefix_dir = prefix + "/"
    first_cache: dict[int, str | None] = {}
    full_cache: dict[int, bytes] = {}

    def get_first_pat(idx: int) -> str | None:
        if idx not in first_cache:
            pat = _probe_pbzx_first_path(raw_fh, *blocks[idx])
            if pat is None and blocks[idx][1] > _PBZX_PROBE_READ_BYTES:
                decompressed = _decompress_pbzx_block(raw_fh, *blocks[idx])
                for _, pstr in _parse_yaa_headers(decompressed):
                    pat = pstr
                    break
                if pat is not None:
                    if len(full_cache) >= 4:
                        full_cache.clear()
                    full_cache[idx] = decompressed
            first_cache[idx] = pat
        return first_cache[idx]

    def first_pat_at_or_before(idx: int, floor: int) -> tuple[int, str | None]:
        probe = idx
        while probe >= floor:
            pat = get_first_pat(probe)
            if pat is not None:
                return probe, pat
            probe -= 1
        return -1, None

    p0 = get_first_pat(0)
    if p0 is not None and p0 != prefix and not p0.startswith(prefix_dir) and p0 > prefix_dir:
        return None

    # Find the largest block index whose first path is strictly before `prefix`
    lo, hi = 0, len(blocks) - 1
    best_before = -1
    while lo <= hi:
        mid = (lo + hi) // 2
        probe_idx, probe_pat = first_pat_at_or_before(mid, lo)
        if probe_pat is None:
            lo = mid + 1
        elif probe_pat < prefix:
            best_before = probe_idx
            lo = mid + 1
        else:
            hi = probe_idx - 1

    # Scan forward from `best_before` (or 0), preserving a 4 KB overlap tail so
    # headers straddling an 8 MB pbzx block boundary are never missed.
    buf = bytearray()
    tail = b""
    start_off: int | None = None
    end_off: int | None = None
    idx = max(0, best_before)

    while idx < len(blocks):
        decompressed = full_cache.pop(idx, None)
        if decompressed is None:
            decompressed = _decompress_pbzx_block(raw_fh, *blocks[idx])

        if start_off is None:
            window = tail + decompressed
            for off, pstr in _parse_yaa_headers(window):
                matches = pstr == prefix or pstr.startswith(prefix_dir)
                if matches:
                    if start_off is None:
                        buf = bytearray(window)
                        start_off = off
                elif pstr > prefix_dir:
                    if start_off is not None:
                        end_off = off
                        break
                    return None
            if end_off is not None:
                break
            if start_off is None:
                tail = window[-_YAA_MAX_HDR_BYTES:]
        else:
            prev_len = len(buf)
            buf.extend(decompressed)
            scan_base = max(start_off + 1, prev_len - _YAA_MAX_HDR_BYTES)
            for rel_off, pstr in _parse_yaa_headers(bytes(buf[scan_base:])):
                matches = pstr == prefix or pstr.startswith(prefix_dir)
                if not matches and pstr > prefix_dir:
                    end_off = scan_base + rel_off
                    break
            if end_off is not None:
                break
        idx += 1

    if start_off is None:
        return None
    return bytes(buf[start_off:end_off])


def _extract_prefix_from_stored_payload(
    raw_fh,
    blocks: list[tuple[int, int]],
    prefix: str,
    out_dir: Path,
    pending_symlinks: dict[str, str] | None = None,
    allowed_prefixes: list[str] | None = None,
) -> bool:
    stream = _find_prefix_slice_in_stored_payload(raw_fh, blocks, prefix)
    if stream is None:
        return False
    _run_aa_extract(
        stream,
        out_dir,
        [prefix],
        pending_symlinks=pending_symlinks,
        allowed_prefixes=allowed_prefixes,
    )
    return True


def _extract_from_compressed_payload(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    prefixes: list[str],
    out_dir: Path,
    pending_symlinks: dict[str, str] | None = None,
) -> None:
    """Fallback sequential pbzx stream extraction for deflate-compressed payload.NNN members."""
    with zf.open(info, "r") as stream_in:
        if stream_in.read(4) != _PBZX_MAGIC:
            return
        if len(stream_in.read(8)) < 8:
            return
        scanner = _YaaEntryScanner(prefixes, allowed_prefixes=prefixes)
        with tempfile.TemporaryDirectory(prefix="bridgepatcher-t2-aa-") as stage_str:
            stage_dir = Path(stage_str)
            cmd = _aa_extract_cmd(stage_dir, prefixes)
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            assert proc.stdin is not None and proc.stderr is not None
            try:
                while True:
                    hdr = stream_in.read(16)
                    if len(hdr) < 16:
                        break
                    _flags, clen = struct.unpack(">QQ", hdr)
                    if clen == 0 or clen > _PBZX_MAX_BLOCK:
                        break
                    chunk = stream_in.read(clen)
                    if len(chunk) < clen:
                        break
                    out_chunk = lzma.decompress(chunk) if chunk[:6] == _XZ_MAGIC else chunk
                    scanner.feed(out_chunk)
                    try:
                        proc.stdin.write(out_chunk)
                    except BrokenPipeError:
                        break
                scanner.finish()
            except Exception:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
                proc.kill()
                proc.stderr.close()
                proc.wait()
                raise
            try:
                proc.stdin.close()
            except OSError:
                pass
            stderr_bytes = proc.stderr.read()
            proc.stderr.close()
            proc.wait()
            if proc.returncode != 0:
                err = stderr_bytes.decode("utf-8", errors="replace").strip()
                raise ValueError(f"aa extract failed on {info.filename} (exit {proc.returncode}): {err or 'unknown error'}")
            _merge_extracted_tree(
                stage_dir,
                out_dir,
                pending_symlinks=pending_symlinks,
                scanned_symlinks=scanner.symlinks,
                scanned_dirs=scanner.dirs,
            )


def _is_safe_rel_path(rel: str) -> bool:
    if not rel or rel.startswith("/") or "\\" in rel:
        return False
    parts = Path(rel).parts
    return bool(parts) and all(part not in ("", ".", "..") for part in parts)


def _parse_links_for_prefix(links_text: str, target_prefix: str) -> list[tuple[str, str]]:
    """
    Parse Apple OTA AssetData/payloadv2/links.txt and return (src_rel, dst_rel)
    hardlink pairs whose destination lies inside target_prefix/.
    """
    pairs: list[tuple[str, str]] = []
    target_dir = target_prefix + "/"
    current_src: str | None = None
    for raw_line in links_text.splitlines():
        if raw_line.startswith("="):
            candidate = raw_line[1:]
            current_src = candidate if _is_safe_rel_path(candidate) else None
        elif raw_line.startswith("+"):
            dst = raw_line[1:]
            if current_src and dst.startswith(target_dir) and _is_safe_rel_path(dst):
                pairs.append((current_src, dst))
    return pairs


def _resolve_no_symlink_dir(
    resolved_root: Path,
    rel_parts: tuple[str, ...],
    create_dirs: bool = False,
) -> Path | None:
    """
    Walk directory components under resolved_root without traversing any symlinked
    directory, optionally creating missing directories with mode 0o755.
    """
    cur = resolved_root
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Rejected symlink directory component in archive: {part}")
        if not cur.exists():
            if not create_dirs:
                return None
            cur.mkdir(mode=0o755)
        elif not cur.is_dir():
            raise ValueError(f"Rejected non-directory component in archive: {part}")
    if not _is_within(cur.resolve(strict=True), resolved_root):
        raise ValueError(f"Archive directory resolved outside extraction root: {cur}")
    return cur


def _apply_hardlinks(work_root: Path, pairs: list[tuple[str, str]]) -> None:
    resolved_root = work_root.resolve(strict=True)

    for src_rel, dst_rel in pairs:
        if not _is_safe_rel_path(src_rel) or not _is_safe_rel_path(dst_rel):
            continue

        src_parts = Path(src_rel).parts
        dst_parts = Path(dst_rel).parts

        src_parent = _resolve_no_symlink_dir(resolved_root, src_parts[:-1], create_dirs=False)
        if src_parent is None:
            continue
        src_leaf = src_parent / src_parts[-1]
        try:
            src_mode = os.lstat(src_leaf).st_mode
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(src_mode):
            continue

        # Skip any destination that already exists as a file, directory, or symlink (including dangling).
        if os.path.lexists(resolved_root.joinpath(*dst_parts)):
            continue

        dst_parent = _resolve_no_symlink_dir(resolved_root, dst_parts[:-1], create_dirs=True)
        assert dst_parent is not None
        dst_leaf = dst_parent / dst_parts[-1]
        if os.path.lexists(dst_leaf):
            continue

        _copy_regular_file_no_follow(src_leaf, dst_leaf)


def _finalize_archive_links(
    work_root: Path,
    link_pairs: list[tuple[str, str]],
    pending_symlinks: dict[str, str],
) -> None:
    if link_pairs:
        _apply_hardlinks(work_root, link_pairs)
    if pending_symlinks:
        _materialize_symlinks(work_root, pending_symlinks)
        if link_pairs:
            _apply_hardlinks(work_root, link_pairs)


def _manifest_contains_prefix(zf: zipfile.ZipFile, manifest_info: zipfile.ZipInfo, target_prefix: str) -> bool:
    """Quick pre-check against AssetData/payloadv2/fixup.manifest to fail fast on non-matching OS installers."""
    raw = zf.read(manifest_info)
    if len(raw) < 12 or raw[:4] != _PBZX_MAGIC:
        return True
    needle = target_prefix.encode("utf-8")
    prev_tail = b""
    pos = 12
    while pos + 16 <= len(raw):
        _flags, clen = struct.unpack(">QQ", raw[pos : pos + 16])
        pos += 16
        if clen == 0 or clen > _PBZX_MAX_BLOCK or pos + clen > len(raw):
            break
        chunk = raw[pos : pos + clen]
        pos += clen
        try:
            data = lzma.decompress(chunk) if chunk[:6] == _XZ_MAGIC else chunk
        except lzma.LZMAError:
            return True
        if needle in prev_tail + data:
            return True
        prev_tail = data[-len(needle):]
    return False


def _extract_firmware_from_ota_zip(subdir: str, zip_path: Path, work_root: Path) -> Path:
    target_prefix = f"{SYSTEM_WIFI_FIRMWARE_ROOT}/{subdir}"
    fw_dir = work_root / target_prefix
    pending_symlinks: dict[str, str] = {}

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        manifest_info = next((i for i in infos if i.filename == "AssetData/payloadv2/fixup.manifest"), None)
        if manifest_info is not None and not _manifest_contains_prefix(zf, manifest_info, target_prefix):
            raise ValueError(
                f"{zip_path.name} does not contain {target_prefix} "
                f"(make sure you selected {installer_hint_for_subdir(subdir)})."
            )

        links_info = next((i for i in infos if i.filename == "AssetData/payloadv2/links.txt"), None)
        link_pairs: list[tuple[str, str]] = []
        if links_info is not None:
            links_text = zf.read(links_info).decode("utf-8", errors="replace")
            link_pairs = _parse_links_for_prefix(links_text, target_prefix)

        # Include any hardlink source paths outside target_prefix if present
        needed_prefixes: list[str] = [target_prefix]
        for src_rel, _ in link_pairs:
            if not src_rel.startswith(target_prefix + "/") and src_rel not in needed_prefixes:
                needed_prefixes.append(src_rel)

        payload_infos: list[tuple[int, zipfile.ZipInfo]] = []
        for info in infos:
            if info.filename.startswith("AssetData/payloadv2/payload."):
                suffix = info.filename.rsplit(".", 1)[-1]
                if suffix.isdigit():
                    payload_infos.append((int(suffix), info))

        if not payload_infos:
            raise ValueError(f"{zip_path.name} does not contain macOS OTA payloadv2 chunks.")

        # Scan descending (small-file and symlink buckets live in the highest-numbered parts)
        payload_infos.sort(key=lambda item: item[0], reverse=True)
        stored_parts = [info for _, info in payload_infos if info.compress_type == zipfile.ZIP_STORED]
        compressed_parts = [info for _, info in payload_infos if info.compress_type != zipfile.ZIP_STORED]

        with zip_path.open("rb") as raw_fh:
            for info in stored_parts:
                data_off = _zip_member_data_offset(raw_fh, info)
                blocks = _list_pbzx_blocks(raw_fh, data_off, info.file_size)
                extracted_any = False
                for prefix in needed_prefixes:
                    if _extract_prefix_from_stored_payload(
                        raw_fh,
                        blocks,
                        prefix,
                        work_root,
                        pending_symlinks=pending_symlinks,
                        allowed_prefixes=needed_prefixes,
                    ):
                        extracted_any = True
                if extracted_any:
                    _finalize_archive_links(work_root, link_pairs, pending_symlinks)
                    if fw_dir.is_dir() and verify_firmware_dir(subdir, fw_dir).ok:
                        return fw_dir

        # Fallback only if firmware files were still missing and compressed payload parts exist
        for info in compressed_parts:
            _extract_from_compressed_payload(zf, info, needed_prefixes, work_root, pending_symlinks)
            _finalize_archive_links(work_root, link_pairs, pending_symlinks)
            if fw_dir.is_dir() and verify_firmware_dir(subdir, fw_dir).ok:
                return fw_dir

    if work_root.is_dir():
        _finalize_archive_links(work_root, link_pairs, pending_symlinks)
    return fw_dir


def _extract_firmware_from_dmg(subdir: str, dmg_path: Path, work_root: Path) -> Path:
    if not _HDIUTIL_BIN.is_file():
        raise ValueError(f"{_HDIUTIL_BIN} is not available on this host.")
    with tempfile.TemporaryDirectory(prefix="bridgepatcher-t2-dmg-") as mnt_str:
        mnt_dir = Path(mnt_str)
        attach = subprocess.run(
            [
                str(_HDIUTIL_BIN),
                "attach",
                "-readonly",
                "-nobrowse",
                "-noverify",
                "-noautoopen",
                "-mountpoint",
                str(mnt_dir),
                str(dmg_path),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        if attach.returncode != 0:
            out = attach.stdout.decode("utf-8", errors="replace").strip()
            raise ValueError(f"Failed to mount {dmg_path.name}: {out or f'exit {attach.returncode}'}")

        try:
            msu_dir = mnt_dir / "com_apple_MobileAsset_MacSoftwareUpdate"
            zips = sorted(msu_dir.glob("*.zip")) if msu_dir.is_dir() else []
            if not zips:
                aeas = sorted(msu_dir.glob("*.aea")) if msu_dir.is_dir() else []
                if aeas:
                    raise ValueError(
                        f"{dmg_path.name} contains an encrypted .aea update archive rather than a standard "
                        f"pre-Tahoe macOS installer archive."
                    )
                raise ValueError(
                    f"No com_apple_MobileAsset_MacSoftwareUpdate/*.zip found inside {dmg_path.name}."
                )
            return _extract_firmware_from_ota_zip(subdir, zips[0], work_root)
        finally:
            detach = subprocess.run(
                [str(_HDIUTIL_BIN), "detach", "-quiet", str(mnt_dir)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            if detach.returncode != 0:
                subprocess.run(
                    [str(_HDIUTIL_BIN), "detach", "-force", "-quiet", str(mnt_dir)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )


def extract_firmware_from_installer(subdir: str, installer_path: Path, work_root: Path) -> Path:
    """
    Extract usr/share/firmware/wifi/<subdir> from a user-owned official Apple
    macOS installer (.app, InstallAssistant.pkg, SharedSupport.dmg, or OTA .zip)
    into work_root without modifying the source installer.
    """
    source = installer_path.expanduser()
    app_dmg = _installer_shared_support_dmg(source)
    if app_dmg is not None:
        return _extract_firmware_from_dmg(subdir, app_dmg, work_root)

    if not source.is_file():
        raise ValueError(f"Unsupported installer path: {source}")

    suffix = source.suffix.lower()
    if suffix == ".dmg":
        return _extract_firmware_from_dmg(subdir, source, work_root)

    if suffix == ".zip":
        return _extract_firmware_from_ota_zip(subdir, source, work_root)

    if suffix == ".pkg":
        loc = _parse_xar_shared_support(source)
        if loc is None:
            raise ValueError(f"{source.name} does not contain an uncompressed SharedSupport.dmg payload.")
        abs_offset, length = loc
        free = shutil.disk_usage(work_root).free
        needed = length + _INSTALLER_PKG_MIN_HEADROOM
        if free < needed:
            raise ValueError(
                f"Not enough free disk space to unpack SharedSupport.dmg from {source.name} "
                f"({free / 1e9:.1f} GB available, {needed / 1e9:.1f} GB needed). "
                f"Install {source.name} into /Applications first or free space and retry."
            )
        with tempfile.TemporaryDirectory(prefix="bridgepatcher-t2-pkg-") as pkg_tmp_str:
            tmp_dmg = Path(pkg_tmp_str) / "SharedSupport.dmg"
            with source.open("rb") as src_fh, tmp_dmg.open("wb") as dst_fh:
                src_fh.seek(abs_offset)
                remaining = length
                chunk_size = 16 * 1024 * 1024
                while remaining > 0:
                    buf = src_fh.read(min(chunk_size, remaining))
                    if not buf:
                        raise ValueError(f"Unexpected end of file while reading SharedSupport.dmg from {source.name}.")
                    dst_fh.write(buf)
                    remaining -= len(buf)
            return _extract_firmware_from_dmg(subdir, tmp_dmg, work_root)

    raise ValueError(f"Unsupported installer file type: {source.name}")


def _is_trusted_apple_ota_url(url: str) -> bool:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    return (
        parsed.scheme == "https"
        and parsed.path.endswith(".zip")
        and (host == "updates.cdn-apple.com" or host.endswith(".cdn-apple.com") or host.endswith(".apple.com"))
    )


class _HttpRangeFile(io.RawIOBase):
    """Seekable read-only file over an HTTPS resource supporting HTTP Range requests."""

    def __init__(self, session: requests.Session, url: str, size: int) -> None:
        if not _is_trusted_apple_ota_url(url):
            raise ValueError(f"Refusing untrusted OTA URL: {url}")
        self._session = session
        self._url = url
        self._size = size
        self._pos = 0
        self.bytes_downloaded = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            new_pos = offset
        elif whence == io.SEEK_CUR:
            new_pos = self._pos + offset
        elif whence == io.SEEK_END:
            new_pos = self._size + offset
        else:
            raise ValueError(f"Unsupported whence: {whence}")
        if new_pos < 0:
            raise ValueError("Negative seek position")
        self._pos = new_pos
        return self._pos

    def tell(self) -> int:
        return self._pos

    def read(self, n: int = -1) -> bytes:
        if self._pos >= self._size:
            return b""
        if n < 0 or self._pos + n > self._size:
            n = self._size - self._pos
        if n == 0:
            return b""

        end = self._pos + n - 1
        last_err: Exception | None = None
        for attempt in range(3):
            try:
                with self._session.get(
                    self._url,
                    headers={"Range": f"bytes={self._pos}-{end}"},
                    timeout=_HTTP_TIMEOUT,
                    stream=True,
                ) as resp:
                    if not _is_trusted_apple_ota_url(resp.url):
                        raise ValueError(f"Refused redirect to untrusted OTA URL: {resp.url}")
                    if resp.status_code in (500, 502, 503, 504) and attempt < 2:
                        time.sleep(0.5 * (attempt + 1))
                        continue
                    if resp.status_code != 206 and not (resp.status_code == 200 and self._pos == 0 and n == self._size):
                        raise OSError(f"Apple CDN returned HTTP {resp.status_code} for Range bytes={self._pos}-{end}")

                    cl_hdr = resp.headers.get("Content-Length")
                    if cl_hdr is not None:
                        try:
                            if int(cl_hdr) > n:
                                raise OSError(f"Apple CDN response length {cl_hdr} exceeds requested {n} bytes")
                        except ValueError:
                            pass

                    chunks: list[bytes] = []
                    got = 0
                    for piece in resp.iter_content(chunk_size=65536):
                        if not piece:
                            continue
                        got += len(piece)
                        if got > n:
                            raise OSError(f"Apple CDN response exceeded requested {n} bytes")
                        chunks.append(piece)
                    data = b"".join(chunks)
                    self._pos += len(data)
                    self.bytes_downloaded += len(data)
                    return data
            except requests.RequestException as exc:
                last_err = exc
                if attempt < 2:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise OSError(f"Network error reading from Apple update CDN: {exc}") from exc

        raise OSError(f"Failed reading from Apple update CDN: {last_err}")

    def readinto(self, b) -> int:
        data = self.read(len(b))
        count = len(data)
        b[:count] = data
        return count


def _target_major_versions_for_subdir(subdir: str) -> list[int]:
    majors: list[int] = []
    for rev_name, _ in get_verified_manifests(subdir):
        m = re.search(r"macOS\s+(\d+)", rev_name)
        if m:
            val = int(m.group(1))
            if val not in majors:
                majors.append(val)
    return majors


def _parse_version_tuple(ver: str) -> tuple[int, ...]:
    parts: list[int] = []
    for tok in ver.split("."):
        if tok.isdigit():
            parts.append(int(tok))
        else:
            break
    return tuple(parts)


def _query_pallas_with_curl(query_body: bytes) -> str:
    """
    Query Apple's Pallas catalog with macOS /usr/bin/curl, so gdmf.apple.com's Apple Root CA
    certificate is strictly verified against the macOS System Root Keychain
    """
    if not _CURL_BIN.is_file():
        raise ValueError(f"{_CURL_BIN} is not available on this host.")

    res = subprocess.run(
        [
            str(_CURL_BIN),
            "-fsS",
            "--max-time",
            "20",
            "--user-agent",
            network_handler.USER_AGENT,
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            _PALLAS_ASSETS_URL,
        ],
        input=query_body,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=25,
        check=False,
    )
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"Could not reach Apple update catalog ({err or f'exit {res.returncode}'}).")

    return res.stdout.decode("utf-8", errors="replace")


def discover_apple_ota_urls(subdir: str) -> list[tuple[str, str, str]]:
    """
    Query Apple's public Pallas OTA catalog for official full pre-Tahoe macOS update
    archives matching the verified manifest major versions for `subdir`.
    Returns [(os_version, build, https_url), ...] ordered by manifest priority.
    """
    # MacBookPro16,3 supports macOS 11-15 so Pallas returns all current public
    # full macOS OTA archives (Sequoia, Sonoma, Ventura, Monterey) in one query.
    query_body = json.dumps({
        "ClientVersion": 2,
        "AssetType": "com.apple.MobileAsset.MacSoftwareUpdate",
        "AssetAudience": _PALLAS_PUBLIC_AUDIENCE,
        "ProductType": "MacBookPro16,3",
        "HWModelStr": "J223AP",
        "ProductVersion": "14.0",
        "Build": "23A344",
        "CompatibilityVersion": 20,
        "DeviceName": "Mac",
    }).encode("utf-8")

    # gdmf.apple.com's certificate chains to Apple Root CA, which certifi doesn't include:
    # it's verified strictly against Apple's roots from the macOS System Roots keychain,
    # sent like every other request with Safari's TLS handshake (network_handler.SESSION).
    # Without those roots, macOS's /usr/bin/curl verifies it against the system keychain.
    apple_roots = network_handler.apple_root_ca_bundle()
    if apple_roots:
        try:
            response = network_handler.SESSION.post(
                _PALLAS_ASSETS_URL,
                data=query_body,
                headers={"Content-Type": "application/json"},
                timeout=20,
                verify=apple_roots,
            )
            response.raise_for_status()
        except requests.RequestException as exc:
            raise ValueError(f"Could not reach Apple update catalog ({exc}).") from exc
        catalog_text = response.text
    else:
        catalog_text = _query_pallas_with_curl(query_body)

    parts = catalog_text.strip().split(".")
    if len(parts) < 2:
        raise ValueError("Unexpected response from Apple update catalog.")

    payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        catalog = json.loads(base64.urlsafe_b64decode(payload_b64))
    except (ValueError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to decode Apple update catalog: {exc}") from exc

    target_majors = _target_major_versions_for_subdir(subdir)
    candidates: list[tuple[int, tuple[int, ...], str, str, str]] = []
    for asset in catalog.get("Assets", []):
        if not isinstance(asset, dict):
            continue
        if asset.get("PrerequisiteBuild"):
            continue
        if int(asset.get("_DownloadSize", 0) or 0) < 1_000_000_000:
            continue
        os_ver = str(asset.get("OSVersion") or "").strip()
        build = str(asset.get("Build") or "").strip()
        base_url = str(asset.get("__BaseURL") or "")
        rel_path = str(asset.get("__RelativePath") or "")
        full_url = f"{base_url}{rel_path}"
        if not os_ver or not _is_trusted_apple_ota_url(full_url):
            continue
        ver_tuple = _parse_version_tuple(os_ver)
        if not ver_tuple:
            continue
        major = ver_tuple[0]
        if target_majors and major not in target_majors:
            continue
        if major >= 26:
            continue
        priority = target_majors.index(major) if target_majors else -major
        candidates.append((priority, tuple(-x for x in ver_tuple), os_ver, build, full_url))

    candidates.sort(key=lambda item: (item[0], item[1]))
    return [(os_ver, build, url) for _, _, os_ver, build, url in candidates]


def _parse_positive_int(raw: str | None) -> int:
    if not raw:
        return 0
    try:
        value = int(raw.strip())
    except ValueError:
        return 0
    return max(0, value)


def _probe_remote_ota_range(session: requests.Session, url: str) -> tuple[str, int]:
    """
    Resolve the final trusted Apple CDN URL and archive size, verifying HTTP byte-range
    support. Uses a fast HEAD check when the server advertises Accept-Ranges: bytes and
    Content-Length, and falls back to a 1-byte GET Range probe when mobile hotspots or
    carrier proxies strip HEAD range headers (or reject HEAD with 405/501).
    """
    resolved_url = url
    content_len = 0
    try:
        with session.head(url, timeout=_HTTP_TIMEOUT, allow_redirects=True) as head:
            if head.status_code not in (405, 501):
                head.raise_for_status()
                if not _is_trusted_apple_ota_url(head.url):
                    raise ValueError(f"Refused redirect to untrusted OTA URL: {head.url}")
                resolved_url = head.url
                content_len = _parse_positive_int(head.headers.get("Content-Length"))
                accept_tokens = [tok.strip().lower() for tok in head.headers.get("Accept-Ranges", "").split(",")]
                if content_len > 0 and "bytes" in accept_tokens:
                    return resolved_url, content_len
    except requests.RequestException as exc:
        raise ValueError(f"Failed contacting Apple update CDN: {exc}") from exc

    # HEAD omitted Accept-Ranges: bytes or Content-Length (common on phone hotspots /
    # carrier proxies) or returned 405/501; verify actual 206 Partial Content support
    # with a 1-byte probe without downloading the full archive.
    try:
        with session.get(
            resolved_url,
            headers={"Range": "bytes=0-0"},
            timeout=_HTTP_TIMEOUT,
            allow_redirects=True,
            stream=True,
        ) as probe:
            if not _is_trusted_apple_ota_url(probe.url):
                raise ValueError(f"Refused redirect to untrusted OTA URL: {probe.url}")
            if probe.status_code != 206:
                raise ValueError(
                    f"Apple update CDN did not support byte-range requests (HTTP {probe.status_code}). "
                    "Some phone hotspots or carrier proxies block partial downloads; try a standard Wi-Fi or wired network."
                )

            probe_cl = probe.headers.get("Content-Length")
            if probe_cl is not None:
                try:
                    probe_cl_int: int | None = int(probe_cl.strip())
                except ValueError:
                    probe_cl_int = None
                if probe_cl_int is not None and probe_cl_int > 1:
                    raise ValueError("Apple update CDN returned more than 1 byte for a 1-byte Range probe.")

            cr_match = re.match(
                r"^\s*bytes\s+0-0/(\d+|\*)\s*$",
                probe.headers.get("Content-Range", ""),
                re.IGNORECASE,
            )
            if cr_match is None:
                raise ValueError("Apple update CDN returned HTTP 206 without a valid Content-Range header.")

            total_token = cr_match.group(1)
            total_len = _parse_positive_int(total_token) if total_token != "*" else content_len
            if total_len <= 0:
                raise ValueError("Apple update CDN did not report archive Content-Length.")

            sample = b""
            for chunk in probe.iter_content(chunk_size=2):
                if not chunk:
                    continue
                sample += chunk
                if len(sample) > 1:
                    raise ValueError("Apple update CDN returned more than 1 byte for a 1-byte Range probe.")
            if len(sample) != 1:
                raise ValueError("Apple update CDN returned an empty 1-byte Range probe response.")

            logging.info(
                f"- Apple CDN HEAD omitted Accept-Ranges/Content-Length; "
                f"verified byte-range support via 1-byte Range probe ({total_len} bytes)"
            )
            return probe.url, total_len
    except requests.RequestException as exc:
        raise ValueError(f"Failed probing Apple update CDN byte-range support: {exc}") from exc


def _extract_firmware_from_remote_ota_url(subdir: str, url: str, work_root: Path) -> tuple[Path, int]:
    """
    Extract usr/share/firmware/wifi/<subdir> directly from an official Apple OTA .zip URL
    using HTTP Range requests, transferring only the required firmware slices (~60 MB
    instead of the full ~14-15 GB installer).
    """
    if not _is_trusted_apple_ota_url(url):
        raise ValueError(f"Refusing untrusted OTA URL: {url}")

    target_prefix = f"{SYSTEM_WIFI_FIRMWARE_ROOT}/{subdir}"
    fw_dir = work_root / target_prefix
    total_downloaded = 0
    pending_symlinks: dict[str, str] = {}

    with network_handler.new_session() as meta_sess:
        resolved_url, content_len = _probe_remote_ota_range(meta_sess, url)

        rfh = _HttpRangeFile(meta_sess, resolved_url, content_len)
        with zipfile.ZipFile(rfh, "r") as zf:
            infos = zf.infolist()
            manifest_info = next((i for i in infos if i.filename == "AssetData/payloadv2/fixup.manifest"), None)
            if manifest_info is not None and not _manifest_contains_prefix(zf, manifest_info, target_prefix):
                raise ValueError(f"Remote Apple archive does not contain {target_prefix}.")

            links_info = next((i for i in infos if i.filename == "AssetData/payloadv2/links.txt"), None)
            link_pairs: list[tuple[str, str]] = []
            if links_info is not None:
                links_text = zf.read(links_info).decode("utf-8", errors="replace")
                link_pairs = _parse_links_for_prefix(links_text, target_prefix)

            needed_prefixes: list[str] = [target_prefix]
            for src_rel, _ in link_pairs:
                if not src_rel.startswith(target_prefix + "/") and src_rel not in needed_prefixes:
                    needed_prefixes.append(src_rel)

            payload_infos: list[tuple[int, zipfile.ZipInfo]] = []
            for info in infos:
                if info.filename.startswith("AssetData/payloadv2/payload."):
                    suffix = info.filename.rsplit(".", 1)[-1]
                    if suffix.isdigit():
                        payload_infos.append((int(suffix), info))
            if not payload_infos:
                raise ValueError("Remote Apple archive does not contain payloadv2 chunks.")

            payload_infos.sort(key=lambda item: item[0], reverse=True)
            stored_parts = [info for _, info in payload_infos if info.compress_type == zipfile.ZIP_STORED]
            compressed_parts = [info for _, info in payload_infos if info.compress_type != zipfile.ZIP_STORED]

        total_downloaded += rfh.bytes_downloaded

        def _scan_remote_part(info: zipfile.ZipInfo) -> tuple[list[tuple[str, bytes]], int]:
            with network_handler.new_session() as part_sess:
                part_fh = _HttpRangeFile(part_sess, resolved_url, content_len)
                data_off = _zip_member_data_offset(part_fh, info)
                blocks = _list_pbzx_blocks(part_fh, data_off, info.file_size)
                hits: list[tuple[str, bytes]] = []
                for pfx in needed_prefixes:
                    slice_bytes = _find_prefix_slice_in_stored_payload(part_fh, blocks, pfx)
                    if slice_bytes is not None:
                        hits.append((pfx, slice_bytes))
                return hits, part_fh.bytes_downloaded

        with concurrent.futures.ThreadPoolExecutor(max_workers=_REMOTE_BATCH_SIZE) as pool:
            for bstart in range(0, len(stored_parts), _REMOTE_BATCH_SIZE):
                batch = stored_parts[bstart : bstart + _REMOTE_BATCH_SIZE]
                results = list(pool.map(_scan_remote_part, batch))
                extracted_any = False
                for hits, rx_bytes in results:
                    total_downloaded += rx_bytes
                    for pfx, slice_bytes in hits:
                        _run_aa_extract(
                            slice_bytes,
                            work_root,
                            [pfx],
                            pending_symlinks=pending_symlinks,
                            allowed_prefixes=needed_prefixes,
                        )
                        extracted_any = True
                if extracted_any:
                    _finalize_archive_links(work_root, link_pairs, pending_symlinks)
                    if fw_dir.is_dir() and verify_firmware_dir(subdir, fw_dir).ok:
                        return fw_dir, total_downloaded

        if compressed_parts:
            prev_rfh_rx = rfh.bytes_downloaded
            with zipfile.ZipFile(rfh, "r") as zf:
                for info in compressed_parts:
                    _extract_from_compressed_payload(zf, info, needed_prefixes, work_root, pending_symlinks)
                    _finalize_archive_links(work_root, link_pairs, pending_symlinks)
                    if fw_dir.is_dir() and verify_firmware_dir(subdir, fw_dir).ok:
                        total_downloaded += rfh.bytes_downloaded - prev_rfh_rx
                        return fw_dir, total_downloaded
            total_downloaded += rfh.bytes_downloaded - prev_rfh_rx

    if work_root.is_dir():
        _finalize_archive_links(work_root, link_pairs, pending_symlinks)
    return fw_dir, total_downloaded


def extract_firmware_from_apple_ota(
    subdir: str,
    work_root: Path,
    ota_candidates: list[tuple[str, str, str]] | None = None,
    revision: str | None = None,
) -> tuple[Path, str]:
    """
    Discover an official Apple pre-Tahoe macOS update archive for `subdir` and extract
    only usr/share/firmware/wifi/<subdir> via HTTP Range requests.
    With revision, only that one is accepted, and only its macOS version is downloaded.
    Returns (extracted_firmware_dir, source_description).
    """
    candidates = ota_candidates if ota_candidates is not None else discover_apple_ota_urls(subdir)
    major = re.search(r"macOS\s+(\d+)", revision or "")
    if major:
        candidates = [item for item in candidates if _parse_version_tuple(item[0])[:1] == (int(major.group(1)),)]
    if not candidates:
        raise ValueError(
            f"No official Apple update archive found matching {installer_hint_for_subdir(subdir)}."
        )

    last_error = "no matching firmware files found"
    for idx, (os_ver, build, url) in enumerate(candidates):
        attempt_root = work_root / f"apple-ota-{idx}"
        attempt_root.mkdir(parents=True, exist_ok=True)
        label = f"Apple macOS {os_ver} ({build}) update CDN" if build else f"Apple macOS {os_ver} update CDN"
        logging.info(f"- Fetching {subdir} firmware slices from {label}")
        try:
            extracted_dir, rx_bytes = _extract_firmware_from_remote_ota_url(subdir, url, attempt_root)
        except (ValueError, OSError, zipfile.BadZipFile, lzma.LZMAError) as exc:
            last_error = f"macOS {os_ver}: {exc}"
            logging.warning(f"- Failed fetching {subdir} from {label}: {exc}")
            continue
        res = verify_firmware_dir(subdir, extracted_dir, revision=revision)
        if res.ok:
            logging.info(f"- Extracted verified {subdir} from {label} ({rx_bytes / 1e6:.1f} MB downloaded)")
            return extracted_dir, f"{label} ({rx_bytes / 1e6:.1f} MB partial fetch)"
        detail = res.errors[0] if res.errors else "verification failed"
        last_error = f"macOS {os_ver}: {detail}"
        logging.warning(f"- Extracted {subdir} from {label} failed verification: {detail}")

    raise ValueError(f"Could not fetch verified {subdir} firmware from Apple update CDN ({last_error}).")


def find_verified_donor_dir(
    model: str,
    explicit_source: Path | None = None,
    revision: str | None = None,
) -> tuple[Path | None, list[FirmwareVerificationResult]]:
    """
    Locate and cryptographically verify a local donor firmware directory for model.
    With revision, only that one is accepted.
    """
    spec = get_model_wifi_spec(model)
    if spec is None or not spec[2]:
        return None, []
    _, subdir, _ = spec

    checked: list[FirmwareVerificationResult] = []
    seen: set[Path] = set()
    for candidate in _expand_source_candidates(subdir, explicit_source):
        if not candidate.is_dir():
            continue
        try:
            key = candidate.resolve(strict=True)
        except OSError:
            continue
        if key in seen:
            continue
        seen.add(key)

        result = verify_firmware_dir(subdir, candidate, revision=revision)
        checked.append(result)
        if result.ok:
            return candidate, checked

    return None, checked


def _validate_dest_parent(resolved_target: Path, dest_dir: Path) -> None:
    """
    Ensure dest_dir's existing ancestor path does not symlink outside resolved_target
    (or /System/Volumes/Data/usr/local when targeting '/').
    """
    allowed_roots = [resolved_target]
    if resolved_target == Path("/"):
        allowed_roots.append(Path("/System/Volumes/Data/usr/local"))

    cur = dest_dir
    while cur != cur.parent and not cur.exists():
        cur = cur.parent
    resolved_ancestor = cur.resolve(strict=True)
    if not any(_is_within(resolved_ancestor, root) for root in allowed_roots):
        raise ValueError(f"Destination ancestor {cur} resolves outside allowed target root: {resolved_ancestor}")


def _write_verified_staging_tree(
    subdir: str,
    donor_dir: Path,
    staging_dir: Path,
    manifest: dict[str, tuple[str, int]] | None = None,
) -> int:
    """
    Materialize verified regular files (mode 0o644) into staging_dir after verifying
    each blob's exact byte size and SHA-256 digest against the matched manifest revision.
    """
    if manifest is None:
        donor_result = verify_firmware_dir(subdir, donor_dir)
        if not donor_result.ok:
            detail = "; ".join(donor_result.errors[:5])
            raise ValueError(f"Donor verification failed: {detail}")
        manifest = _resolve_manifest_by_revision(subdir, donor_result.revision)

    donor_root = donor_dir.resolve(strict=True)
    staging_dir.mkdir(parents=True, exist_ok=True)

    count = 0
    for filename, (expected_sha, expected_size) in manifest.items():
        src_file = (donor_dir / filename).resolve(strict=True)
        if not _is_within(src_file, donor_root) or not src_file.is_file():
            raise ValueError(f"Invalid donor file {filename}: {src_file}")

        data = src_file.read_bytes()
        if len(data) != expected_size or _sha256_bytes(data) != expected_sha:
            raise ValueError(f"Verification failed while reading {filename}")

        out_file = staging_dir / filename
        out_file.write_bytes(data)
        os.chmod(out_file, 0o644)
        count += 1

    post = verify_firmware_dir(subdir, staging_dir)
    if not post.ok:
        raise ValueError(f"Staging tree verification failed: {'; '.join(post.errors[:5])}")
    return count


def stage_firmware(
    model: str,
    computer,
    explicit_source: Path | None = None,
    target_root: Path = Path("/"),
    use_root: bool = True,
    allow_apple_download: bool = False,
    revision: str | None = None,
) -> tuple[bool, str]:
    """
    Stage cryptographically verified donor Wi-Fi firmware for model into
    <target_root>/usr/local/share/firmware/wifi/<subdir>/.

    Only runs when computer (the running Mac) is model with the expected Wi-Fi chip,
    see check_host_hardware().

    With revision, only that one is staged (used for updates): firmware from another
    revision counts neither as a source nor as already staged, and stays in place
    if the wanted one can't be found.
    """
    spec = get_model_wifi_spec(model)
    if spec is None:
        return False, f"{model} uses stock macOS Tahoe Wi-Fi firmware and does not need local firmware staging."

    chip, subdir, verified = spec
    if not verified:
        return (
            False,
            f"{model} ({chip}) does not yet have hardware-tested support or verified SHA-256 digests "
            f"in T2WLANHashstore.kext (see https://github.com/bridgepatcher/BridgePatcher/issues/1020).",
        )

    hardware_ok, hardware_message = check_host_hardware(model, computer)
    if not hardware_ok:
        return False, f"Refusing to stage {chip} firmware: {hardware_message}"

    try:
        resolved_target = resolve_target_root(target_root, require_mounted_volume=use_root)
        dest_root = resolved_target / LOCAL_WIFI_FIRMWARE_ROOT
        dest_dir = dest_root / subdir
        _validate_dest_parent(resolved_target, dest_dir)
    except (ValueError, OSError) as exc:
        return False, str(exc)

    if explicit_source is None and dest_dir.is_dir():
        existing = verify_firmware_dir(subdir, dest_dir, revision=revision)
        if existing.ok:
            return True, f"Verified {chip} firmware ({existing.matched_files} files) is already staged at {dest_dir}."

    donor_dir, checked = find_verified_donor_dir(model, explicit_source=explicit_source, revision=revision)
    donor_label = str(donor_dir) if donor_dir is not None else ""
    installer_candidates: list[Path] = []
    if donor_dir is None:
        if explicit_source is not None and is_installer_source(explicit_source):
            installer_candidates = [explicit_source.expanduser()]
        elif explicit_source is None:
            installer_candidates = find_local_installer_sources(subdir=subdir)

    can_fetch_apple = allow_apple_download and explicit_source is None
    if donor_dir is None and not installer_candidates and not can_fetch_apple:
        if explicit_source is not None:
            detail = checked[0].errors[0] if checked and checked[0].errors else "no matching firmware files found"
            return False, f"No verified {subdir} firmware found under {explicit_source} ({detail})."
        return (
            False,
            f"No verified local {subdir} donor firmware found in /usr/share/firmware/wifi/, "
            f"/Volumes/*/usr/share/firmware/wifi/, or /Applications/Install macOS *.app. "
            f"Run this from macOS 12-15 before upgrading, pass --t2_wifi_source "
            f"<path-to-pre-Tahoe-volume-folder-or-installer>, or pass --t2_wifi_fetch_apple "
            f"to fetch only the required firmware slices (~60 MB) from Apple's update CDN.",
        )

    if donor_dir is not None and donor_dir.resolve(strict=True) == (dest_dir.resolve() if dest_dir.exists() else dest_dir):
        return True, f"Verified {chip} firmware is already staged at {dest_dir}."

    try:
        with tempfile.TemporaryDirectory(prefix="bridgepatcher-t2-wifi-") as tmp_str:
            tmp_root = Path(tmp_str)
            donor_result: FirmwareVerificationResult | None = None

            if donor_dir is not None:
                donor_result = checked[-1] if checked and checked[-1].ok else verify_firmware_dir(subdir, donor_dir, revision=revision)
                if not donor_result.ok:
                    detail = donor_result.errors[0] if donor_result.errors else "verification failed"
                    return False, f"Verification failed for donor {donor_dir}: {detail}"
            else:
                last_error = "no matching firmware files found"
                for idx, inst_path in enumerate(installer_candidates):
                    extract_root = tmp_root / f"extract-{idx}"
                    extract_root.mkdir(parents=True, exist_ok=True)
                    logging.info(f"- Extracting {subdir} firmware from {inst_path}")
                    try:
                        extracted_dir = extract_firmware_from_installer(subdir, inst_path, extract_root)
                    except (ValueError, OSError, zipfile.BadZipFile, lzma.LZMAError) as exc:
                        last_error = f"{inst_path.name}: {exc}"
                        logging.warning(f"- Failed extracting {subdir} from {inst_path}: {exc}")
                        continue
                    candidate_result = verify_firmware_dir(subdir, extracted_dir, revision=revision)
                    if candidate_result.ok:
                        donor_dir = extracted_dir
                        donor_result = candidate_result
                        donor_label = str(inst_path)
                        break
                    detail = candidate_result.errors[0] if candidate_result.errors else "verification failed"
                    last_error = f"{inst_path.name}: {detail} (ensure this is {installer_hint_for_subdir(subdir)})"
                    logging.warning(f"- Extracted {subdir} from {inst_path} failed verification: {detail}")

                if (donor_dir is None or donor_result is None or not donor_result.ok) and can_fetch_apple:
                    remote_root = tmp_root / "extract-apple-cdn"
                    remote_root.mkdir(parents=True, exist_ok=True)
                    try:
                        extracted_dir, remote_label = extract_firmware_from_apple_ota(subdir, remote_root, revision=revision)
                        candidate_result = verify_firmware_dir(subdir, extracted_dir, revision=revision)
                        if candidate_result.ok:
                            donor_dir = extracted_dir
                            donor_result = candidate_result
                            donor_label = remote_label
                        else:
                            detail = candidate_result.errors[0] if candidate_result.errors else "verification failed"
                            last_error = f"Apple CDN: {detail}"
                    except (ValueError, OSError, zipfile.BadZipFile, lzma.LZMAError) as exc:
                        last_error = str(exc)
                        logging.warning(f"- Failed fetching {subdir} from Apple update CDN: {exc}")

                if donor_dir is None or donor_result is None or not donor_result.ok:
                    if can_fetch_apple and not installer_candidates:
                        return False, f"Could not fetch verified {subdir} firmware from Apple ({last_error})."
                    return False, f"Could not extract verified {subdir} firmware from installer ({last_error})."

            matched_manifest = _resolve_manifest_by_revision(subdir, donor_result.revision)
            staging_dir = tmp_root / subdir
            count = _write_verified_staging_tree(subdir, donor_dir, staging_dir, manifest=matched_manifest)

            need_privilege = use_root and os.geteuid() != 0
            if not need_privilege:
                dest_root.mkdir(mode=0o755, parents=True, exist_ok=True)
                if dest_dir.exists() or dest_dir.is_symlink():
                    if dest_dir.is_symlink() or dest_dir.is_file():
                        dest_dir.unlink()
                    else:
                        shutil.rmtree(dest_dir)
                shutil.copytree(staging_dir, dest_dir, symlinks=False)
                for item in dest_dir.iterdir():
                    if item.is_file():
                        os.chmod(item, 0o644)
            else:
                # Stage into a root-owned 0755 directory and re-verify before copying
                # into dest_dir so another process of the same user cannot swap files
                # between verification and the privileged install.
                with utilities.root_owned_staging_dir("t2-wifi-") as root_stage:
                    root_staged_dir = root_stage / subdir
                    stage_commands = [
                        ["/bin/cp", "-RP", str(staging_dir), str(root_staged_dir)],
                        ["/usr/sbin/chown", "-R", "root:wheel", str(root_staged_dir)],
                        ["/bin/chmod", "0755", str(root_staged_dir)],
                    ]
                    for cmd in stage_commands:
                        res = subprocess_wrapper.run_as_root(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                        if res.returncode != 0:
                            subprocess_wrapper.log(res)
                            raw_out = res.stdout.decode(errors="replace") if isinstance(res.stdout, bytes) else res.stdout
                            if raw_out and "User canceled" in raw_out:
                                return False, "Administrator authorization was canceled; firmware was not staged."
                            return False, f"Failed while staging {subdir} into root staging directory (command: {cmd[0]})."

                    staged_check = verify_firmware_dir(subdir, root_staged_dir)
                    if not staged_check.ok:
                        return False, f"Root staging verification failed for {subdir}: {'; '.join(staged_check.errors[:5])}"

                    _validate_dest_parent(resolved_target, dest_dir)
                    # Copied next to dest_dir first, so a failed copy leaves working firmware in place
                    new_dir = dest_root / f".{subdir}.new"
                    manifest_files = [str(new_dir / filename) for filename in sorted(matched_manifest)]
                    commands: list[list[str]] = []
                    if not dest_root.is_dir():
                        commands.append(["/bin/mkdir", "-p", str(dest_root)])
                        commands.append(["/bin/chmod", "0755", str(dest_root)])
                    commands.extend([
                        ["/bin/rm", "-rf", str(new_dir)],
                        ["/bin/cp", "-RP", str(root_staged_dir), str(new_dir)],
                        ["/usr/sbin/chown", "-R", "root:wheel", str(new_dir)],
                        ["/bin/chmod", "0755", str(new_dir)],
                        ["/bin/chmod", "0644", *manifest_files],
                        ["/bin/rm", "-rf", str(dest_dir)],
                        ["/bin/mv", str(new_dir), str(dest_dir)],
                    ])
                    for cmd in commands:
                        res = subprocess_wrapper.run_as_root(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                        if res.returncode != 0:
                            subprocess_wrapper.log(res)
                            raw_out = res.stdout
                            if isinstance(raw_out, bytes):
                                raw_out = raw_out.decode(errors="replace")
                            if raw_out and "User canceled" in raw_out:
                                return False, "Administrator authorization was canceled; firmware was not staged."
                            return False, f"Failed while staging {subdir} into {dest_dir} (command: {cmd[0]})."
    except (ValueError, OSError) as exc:
        return False, f"Failed while staging {subdir} into {dest_dir}: {exc}"

    post_dest = verify_firmware_dir(subdir, dest_dir)
    if not post_dest.ok:
        if use_root and os.geteuid() != 0:
            subprocess_wrapper.run_as_root(["/bin/rm", "-rf", str(dest_dir)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        elif dest_dir.exists() or dest_dir.is_symlink():
            if dest_dir.is_symlink() or dest_dir.is_file():
                dest_dir.unlink(missing_ok=True)
            else:
                shutil.rmtree(dest_dir, ignore_errors=True)
        return False, f"Post-stage verification failed for {dest_dir}: {'; '.join(post_dest.errors[:5])}"

    rev_suffix = f" ({post_dest.revision})" if post_dest.revision and post_dest.revision != "default" else ""
    return True, f"Staged and verified {count} {chip} firmware files{rev_suffix} from {donor_label} to {dest_dir} (SSV untouched)."
