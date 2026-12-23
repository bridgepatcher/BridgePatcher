#!/usr/bin/env python3
"""check_t1_aks_patch.py: verify the T1 macOS Tahoe Kernel -> Patch entries.

Checks that the OpenCore Kernel -> Patch entries in payloads/Config/config.plist for
AppleKeyStore-Tahoe and AppleCredentialManager:
  1. Have valid template metadata (Enabled=False, expected Identifier, MinKernel=25.0.0,
     Count=1, equal-length Find/Replace/Mask/ReplaceMask).
  2. Match the x86_64 slice of the bundled kext executable (resolved from constants.py)
     exactly once using OpenCore's DataPatcher masked byte comparison, with non-overlapping
     patch ranges.
  3. Match stock macOS kexts zero times when checked on macOS or when --stock-aks /
     --stock-acm is provided.
"""

from __future__ import annotations

import argparse
import ast
import plistlib
import struct
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path

AKS_PATCH_COMMENTS = (
    "Route AppleKeyStore-Tahoe 1.3.0 booted volume (-6) in get_device_state to local SKS",
    "Route AppleKeyStore-Tahoe 1.3.0 booted volume (-6) in get_device_state_gated to local SKS",
    "Route AppleKeyStore-Tahoe 1.3.0 booted volume (-6) in change_lock_state to local SKS",
    "Allow AppleKeyStore-Tahoe 1.3.0 sel 0x0c (unlock_bag) Tahoe 5-scalar input",
    "Allow AppleKeyStore-Tahoe 1.3.0 sel 0x0f (change_secret) Tahoe 12-scalar input",
    "Pad AppleKeyStore-Tahoe 1.3.0 sel 0x39 (remote_peer_get_state) Tahoe DER hook",
    "Pad AppleKeyStore-Tahoe 1.3.0 sel 0x39 (remote_peer_get_state) Tahoe DER helper",
    "Notify lock state change after AppleKeyStore-Tahoe 1.3.0 unlock_the_device",
)
ACM_PATCH_COMMENTS = (
    "Allow AppleCredentialManager 1.0.0 Tahoe param 0x0e (transport encryption version)",
)
DEFAULT_STOCK_AKS = Path("/System/Library/Extensions/AppleKeyStore.kext/Contents/MacOS/AppleKeyStore")
DEFAULT_STOCK_ACM = Path("/System/Library/Extensions/AppleCredentialManager.kext/Contents/MacOS/AppleCredentialManager")


@dataclass(frozen=True)
class PatchGroup:
    label: str
    version_attr: str
    expected_version: str
    identifier: str
    zip_template: str
    exec_suffix: str
    comments: tuple[str, ...]
    default_stock: Path


PATCH_GROUPS = (
    PatchGroup(
        label="AppleKeyStore-Tahoe",
        version_attr="t1_key_store_tahoe_version",
        expected_version="1.3.0",
        identifier="com.apple.driver.AppleKeyStore",
        zip_template="AppleKeyStore-Tahoe-v{version}.zip",
        exec_suffix="/Contents/MacOS/AppleKeyStore",
        comments=AKS_PATCH_COMMENTS,
        default_stock=DEFAULT_STOCK_AKS,
    ),
    PatchGroup(
        label="AppleCredentialManager",
        version_attr="t1_credential_version",
        expected_version="1.0.0",
        identifier="com.apple.driver.AppleCredentialManager",
        zip_template="AppleCredentialManager-v{version}.zip",
        exec_suffix="/Contents/MacOS/AppleCredentialManager",
        comments=ACM_PATCH_COMMENTS,
        default_stock=DEFAULT_STOCK_ACM,
    ),
)


def _extract_x86_64_slice(raw: bytes) -> bytes:
    if len(raw) >= 8 and struct.unpack(">I", raw[:4])[0] == 0xCAFEBABE:
        nfat = struct.unpack(">I", raw[4:8])[0]
        for i in range(nfat):
            cputype, _, off, size, _ = struct.unpack(">IIIII", raw[8 + i * 20 : 28 + i * 20])
            if cputype == 0x01000007:
                return raw[off : off + size]
        raise RuntimeError("No x86_64 slice in fat Mach-O")
    return raw


def _read_constant_str(root: Path, attr_name: str) -> str:
    const_path = root / "bridgepatcher" / "constants.py"
    tree = ast.parse(const_path.read_text(encoding="utf-8"), filename=str(const_path))
    for node in ast.walk(tree):
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Attribute) and node.target.attr == attr_name:
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                return node.value.value
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Attribute) and target.attr == attr_name:
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        return node.value.value
    raise RuntimeError(f"Could not find {attr_name} in bridgepatcher/constants.py")


def find_masked_matches(blob: bytes, pattern: bytes, mask: bytes) -> list[int]:
    """Return all byte offsets in blob matching OpenCore's DataPatcher masked find."""
    pat_len = len(pattern)
    if pat_len == 0 or len(mask) != pat_len or pat_len > len(blob):
        return []

    masked_pat = bytes(p & m for p, m in zip(pattern, mask))
    # Find longest contiguous run of exact (0xFF) mask bytes to anchor fast scans
    best_start, best_len = -1, 0
    cur_start, cur_len = -1, 0
    for idx, m in enumerate(mask):
        if m == 0xFF:
            if cur_start < 0:
                cur_start = idx
            cur_len += 1
            if cur_len > best_len:
                best_start, best_len = cur_start, cur_len
        else:
            cur_start, cur_len = -1, 0

    check_positions = [(i, masked_pat[i], mask[i]) for i in range(pat_len) if mask[i] != 0]
    matches: list[int] = []

    if best_len >= 4:
        anchor = masked_pat[best_start : best_start + best_len]
        pos = 0
        limit = len(blob) - pat_len
        while True:
            hit = blob.find(anchor, pos)
            if hit < 0:
                break
            start = hit - best_start
            if 0 <= start <= limit:
                if all((blob[start + i] & m) == mp for i, mp, m in check_positions):
                    matches.append(start)
            pos = hit + 1
    else:
        for start in range(len(blob) - pat_len + 1):
            if all((blob[start + i] & m) == mp for i, mp, m in check_positions):
                matches.append(start)
    return matches


def _verify_group(
    root: Path,
    all_patches: list[dict],
    misc_src: str,
    misc_rel: Path,
    group: PatchGroup,
    stock_override: Path | None,
) -> list[str]:
    errors: list[str] = []
    version = _read_constant_str(root, group.version_attr)
    if version != group.expected_version:
        return [
            f"{group.label}: constants.py sets {group.version_attr}={version!r}, expected {group.expected_version!r} "
            f"(update Kernel -> Patch entries, {misc_rel}, and check_t1_aks_patch.py after verifying the new binary)"
        ]

    version_gate = f'self.constants.{group.version_attr} == "{version}"'
    if version_gate not in misc_src:
        errors.append(f"'{version_gate}' missing from {misc_rel}")

    for comment in group.comments:
        if comment not in misc_src:
            errors.append(f"'{comment}' missing from {misc_rel}")

    zip_path = root / "payloads" / "Kexts" / "Misc" / group.zip_template.format(version=version)
    if not zip_path.is_file():
        return errors + [f"Missing bundled kext archive: {zip_path.relative_to(root)}"]

    with zipfile.ZipFile(zip_path, "r") as zf:
        exec_members = [
            n for n in zf.namelist()
            if n.endswith(group.exec_suffix) and not n.startswith("__MACOSX/")
        ]
        if len(exec_members) != 1:
            return errors + [f"Expected 1 Mach-O matching *{group.exec_suffix} in {zip_path.name}, found {exec_members}"]
        bundled_bin = _extract_x86_64_slice(zf.read(exec_members[0]))

    stock_path = stock_override or (group.default_stock if group.default_stock.is_file() else None)
    stock_bin = _extract_x86_64_slice(stock_path.read_bytes()) if stock_path and stock_path.is_file() else None

    patched_bin = bytearray(bundled_bin)
    matched_spans: list[tuple[int, int, str]] = []

    for comment in group.comments:
        entries = [p for p in all_patches if p.get("Comment") == comment]
        if len(entries) != 1:
            errors.append(f"Expected exactly 1 '{comment}' Kernel -> Patch entry, found {len(entries)}")
            continue

        patch = entries[0]
        if patch.get("Enabled") is not False:
            errors.append(f"'{comment}': template config.plist entry must keep Enabled=False")
        if patch.get("Identifier") != group.identifier:
            errors.append(f"'{comment}': unexpected Identifier {patch.get('Identifier')!r} (expected {group.identifier!r})")
        if patch.get("MinKernel") != "25.0.0":
            errors.append(f"'{comment}': unexpected MinKernel {patch.get('MinKernel')!r} (expected '25.0.0')")
        if patch.get("Count") != 1:
            errors.append(f"'{comment}': unexpected Count {patch.get('Count')!r} (expected 1)")

        find_bytes = patch.get("Find", b"")
        mask_bytes = patch.get("Mask", b"")
        repl_bytes = patch.get("Replace", b"")
        rmask_bytes = patch.get("ReplaceMask", b"")
        lengths = {len(find_bytes), len(mask_bytes), len(repl_bytes), len(rmask_bytes)}
        if not find_bytes or len(lengths) != 1:
            errors.append(
                f"'{comment}': Find/Mask/Replace/ReplaceMask lengths must be non-empty and equal "
                f"({len(find_bytes)}, {len(mask_bytes)}, {len(repl_bytes)}, {len(rmask_bytes)})"
            )
            continue
        if any((f & ~m) != 0 for f, m in zip(find_bytes, mask_bytes)):
            errors.append(f"'{comment}': Find has non-zero bits outside active Mask (rejected by ocvalidate)")
            continue
        if any((r & ~rm) != 0 for r, rm in zip(repl_bytes, rmask_bytes)):
            errors.append(f"'{comment}': Replace has non-zero bits outside active ReplaceMask (rejected by ocvalidate)")
            continue

        # Match against sequential patched image so earlier patches cannot break later entries
        bundled_hits = find_masked_matches(bytes(patched_bin), find_bytes, mask_bytes)
        if len(bundled_hits) != 1:
            errors.append(
                f"'{comment}': expected exactly 1 match in bundled {zip_path.name} ({exec_members[0]}), "
                f"got {len(bundled_hits)} ({[hex(h) for h in bundled_hits]})"
            )
        else:
            start = bundled_hits[0]
            end = start + len(find_bytes)
            for prev_start, prev_end, prev_comment in matched_spans:
                if start < prev_end and prev_start < end:
                    errors.append(
                        f"'{comment}' ({hex(start)}..{hex(end - 1)}) overlaps "
                        f"'{prev_comment}' ({hex(prev_start)}..{hex(prev_end - 1)})"
                    )
            matched_spans.append((start, end, comment))
            for i in range(len(find_bytes)):
                patched_bin[start + i] = (patched_bin[start + i] & ~rmask_bytes[i]) | (repl_bytes[i] & rmask_bytes[i])
            print(f"OK: bundled {zip_path.name} matched '{comment}' once at {hex(start)} ({len(find_bytes)} bytes)")

        if stock_bin is not None:
            stock_hits = find_masked_matches(stock_bin, find_bytes, mask_bytes)
            if stock_hits:
                errors.append(
                    f"'{comment}': unexpectedly matched stock {stock_path} at {[hex(h) for h in stock_hits]} (expected 0 matches)"
                )
            else:
                print(f"OK: stock {stock_path} matched '{comment}' 0 times")

    return errors


def verify_root(
    root: Path,
    stock_aks: Path | None = None,
    stock_acm: Path | None = None,
) -> list[str]:
    cfg_path = root / "payloads" / "Config" / "config.plist"
    cfg = plistlib.loads(cfg_path.read_bytes())
    all_patches = [p for p in cfg.get("Kernel", {}).get("Patch", []) if isinstance(p, dict)]

    misc_path = root / "bridgepatcher" / "efi_builder" / "misc.py"
    misc_src = misc_path.read_text(encoding="utf-8")
    misc_rel = misc_path.relative_to(root)

    stock_overrides = {
        "com.apple.driver.AppleKeyStore": stock_aks,
        "com.apple.driver.AppleCredentialManager": stock_acm,
    }
    errors: list[str] = []
    for group in PATCH_GROUPS:
        errors.extend(_verify_group(root, all_patches, misc_src, misc_rel, group, stock_overrides.get(group.identifier)))
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=Path("."))
    ap.add_argument("--stock-aks", type=Path, help="Optional stock macOS AppleKeyStore Mach-O to verify 0 matches")
    ap.add_argument("--stock-acm", type=Path, help="Optional stock macOS AppleCredentialManager Mach-O to verify 0 matches")
    args = ap.parse_args()

    try:
        errors = verify_root(
            args.root.resolve(),
            args.stock_aks.resolve() if args.stock_aks else None,
            args.stock_acm.resolve() if args.stock_acm else None,
        )
    except Exception as error:
        print(f"::error::check_t1_aks_patch failed: {error}", file=sys.stderr)
        return 2

    if errors:
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
