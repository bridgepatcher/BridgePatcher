#!/usr/bin/env python3
"""
safari_cryptex_panic.py: Detect reports of the Safari 27.2 Cryptex panic on T2 Macs

BridgePatcher 4.0.0 pre-beta RC 1 to 4.0.0 beta 2 (4.0.0.2000100 to
4.0.0.2002000) bundle T2TahoeFixup 1.1.7 or 1.1.8. Those mishandle the Safari
Cryptex that Safari 27.2 (Safari27.2TahoeAuto.pkg) stages, and the Mac kernel
panics on the next restart (BORD: 13 / ignite() returned 80). 4.0.0 beta 3
(4.0.0.2003000) is the first release with T2TahoeFixup 1.1.9, which fixes it.

Used by .github/workflows/self-service.yml (rule safari-cryptex-panic.js). Reads the text of an
issue, discussion or comment and decides whether the reporter should be told to
reset NVRAM and update BridgePatcher right away. A notice is due when the text
names:
  - an affected BridgePatcher build or T2TahoeFixup 1.1.7/1.1.8, and
  - Safari 27.2 or the panic it causes, and
  - no Mac model, or at least one T2 Mac (model_array.T2Macs).

The text is untrusted data: it's only matched with regular expressions, never
run or passed to a shell.

Usage:
  safari_cryptex_panic.py --root <repo> --text-file <file> [--json <out>]
  Exit code 0 either way; the decision is in the JSON ("notify": true/false).
"""

import argparse
import ast
import json
import re
import sys
from pathlib import Path

# Affected builds, from CHANGELOG.md (warning under "4.0.0.2003000 - 4.0.0 beta 3")
AFFECTED_FIRST: int = 2000100   # 4.0.0 pre-beta RC 1
AFFECTED_LAST:  int = 2002000   # 4.0.0 beta 2
FIXED_IN:       str = "4.0.0.2003000"
AFFECTED_T2TAHOEFIXUP: tuple = ("1.1.7", "1.1.8")
FIXED_T2TAHOEFIXUP:    str = "1.1.9"

# 4.0.0 beta builds have a 7-digit build number (4.0.0.2002000); alpha builds
# have 4 to 6 digits (4.0.0.200006 is alpha 20.6), so they never match.
BUILD_PATTERN = re.compile(r"\b4\.0\.0\.(\d{7})(?:\.\d+)?\b")
# Written forms: "BridgePatcher beta 2", "4.0.0 beta 1", "4.0.0-beta2", "pre-beta RC 3"
WRITTEN_BETA_PATTERN = re.compile(r"\b(?:bridge\s*patcher|4\.0\.0)[\s_-]*v?[\s_-]*beta[\s._-]*([12])(?!\d|\.\d)", re.IGNORECASE)
WRITTEN_RC_PATTERN = re.compile(r"\bpre[\s_-]*beta[\s_-]*RC[\s._-]*(\d)\b", re.IGNORECASE)
T2TAHOEFIXUP_PATTERN = re.compile(r"\bT2\s*Tahoe\s*Fixup(?:\.kext)?[\s:_-]*(?:version\s*)?v?(\d+\.\d+\.\d+)\b", re.IGNORECASE)

SAFARI_PATTERN = re.compile(r"\bSafari[\s_-]*27\.2(?!\d)|\bSafari27\.2TahoeAuto\b", re.IGNORECASE)
PANIC_PATTERNS = (
    re.compile(r"\bBORD\s*:\s*13\b"),
    re.compile(r"\bignite\(\)\s*returned\s*80\b"),
)

MODEL_FAMILIES = ("MacBookAir", "MacBookPro", "MacBook", "Macmini", "iMacPro", "iMac", "MacPro", "Xserve")
MODEL_PATTERN = re.compile(r"\b(" + "|".join(MODEL_FAMILIES) + r")\s?(\d{1,2})\s?,\s?(\d{1,2})\b", re.IGNORECASE)
MODEL_CANON = {family.lower(): family for family in MODEL_FAMILIES}


def load_t2_models(root: Path) -> set:
    """
    Read T2Macs from bridgepatcher/datasets/model_array.py without importing it,
    so this list stays the one the patcher uses.
    """
    path = root / "bridgepatcher" / "datasets" / "model_array.py"
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        targets = node.targets if isinstance(node, ast.Assign) else \
                  [node.target] if isinstance(node, ast.AnnAssign) else []
        if any(isinstance(t, ast.Name) and t.id == "T2Macs" for t in targets):
            return set(ast.literal_eval(node.value))
    raise RuntimeError(f"T2Macs not found in {path}")


def find_affected_versions(text: str) -> list:
    """
    BridgePatcher builds and T2TahoeFixup versions named in the text that are affected
    """
    found = []
    for match in BUILD_PATTERN.finditer(text):
        if AFFECTED_FIRST <= int(match.group(1)) <= AFFECTED_LAST:
            found.append(match.group(0))
    for match in WRITTEN_BETA_PATTERN.finditer(text):
        found.append(f"4.0.0 beta {match.group(1)}")
    for match in WRITTEN_RC_PATTERN.finditer(text):
        found.append(f"4.0.0 pre-beta RC {match.group(1)}")
    for match in T2TAHOEFIXUP_PATTERN.finditer(text):
        if match.group(1) in AFFECTED_T2TAHOEFIXUP:
            found.append(f"T2TahoeFixup {match.group(1)}")
    return list(dict.fromkeys(found))


def find_models(text: str) -> list:
    models = []
    for match in MODEL_PATTERN.finditer(text):
        model = f"{MODEL_CANON[match.group(1).lower()]}{int(match.group(2))},{int(match.group(3))}"
        if model not in models:
            models.append(model)
    return models


def check(text: str, t2_models: set) -> dict:
    versions = find_affected_versions(text)
    safari = bool(SAFARI_PATTERN.search(text))
    panic = any(pattern.search(text) for pattern in PANIC_PATTERNS)
    models = find_models(text)
    t2_named = [model for model in models if model in t2_models]

    # A report that names only non-T2 Macs isn't about this panic: T2TahoeFixup
    # only loads on T2 Macs. No model at all still counts, since the affected
    # builds and T2TahoeFixup are only used on T2 Macs.
    only_non_t2 = bool(models) and not t2_named

    reasons = []
    if versions:
        reasons.append("affected version: " + ", ".join(versions))
    if safari:
        reasons.append("mentions Safari 27.2")
    if panic:
        reasons.append("contains the BORD: 13 / ignite() returned 80 panic")
    if t2_named:
        reasons.append("T2 Mac: " + ", ".join(t2_named))
    if only_non_t2:
        reasons.append("only non-T2 Macs named: " + ", ".join(models))

    return {
        "notify": bool(versions) and (safari or panic) and not only_non_t2,
        "versions": versions,
        "safari": safari,
        "panic": panic,
        "models": models,
        "t2_models": t2_named,
        "reasons": reasons,
        "fixed_in": FIXED_IN,
        "fixed_t2tahoefixup": FIXED_T2TAHOEFIXUP,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--root", type=Path, required=True, help="BridgePatcher checkout (for model_array.py)")
    parser.add_argument("--text-file", type=Path, required=True, help="Issue, discussion or comment text to check")
    parser.add_argument("--json", type=Path, help="Write the result here (default: stdout)")
    args = parser.parse_args()

    text = args.text_file.read_text(encoding="utf-8", errors="replace")
    result = check(text, load_t2_models(args.root))
    output = json.dumps(result, indent=2)
    if args.json:
        args.json.write_text(output + "\n", encoding="utf-8")
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
