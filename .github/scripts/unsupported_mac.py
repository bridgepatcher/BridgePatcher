#!/usr/bin/env python3
"""
Find Mac model identifiers in an issue that are older than anything BridgePatcher supports.

Used by .github/workflows/self-service.yml (rule
.github/self-service/rules/unsupported-mac.js, which closes such issues).
SupportedSMBIOS is read straight from bridgepatcher/datasets/model_array.py
with ast, so this stays in sync with the patcher. The issue text is untrusted:
it is only matched with a regular expression.

Writes JSON: {"close": bool, "model": "MacBook4,1", "minimum": "MacBook8,1", "detected": [...]}
"""

import argparse
import ast
import json
import re
from pathlib import Path

FAMILIES = ["MacBookAir", "MacBookPro", "MacBook", "Macmini",
            "iMacPro", "iMac", "MacPro", "Xserve"]
CANON = {f.lower(): f for f in FAMILIES}
PATTERN = re.compile(
    r"\b(" + "|".join(FAMILIES) + r")\s?(\d{1,2})\s?,\s?(\d{1,2})\b", re.IGNORECASE)


def parse(ident):
    m = PATTERN.fullmatch(ident)
    return (CANON[m.group(1).lower()], int(m.group(2)), int(m.group(3))) if m else None


def supported_smbios(root):
    for path in sorted(Path(root).rglob("model_array.py")):
        for node in ast.parse(path.read_text()).body:
            targets = node.targets if isinstance(node, ast.Assign) else \
                      [node.target] if isinstance(node, ast.AnnAssign) else []
            if any(isinstance(t, ast.Name) and t.id == "SupportedSMBIOS" for t in targets):
                return ast.literal_eval(node.value)
    return None


def check(text, supported):
    result = {"close": False, "model": "", "minimum": "", "detected": []}
    if not supported:
        print("SupportedSMBIOS not found, doing nothing")
        return result

    minimum = {}
    for s in supported:
        p = parse(s)
        if p and (p[0] not in minimum or p[1:] < minimum[p[0]]):
            minimum[p[0]] = p[1:]
    supported_set = {parse(s) for s in supported if parse(s)}

    found = []
    for m in PATTERN.finditer(text):
        p = (CANON[m.group(1).lower()], int(m.group(2)), int(m.group(3)))
        if p not in found:
            found.append(p)

    too_old = [p for p in found if p[0] in minimum and p[1:] < minimum[p[0]]]
    mentions_supported = any(p in supported_set for p in found)
    result["detected"] = [f"{f}{a},{b}" for f, a, b in found]
    print("Detected:", found, "| too old:", too_old)

    # Only close when an old model is mentioned and no supported one is,
    # so e.g. "moved from my MacBook4,1 to a MacBookPro11,1" stays open
    if too_old and not mentions_supported:
        fam, maj, mnr = too_old[0]
        lo = minimum[fam]
        result.update(close=True, model=f"{fam}{maj},{mnr}", minimum=f"{fam}{lo[0]},{lo[1]}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument("--text-file", required=True, help="issue title and body")
    parser.add_argument("--json", required=True, help="where to write the result")
    args = parser.parse_args()

    text = Path(args.text_file).read_text(encoding="utf-8", errors="replace")
    result = check(text, supported_smbios(args.root))
    Path(args.json).write_text(json.dumps(result))


if __name__ == "__main__":
    main()
