#!/usr/bin/env python3
"""
applekeystore_timeout.py: Detect AppleKeyStore "sks timeout" reports on the latest BridgePatcher

On T2 Macs, macOS Tahoe can wait for AppleKeyStore 20 times ("sks timeout strike
1..19"), then panic or shut down ("AppleSEPManager panic for "AppleKeyStore": sks
request timeout"). On the latest BridgePatcher this is usually one of two things:
  - NVRAM keys BridgePatcher can't rewrite at boot (left by older builds, or in
    GUIDs OpenCore can't write on T2), which only a native NVRAM reset removes
  - the T2 SEP hanging after an unclean shutdown (#1037, #1096), which simply
    booting native macOS Recovery (Command-R, without OpenCore) and restarting
    clears without wiping NVRAM (or a clean shutdown from a natively booted macOS)

Used by .github/workflows/self-service.yml (rule applekeystore-timeout.js). Reads the text of an
issue, discussion or comment and decides whether the reporter should be told what
to do. A notice is due when the text:
  - names the AppleKeyStore / sks timeout, and
  - names the latest BridgePatcher release (or a newer build), and
  - names no Mac model, or at least one T2 Mac (model_array.T2Macs).
Reports on older builds are left to the other notices, which ask to update first.

Reporters often post only a photo of the verbose boot screen. Images attached
to the post (GitHub user attachments only) are read with OCR (tesseract, through
license_guard.ocr_lines()) and their text is checked as well, unless the text
alone already decides the notice.

The text is untrusted data: it's only matched with regular expressions, never
run or passed to a shell. Images are only downloaded over HTTPS from GitHub's
attachment hosts, with a size limit, and only decoded by Pillow and tesseract.

Usage:
  applekeystore_timeout.py --root <repo> --text-file <file> --latest-tag <tag>
                           [--latest-name <release name>] [--images]
                           [--json <out>]
  Exit code 0 either way; the decision is in the JSON ("notify": true/false).
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from safari_cryptex_panic import (
    BUILD_PATTERN,
    find_models,
    load_t2_models,
)

TIMEOUT_PATTERNS = (
    re.compile(r"\bsks\s+(?:request\s+)?timeout\b", re.IGNORECASE),
    re.compile(r"\bsks\s+timeout\s+strike\b", re.IGNORECASE),
    re.compile(r"\bAppleSEPManager\s+panic\s+for\s+\W?AppleKeyStore\b", re.IGNORECASE),
    re.compile(r"\bAppleKeyStore\b[^\n]{0,40}\btime(?:d)?\s?out\b", re.IGNORECASE),
)
# OCR of a photographed screen misreads letters ("tineout", "t1meout", "strlke"),
# so image text is also matched more loosely
OCR_TIMEOUT_PATTERNS = (
    re.compile(r"\bsks\s*t[il1|]+[mn]+e?[o0]u?t", re.IGNORECASE),
    re.compile(r"\bsks\s*\w{0,8}\s*str[il1|]ke\b", re.IGNORECASE),
    re.compile(r"\bApple\s?Key\s?St[o0]re\W{0,4}\s*\W?\s*sks\b", re.IGNORECASE),
)

# Images in the post: GitHub user attachments only, a few per post
IMAGE_URL_PATTERN = re.compile(
    r"https://(?:github\.com/user-attachments/assets/[0-9a-f-]{36}"
    r"|private-user-images\.githubusercontent\.com/[^\s\"')<>]+"
    r"|user-images\.githubusercontent\.com/[^\s\"')<>]+)",
    re.IGNORECASE,
)
IMAGE_HOSTS = ("github.com", "private-user-images.githubusercontent.com", "user-images.githubusercontent.com",
               "objects.githubusercontent.com",
               # github.com/user-attachments/assets/... redirects here
               "github-production-user-asset-6210df.s3.amazonaws.com")
MAX_IMAGES     = 5
MAX_IMAGE_SIZE = 15 * 1024 * 1024
IMAGE_TIMEOUT  = 30

# "4.0.0 beta 6" in a release name such as "4.0.0.2006000 - 4.0.0 beta 6"
RELEASE_NAME_PATTERN = re.compile(r"\b4\.0\.0[\s_-]+(beta|RC)[\s._-]*(\d+)\b", re.IGNORECASE)


def written_pattern(latest_name: str):
    """
    Pattern for the written form of the latest release ("beta 6", "4.0.0-beta6"),
    or None if the release name has none
    """
    match = RELEASE_NAME_PATTERN.search(latest_name or "")
    if not match:
        return None
    kind, number = match.group(1), match.group(2)
    return re.compile(
        r"\b(?:bridge\s*patcher|4\.0\.0)?[\s_-]*v?[\s_-]*" + re.escape(kind) + r"[\s._-]*" + number + r"(?!\d|\.\d)",
        re.IGNORECASE,
    )


def find_latest_versions(text: str, latest_tag: str, latest_name: str) -> list:
    """
    BridgePatcher builds named in the text that are the latest release or newer
    """
    latest = BUILD_PATTERN.search(latest_tag or "")
    if not latest:
        raise ValueError(f"Latest release tag isn't a 4.0.0 beta build: {latest_tag!r}")
    latest_build = int(latest.group(1))

    found = []
    for match in BUILD_PATTERN.finditer(text):
        if int(match.group(1)) >= latest_build:
            found.append(match.group(0))
    pattern = written_pattern(latest_name)
    if pattern:
        for match in pattern.finditer(text):
            found.append(match.group(0).strip())
    return list(dict.fromkeys(found))


def find_image_urls(text: str) -> list:
    """
    GitHub attachment image URLs in the text, at most MAX_IMAGES
    """
    return list(dict.fromkeys(match.group(0) for match in IMAGE_URL_PATTERN.finditer(text)))[:MAX_IMAGES]


class _AttachmentRedirects(urllib.request.HTTPRedirectHandler):
    """
    Follow redirects only to GitHub's attachment hosts, over HTTPS
    """
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _is_attachment_url(newurl):
            raise urllib.error.HTTPError(newurl, code, "Redirect to a host that isn't a GitHub attachment host", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _is_attachment_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    return parsed.scheme == "https" and (parsed.hostname or "").lower() in IMAGE_HOSTS


def download_attachment(url: str, accept: str, max_size: int) -> bytes:
    if not _is_attachment_url(url):
        raise ValueError(f"Not a GitHub attachment URL: {url}")
    opener = urllib.request.build_opener(_AttachmentRedirects)
    request = urllib.request.Request(url, headers={"Accept": accept})
    with opener.open(request, timeout=IMAGE_TIMEOUT) as response:  # nosec B310 - https and host checked above
        data = response.read(max_size + 1)
    if len(data) > max_size:
        raise ValueError(f"Attachment larger than {max_size} bytes: {url}")
    return data


def ocr_images(urls: list) -> tuple:
    """
    Text read from the images with OCR, and the URLs that couldn't be read.
    Uses License Guard's OCR passes (normal, inverted, binarized), so white
    verbose-boot text on black is read too.
    """
    # license_guard.py reads its diff range from sys.argv[1] at import; it's only used by its main()
    from license_guard import ocr_lines
    from PIL import Image

    # Network errors, non-images (UnidentifiedImageError is an OSError), oversized files and pixel bombs
    unreadable = (OSError, ValueError, Image.DecompressionBombError)

    texts, failed = [], []
    for url in urls:
        try:
            for lines in ocr_lines(download_attachment(url, "image/*", MAX_IMAGE_SIZE)):
                texts.append("\n".join(lines))
        except unreadable as e:
            print(f"Couldn't read {url}: {e}", file=sys.stderr)
            failed.append(url)
    return "\n".join(texts), failed


def check(text: str, t2_models: set, latest_tag: str, latest_name: str, image_text: str = "") -> dict:
    timeout = any(pattern.search(text) for pattern in TIMEOUT_PATTERNS)
    timeout_in_image = not timeout and bool(image_text) and any(
        pattern.search(image_text) for pattern in TIMEOUT_PATTERNS + OCR_TIMEOUT_PATTERNS
    )
    timeout = timeout or timeout_in_image
    text = f"{text}\n{image_text}" if image_text else text
    versions = find_latest_versions(text, latest_tag, latest_name)
    models = find_models(text)
    t2_named = [model for model in models if model in t2_models]
    # AppleKeyStore talks to the T2's SEP; a report naming only non-T2 Macs is
    # something else. No model at all still counts.
    only_non_t2 = bool(models) and not t2_named

    reasons = []
    if timeout:
        reasons.append("shows the AppleKeyStore / sks timeout in an image" if timeout_in_image
                       else "mentions the AppleKeyStore / sks timeout")
    if versions:
        reasons.append("latest BridgePatcher: " + ", ".join(versions))
    if t2_named:
        reasons.append("T2 Mac: " + ", ".join(t2_named))
    if only_non_t2:
        reasons.append("only non-T2 Macs named: " + ", ".join(models))

    return {
        "notify": timeout and bool(versions) and not only_non_t2,
        "timeout": timeout,
        "timeout_in_image": timeout_in_image,
        "versions": versions,
        "models": models,
        "t2_models": t2_named,
        "reasons": reasons,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--root", type=Path, required=True, help="BridgePatcher checkout (for model_array.py)")
    parser.add_argument("--text-file", type=Path, required=True, help="Issue, discussion or comment text to check")
    parser.add_argument("--latest-tag", required=True, help="Tag of the latest release, e.g. 4.0.0.2006000")
    parser.add_argument("--latest-name", default="", help="Name of the latest release, e.g. '4.0.0.2006000 - 4.0.0 beta 6'")
    parser.add_argument("--images", action="store_true", help="Also read attached images with OCR (needs tesseract)")
    parser.add_argument("--json", type=Path, help="Write the result here (default: stdout)")
    args = parser.parse_args()

    text = args.text_file.read_text(encoding="utf-8", errors="replace")
    t2_models = load_t2_models(args.root)
    result = check(text, t2_models, args.latest_tag, args.latest_name)

    # Only download and read images when the text alone doesn't already decide it
    urls = find_image_urls(text)
    result["images"] = len(urls)
    only_non_t2 = bool(result["models"]) and not result["t2_models"]
    result["needs_ocr"] = bool(urls) and not result["notify"] and not only_non_t2
    if args.images and result["needs_ocr"]:
        image_text, failed = ocr_images(urls)
        result = check(text, t2_models, args.latest_tag, args.latest_name, image_text)
        result["images"] = len(urls)
        result["needs_ocr"] = False
        result["unreadable_images"] = len(failed)
    output = json.dumps(result, indent=2)
    if args.json:
        args.json.write_text(output + "\n", encoding="utf-8")
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
