#!/usr/bin/env python3
"""
panic_images.py: Read the text in photos of a kernel panic

Used by .github/workflows/self-service.yml. The rule ask-for-panic-log.js picks
the photos and decides whether their text explains the panic; this script only
reads them, with the same download checks and OCR passes as the AppleKeyStore
notice (applekeystore_timeout.py): GitHub attachments only, over HTTPS, with a
size limit, and only decoded by Pillow and tesseract.

Usage:
  panic_images.py --urls <json list of URLs> --json <out>
  Writes {"<url>": "<text>"}, or null for a photo that couldn't be downloaded or
  read. The text is untrusted and only matched with regular expressions.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from applekeystore_timeout import ocr_images

MAX_TEXT = 100_000


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--urls", type=Path, required=True, help="JSON list of image URLs")
    parser.add_argument("--json", type=Path, required=True, help="Write the result here")
    args = parser.parse_args()

    result = {}
    for url in json.loads(args.urls.read_text(encoding="utf-8")):
        text, failed = ocr_images([url])
        result[url] = None if failed else text[:MAX_TEXT]
        print(f"{url}: {'not readable' if failed else f'{len(text)} characters'}")
    args.json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
