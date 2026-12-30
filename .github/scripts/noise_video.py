#!/usr/bin/env python3
"""
noise_video.py: Take the sound out of videos in which a Mac makes a noise

Used by .github/workflows/self-service.yml. The rule troubleshoot.js picks the
videos, this script downloads them with the same checks as the panic photos
(applekeystore_timeout.py): GitHub attachments only, over HTTPS, with a size
limit. ffmpeg then writes the first 30 seconds as a mono WAV file. The picture
isn't used. .github/self-service/listen.js asks Gemini what can be heard.

The videos are untrusted: ffmpeg only gets the MP4/MOV or WebM reader, may only
open local files, and runs without this job's environment.

Usage:
  noise_video.py --urls <json object with the URLs as keys> --dir <folder> --json <out>
  Writes {"<url>": "<WAV file>"}, "" for a video without audible sound, or null
  for one that couldn't be downloaded or read.
"""

import argparse
import array
import json
import shutil
import subprocess
import sys
import wave
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from applekeystore_timeout import download_attachment

MAX_VIDEO_SIZE = 100 * 1024 * 1024  # GitHub's own limit
MAX_SECONDS    = 30
SAMPLE_RATE    = 16000
SILENCE        = 200  # Highest sample (of 32767) that still counts as silent


def container(data: bytes) -> str:
    """
    ffmpeg's reader for the file, so that it never picks one on its own (playlists can open other files)
    """
    if data[4:8] == b"ftyp":
        return "mov"
    if data[:4] == b"\x1a\x45\xdf\xa3":
        return "matroska"
    raise ValueError("Not an MP4, MOV or WebM video")


def extract(data: bytes, wav: Path) -> bool:
    """
    Write the sound to the WAV file. False if there's none
    """
    video = wav.with_suffix(".video")
    video.write_bytes(data)
    try:
        subprocess.run([shutil.which("ffmpeg") or "/usr/bin/ffmpeg", "-nostdin", "-v", "error", "-y",
                        "-protocol_whitelist", "file", "-f", container(data), "-i", str(video),
                        "-map", "0:a:0?", "-vn", "-t", str(MAX_SECONDS), "-ac", "1", "-ar", str(SAMPLE_RATE),
                        "-c:a", "pcm_s16le", "-f", "wav", str(wav)],
                       env={}, timeout=60, check=True, capture_output=True)
    except subprocess.CalledProcessError as e:
        if b"does not contain any stream" in e.stderr:
            return False  # No sound track
        raise ValueError(f"ffmpeg failed: {e.stderr[-300:]!r}") from None
    finally:
        video.unlink()
    with wave.open(str(wav)) as sound:
        samples = array.array("h", sound.readframes(sound.getnframes()))
    return max(map(abs, samples), default=0) > SILENCE


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--urls", type=Path, required=True, help="JSON object with the video URLs as keys")
    parser.add_argument("--dir", type=Path, required=True, help="Folder for the WAV files")
    parser.add_argument("--json", type=Path, required=True, help="Write the result here")
    args = parser.parse_args()

    result = {}
    for number, url in enumerate(json.loads(args.urls.read_text(encoding="utf-8"))):
        wav = args.dir / f"noise-{number}.wav"
        try:
            result[url] = str(wav) if extract(download_attachment(url, "video/*", MAX_VIDEO_SIZE), wav) else ""
        except (OSError, ValueError, wave.Error, subprocess.TimeoutExpired) as e:
            print(f"Couldn't read {url}: {e}", file=sys.stderr)
            result[url] = None
    args.json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
