"""
user_agent.py: The User-Agent the CI scripts send

The same browser user agent the app sends to download servers (see
bridgepatcher/support/network_handler.py), ending in BridgePatcher/<version> with the version
from bridgepatcher/constants.py. update_user_agents.py keeps its browser versions current.
"""

import re

from pathlib import Path


DEFAULT_ROOT: Path = Path(__file__).resolve().parents[2]

VERSION_RE: re.Pattern = re.compile(r'patcher_version:\s*str\s*=\s*"([^"]+)"')


def patcher_version(root: Path = DEFAULT_ROOT) -> str:
    """patcher_version from <root>/bridgepatcher/constants.py"""
    constants_file = Path(root) / "bridgepatcher" / "constants.py"
    match = VERSION_RE.search(constants_file.read_text(encoding="utf-8"))
    if match is None:
        raise RuntimeError(f"no patcher_version found in {constants_file}")
    return match.group(1)


def user_agent(root: Path = DEFAULT_ROOT) -> str:
    return f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3 Safari/605.1.15/BridgePatcherActions/{patcher_version(root)}"


# Browser user agents of the most used browsers and systems, without the BridgePatcherActions suffix.
# The website watches (typosquat_sites.fetch()) try them in turn when a website blocks the default
# user agent above, so a lookalike site that only shows itself to real visitors is still checked.
# update_user_agents.py keeps their Chrome, Edge, Safari and Firefox versions current (Opera's and
# Samsung Internet's own version tokens aren't, only the Chrome version they carry).
BROWSER_USER_AGENTS: tuple = (
    # Safari: macOS, iPhone, iPad
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPad; CPU OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3 Mobile/15E148 Safari/604.1",
    # Chrome: Windows, macOS, Linux, ChromeOS, Android
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",
    # Edge: Windows, macOS
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0",
    # Firefox: Windows, macOS, Linux, Android
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:158.0) Gecko/20100101 Firefox/158.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0",
    "Mozilla/5.0 (Android 16; Mobile; rv:158.0) Gecko/158.0 Firefox/158.0",
    # Opera (Windows) and Samsung Internet (Android)
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 OPR/143.0.0.0",
    "Mozilla/5.0 (Linux; Android 16; SM-S931B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/30.0 Chrome/158.0.0.0 Mobile Safari/537.36",
)
