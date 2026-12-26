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


# Browser user agents of the most used browsers and systems, without the BridgePatcherActions suffix
# (current versions; the older systems' last versions are in OLD_BROWSER_USER_AGENTS below).
# The website watches (typosquat_sites.fetch()) try them in turn when a website blocks the default
# user agent above, so a lookalike site that only shows itself to real visitors is still checked.
# update_user_agents.py keeps their Chrome, Edge, Safari and Firefox versions current (Opera's and
# Samsung Internet's own version tokens aren't, only the Chrome version they carry).
CURRENT_BROWSER_USER_AGENTS: tuple = (
    # Safari: macOS, iPhone, iPad
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPad; CPU OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3 Mobile/15E148 Safari/604.1",
    # Chrome: Windows, macOS, Linux, ChromeOS, Android
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Mobile Safari/537.36",
    # Edge: Windows, macOS
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0",
    # Firefox: Windows, macOS, Linux, Android
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:162.0) Gecko/20100101 Firefox/162.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:162.0) Gecko/20100101 Firefox/162.0",
    "Mozilla/5.0 (Android 16; Mobile; rv:162.0) Gecko/162.0 Firefox/162.0",
    # 32-bit Firefox: on 32-bit Windows 10, on 64-bit Windows (WOW64) and on 32-bit Linux. (Chrome and Edge
    # report every Windows as "Win64; x64" whatever their build, so they have no 32-bit user agent of their own.)
    "Mozilla/5.0 (Windows NT 10.0; rv:162.0) Gecko/20100101 Firefox/162.0",
    "Mozilla/5.0 (Windows NT 10.0; WOW64; rv:162.0) Gecko/20100101 Firefox/162.0",
    "Mozilla/5.0 (X11; Linux i686; rv:162.0) Gecko/20100101 Firefox/162.0",
    # Tor Browser and Mullvad Browser (both built on Firefox ESR by the Tor Project): Windows, macOS, Linux.
    # They send the same user agent as each other, which drops the 64-bit token on Windows. Marked "# esr:",
    # so update_user_agents.py keeps them on the latest Firefox ESR. (Brave sends Chrome's user agent, above.)
    "Mozilla/5.0 (Windows NT 10.0; rv:153.0) Gecko/20100101 Firefox/153.0",  # esr: Tor/Mullvad Browser
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:153.0) Gecko/20100101 Firefox/153.0",  # esr: Tor/Mullvad Browser
    "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0",  # esr: Tor/Mullvad Browser
    # Opera (Windows, macOS, Linux) and Samsung Internet (Android)
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36 OPR/143.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36 OPR/143.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36 OPR/143.0.0.0",
    "Mozilla/5.0 (Linux; Android 16; SM-S931B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/30.0 Chrome/160.0.0.0 Mobile Safari/537.36",
)


# The last browser versions of older systems that are still in use (lookalike sites sometimes target
# them, or only let them in). They never change, so update_user_agents.py leaves every line marked
# "# frozen:" alone.
OLD_BROWSER_USER_AGENTS: tuple = (
    # macOS High Sierra 10.13.6: Safari 13.1.2, its last
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_13_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.2 Safari/605.1.15",  # frozen: High Sierra
    # macOS Mojave 10.14.6: Safari 14.1.2, its last
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.2 Safari/605.1.15",  # frozen: Mojave
    # Chrome 116, the last for High Sierra and Mojave (Chrome reports macOS as 10_15_7 on every version)
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36",  # frozen: High Sierra/Mojave
    # Firefox 115 ESR, the last for macOS 10.12-10.14 and Windows 7/8.1
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.14; rv:115.0) Gecko/20100101 Firefox/115.0",  # frozen: Mojave
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.13; rv:115.0) Gecko/20100101 Firefox/115.0",  # frozen: High Sierra
    "Mozilla/5.0 (Windows NT 6.1; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0",  # frozen: Windows 7
    # macOS Sierra 10.12 back to Mac OS X Snow Leopard 10.6: the last Safari, Chrome and Firefox of each.
    # Chrome still reported the real macOS version back then.
    # Sierra: Safari 12.1.2, Chrome 103, Firefox 115 ESR
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_12_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/12.1.2 Safari/605.1.15",  # frozen: Sierra
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_12_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/103.0.0.0 Safari/537.36",  # frozen: Sierra
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.12; rv:115.0) Gecko/20100101 Firefox/115.0",  # frozen: Sierra
    # El Capitan: Safari 11.1.2, Chrome 103, Firefox 78 ESR
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/11.1.2 Safari/605.1.15",  # frozen: El Capitan
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/103.0.0.0 Safari/537.36",  # frozen: El Capitan
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.11; rv:78.0) Gecko/20100101 Firefox/78.0",  # frozen: El Capitan
    # Yosemite: Safari 10.1.2, Chrome 87, Firefox 78 ESR
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10_5) AppleWebKit/603.3.8 (KHTML, like Gecko) Version/10.1.2 Safari/603.3.8",  # frozen: Yosemite
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/87.0.4280.141 Safari/537.36",  # frozen: Yosemite
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.10; rv:78.0) Gecko/20100101 Firefox/78.0",  # frozen: Yosemite
    # Mavericks: Safari 9.1.3, Chrome 67, Firefox 78 ESR
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_9_5) AppleWebKit/601.7.8 (KHTML, like Gecko) Version/9.1.3 Safari/537.86.7",  # frozen: Mavericks
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_9_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/67.0.3396.99 Safari/537.36",  # frozen: Mavericks
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.9; rv:78.0) Gecko/20100101 Firefox/78.0",  # frozen: Mavericks
    # Mountain Lion: Safari 6.2.8, Chrome 49, Firefox 48
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_8_5) AppleWebKit/600.8.9 (KHTML, like Gecko) Version/6.2.8 Safari/537.85.17",  # frozen: Mountain Lion
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_8_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/49.0.2623.112 Safari/537.36",  # frozen: Mountain Lion
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.8; rv:48.0) Gecko/20100101 Firefox/48.0",  # frozen: Mountain Lion
    # Lion: Safari 6.1.6, Chrome 49, Firefox 48
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_7_5) AppleWebKit/537.78.2 (KHTML, like Gecko) Version/6.1.6 Safari/537.78.2",  # frozen: Lion
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_7_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/49.0.2623.112 Safari/537.36",  # frozen: Lion
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.7; rv:48.0) Gecko/20100101 Firefox/48.0",  # frozen: Lion
    # Snow Leopard: Safari 5.1.10 (which calls itself 5.1.9 in its user agent), Chrome 49, Firefox 48
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_6_8) AppleWebKit/534.59.10 (KHTML, like Gecko) Version/5.1.9 Safari/534.59.10",  # frozen: Snow Leopard
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_6_8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/49.0.2623.112 Safari/537.36",  # frozen: Snow Leopard
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.6; rv:48.0) Gecko/20100101 Firefox/48.0",  # frozen: Snow Leopard
    # Chrome 109, the last for Windows 7 and 8.1
    "Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36",  # frozen: Windows 7
    "Mozilla/5.0 (Windows NT 6.3; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36",  # frozen: Windows 8.1
    # iOS 12, the last for iPhone 5s and 6: Safari 12.1.2
    "Mozilla/5.0 (iPhone; CPU iPhone OS 12_5_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/12.1.2 Mobile/15E148 Safari/604.1",  # frozen: iOS 12
    # iOS 12, the last for iPad Air, iPad mini 2 and 3: Safari 12.1.2 (iPadOS 13 and later send macOS Safari's
    # user agent by default, already above, or the iPad one above when asked for the mobile site)
    "Mozilla/5.0 (iPad; CPU OS 12_5_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/12.1.2 Mobile/15E148 Safari/604.1",  # frozen: iOS 12 iPad
    # Internet Explorer: 11 (Windows 10, 8.1 and 7), 10 (Windows 8), 9 (Windows 7) and 8 (Windows 7, XP)
    "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko",  # frozen: IE 11, Windows 10
    "Mozilla/5.0 (Windows NT 6.3; WOW64; Trident/7.0; rv:11.0) like Gecko",  # frozen: IE 11, Windows 8.1
    "Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko",  # frozen: IE 11, Windows 7
    "Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.2; WOW64; Trident/6.0)",  # frozen: IE 10, Windows 8
    "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; WOW64; Trident/5.0)",  # frozen: IE 9, Windows 7
    "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; WOW64; Trident/4.0)",  # frozen: IE 8, Windows 7
    "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 5.1; Trident/4.0)",  # frozen: IE 8, Windows XP
    # Windows Vista: IE 9 (its last), IE 8 and IE 7 (what it shipped with), Chrome 49 and Firefox 52 ESR (their last)
    "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.0; WOW64; Trident/5.0)",  # frozen: IE 9, Windows Vista
    "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.0; Trident/4.0)",  # frozen: IE 8, Windows Vista
    "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)",  # frozen: IE 7, Windows Vista
    "Mozilla/5.0 (Windows NT 6.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/49.0.2623.112 Safari/537.36",  # frozen: Chrome 49, Windows Vista
    "Mozilla/5.0 (Windows NT 6.0; WOW64; rv:52.0) Gecko/20100101 Firefox/52.0",  # frozen: Firefox 52 ESR, Windows Vista
    # Safari for Windows 5.1.7 (2012, the last Apple made) on Windows 7, Vista and XP
    "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/534.57.2 (KHTML, like Gecko) Version/5.1.7 Safari/534.57.2",  # frozen: Safari for Windows, Windows 7
    "Mozilla/5.0 (Windows NT 6.0) AppleWebKit/534.57.2 (KHTML, like Gecko) Version/5.1.7 Safari/534.57.2",  # frozen: Safari for Windows, Windows Vista
    "Mozilla/5.0 (Windows NT 5.1) AppleWebKit/534.57.2 (KHTML, like Gecko) Version/5.1.7 Safari/534.57.2",  # frozen: Safari for Windows, Windows XP
    # Windows 8 (8.0; IE 10 above is the IE it shipped with and kept): Chrome 109 and Firefox 115 ESR, the last
    # for it, and IE 10 in 64-bit
    "Mozilla/5.0 (Windows NT 6.2; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36",  # frozen: Chrome 109, Windows 8
    "Mozilla/5.0 (Windows NT 6.2; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0",  # frozen: Firefox 115 ESR, Windows 8
    "Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.2; Win64; x64; Trident/6.0)",  # frozen: IE 10 (64-bit), Windows 8
    # 32-bit Windows (no WOW64 or Win64 token) and 32-bit browsers on 64-bit Windows (WOW64)
    "Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko",  # frozen: IE 11, Windows 10 32-bit
    "Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0) like Gecko",  # frozen: IE 11, Windows 7 32-bit
    "Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.2; Trident/6.0)",  # frozen: IE 10, Windows 8 32-bit
    "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Trident/5.0)",  # frozen: IE 9, Windows 7 32-bit
    "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.0; Trident/5.0)",  # frozen: IE 9, Windows Vista 32-bit
    "Mozilla/5.0 (Windows NT 6.1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36",  # frozen: Chrome 109, Windows 7 32-bit
    "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36",  # frozen: Chrome 109 32-bit, Windows 7
    "Mozilla/5.0 (Windows NT 6.2) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36",  # frozen: Chrome 109, Windows 8 32-bit
    "Mozilla/5.0 (Windows NT 6.1; rv:115.0) Gecko/20100101 Firefox/115.0",  # frozen: Firefox 115 ESR, Windows 7 32-bit
    "Mozilla/5.0 (Windows NT 6.1; WOW64; rv:115.0) Gecko/20100101 Firefox/115.0",  # frozen: Firefox 115 ESR 32-bit, Windows 7
    "Mozilla/5.0 (Windows NT 6.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/49.0.2623.112 Safari/537.36",  # frozen: Chrome 49, Windows Vista 32-bit
    "Mozilla/5.0 (Windows NT 6.0; rv:52.0) Gecko/20100101 Firefox/52.0",  # frozen: Firefox 52 ESR, Windows Vista 32-bit
    "Mozilla/5.0 (Windows NT 5.1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/49.0.2623.112 Safari/537.36",  # frozen: Chrome 49, Windows XP
    "Mozilla/5.0 (Windows NT 5.1; rv:52.0) Gecko/20100101 Firefox/52.0",  # frozen: Firefox 52 ESR, Windows XP
    # The browsers still missing on Windows 8.1 back to Vista: the last version of each for that Windows
    # Opera 36 and Yandex Browser 17.4, the last for Windows Vista
    "Mozilla/5.0 (Windows NT 6.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/49.0.2623.112 Safari/537.36 OPR/36.0.2130.80",  # frozen: Opera 36, Windows Vista
    "Mozilla/5.0 (Windows NT 6.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/57.0.2987.137 YaBrowser/17.4.1.1026 Yowser/2.5 Safari/537.36",  # frozen: Yandex Browser 17.4, Windows Vista
    # Windows 7: IE 10
    "Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1; WOW64; Trident/6.0)",  # frozen: IE 10, Windows 7
    # Edge 109 and Opera 95, the last for Windows 7, 8 and 8.1, and Yandex Browser 24.6 (from its last year
    # on them; it dropped them at the end of 2024)
    "Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36 Edg/109.0.1518.140",  # frozen: Edge 109, Windows 7
    "Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36 OPR/95.0.0.0",  # frozen: Opera 95, Windows 7
    "Mozilla/5.0 (Windows NT 6.1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 YaBrowser/24.6.0.0 Safari/537.36",  # frozen: Yandex Browser 24.6, Windows 7
    "Mozilla/5.0 (Windows NT 6.2; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36 Edg/109.0.1518.140",  # frozen: Edge 109, Windows 8
    "Mozilla/5.0 (Windows NT 6.2; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36 OPR/95.0.0.0",  # frozen: Opera 95, Windows 8
    "Mozilla/5.0 (Windows NT 6.2) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 YaBrowser/24.6.0.0 Safari/537.36",  # frozen: Yandex Browser 24.6, Windows 8
    "Mozilla/5.0 (Windows NT 6.3; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36 Edg/109.0.1518.140",  # frozen: Edge 109, Windows 8.1
    "Mozilla/5.0 (Windows NT 6.3; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36 OPR/95.0.0.0",  # frozen: Opera 95, Windows 8.1
    "Mozilla/5.0 (Windows NT 6.3) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 YaBrowser/24.6.0.0 Safari/537.36",  # frozen: Yandex Browser 24.6, Windows 8.1
    # Firefox 115 ESR on Windows 8.1, and the 32-bit browsers of Windows 8 and 8.1 not listed above
    "Mozilla/5.0 (Windows NT 6.3; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0",  # frozen: Firefox 115 ESR, Windows 8.1
    "Mozilla/5.0 (Windows NT 6.3; rv:115.0) Gecko/20100101 Firefox/115.0",  # frozen: Firefox 115 ESR, Windows 8.1 32-bit
    "Mozilla/5.0 (Windows NT 6.2; rv:115.0) Gecko/20100101 Firefox/115.0",  # frozen: Firefox 115 ESR, Windows 8 32-bit
    "Mozilla/5.0 (Windows NT 6.3) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36",  # frozen: Chrome 109, Windows 8.1 32-bit
    "Mozilla/5.0 (Windows NT 6.3; Trident/7.0; rv:11.0) like Gecko",  # frozen: IE 11, Windows 8.1 32-bit
    # Windows Phone 7 (IE 7), 7.5 and 7.8 (IE 9; 7.8 calls itself 7.5), 8 (IE 10), 8.1 (IE 11, and since its Update
    # one that also names Android and iPhone to get mobile pages) and Windows 10 Mobile (Edge 15, its last)
    "Mozilla/4.0 (compatible; MSIE 7.0; Windows Phone OS 7.0; Trident/3.1; IEMobile/7.0; LG; GW910)",  # frozen: IE 7, Windows Phone 7
    "Mozilla/5.0 (compatible; MSIE 9.0; Windows Phone OS 7.5; Trident/5.0; IEMobile/9.0; NOKIA; Lumia 800)",  # frozen: IE 9, Windows Phone 7.5
    "Mozilla/5.0 (compatible; MSIE 10.0; Windows Phone 8.0; Trident/6.0; IEMobile/10.0; ARM; Touch; NOKIA; Lumia 920)",  # frozen: IE 10, Windows Phone 8
    "Mozilla/5.0 (Windows Phone 8.1; ARM; Trident/7.0; Touch; rv:11.0; IEMobile/11.0; NOKIA; Lumia 520) like Gecko",  # frozen: IE 11, Windows Phone 8.1
    "Mozilla/5.0 (Mobile; Windows Phone 8.1; Android 4.0; ARM; Trident/7.0; Touch; rv:11.0; IEMobile/11.0; NOKIA; Lumia 520) like iPhone OS 7_0_3 Mac OS X AppleWebKit/537 (KHTML, like Gecko) Mobile Safari/537",  # frozen: IE 11, Windows Phone 8.1 Update
    "Mozilla/5.0 (Windows Phone 10.0; Android 6.0.1; Microsoft; Lumia 950) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/52.0.2743.116 Mobile Safari/537.36 Edge/15.15254",  # frozen: Edge 15, Windows 10 Mobile
    # TVs. Apple TV has no browser or web view, only Apple's media player, which sends this when it loads
    # videos; Amazon Fire TV (Android TV based) is its documented Android WebView user agent; Samsung's
    # Tizen TVs, Samsung Internet for TV's documented format. (Apple Vision Pro sends macOS Safari's user
    # agent, which is already above.)
    "AppleCoreMedia/1.0.0.20L563 (Apple TV; U; CPU OS 16_5 like Mac OS X; en_us)",  # frozen: Apple TV media player
    "Mozilla/5.0 (Linux; U; Android 4.2.2; en-us; AFTB Build/JDQ39) AppleWebKit/534.30 (KHTML, like Gecko) Version/4.0 Mobile Safari/534.30",  # frozen: Fire TV
    "Mozilla/5.0 (SMART-TV; Linux; Tizen 5.5) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/3.0 Chrome/94.0.4606.31 TV Safari/537.36",  # frozen: Samsung TV
    # Yandex Browser 26.10 (Chromium 152) on Windows and macOS. Frozen: its own version and the Chromium it
    # ships don't follow Chrome's, so the updater can't keep them current.
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 YaBrowser/26.10.0.0 Safari/537.36",  # frozen: Yandex Browser, Windows
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 YaBrowser/26.10.0.0 Safari/537.36",  # frozen: Yandex Browser, macOS
    # Midori 0.4 (WebKitGTK, Linux), the last Midori that named itself in its user agent; later ones send
    # WebKit's, Chrome's or (since Astian's Firefox-based rewrite) Firefox's, already above
    "Mozilla/5.0 (X11; Linux) AppleWebKit/534.26+ Midori/0.4",  # frozen: Midori 0.4, Linux
    # GNOME Web (Epiphany) and other WebKitGTK browsers on Linux: WebKitGTK sends a fake Safari version of its
    # own choosing (not Safari's), with or without Epiphany's application token
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",  # frozen: WebKitGTK, Linux
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15 Epiphany/605.1.15",  # frozen: GNOME Web, Linux
    # WebKit inside apps (WKWebView) on macOS and iPhone: the user agent without Safari's Version/ and Safari/
    # tokens, as in-app browsers and many Mac and iOS apps send it
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)",  # frozen: WKWebView, macOS
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",  # frozen: WKWebView, iOS
    # Android's own WebKit browser (Android 4.3 and earlier; later Android uses Chromium), in the format Amazon
    # documents for it, on a phone
    "Mozilla/5.0 (Linux; U; Android 4.0.4; en-us; Galaxy Nexus Build/IMM76B) AppleWebKit/534.30 (KHTML, like Gecko) Version/4.0 Mobile Safari/534.30",  # frozen: Android WebKit browser
)

# Tried in this order (typosquat_sites.fetch()): today's browsers first, then the older ones
BROWSER_USER_AGENTS: tuple = CURRENT_BROWSER_USER_AGENTS + OLD_BROWSER_USER_AGENTS
