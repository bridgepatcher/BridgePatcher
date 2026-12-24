import importlib.util
import os
import sys
import unittest
from pathlib import Path
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / ".github" / "scripts"
TYPOSQUAT_SITES_FILE = SCRIPTS_DIR / "typosquat_sites.py"


def _load_typosquat_sites():
    scripts_str = str(SCRIPTS_DIR)
    if scripts_str not in sys.path:
        sys.path.insert(0, scripts_str)
    prev_env = {k: os.environ.get(k) for k in ("GH_TOKEN", "ORIGINAL_REPO")}
    os.environ.setdefault("GH_TOKEN", "test-token")
    os.environ.setdefault("ORIGINAL_REPO", "bridgepatcher/BridgePatcher")
    try:
        spec = importlib.util.spec_from_file_location("_bp_test_typosquat_sites", TYPOSQUAT_SITES_FILE)
        module = importlib.util.module_from_spec(spec)
        sys.modules["_bp_test_typosquat_sites"] = module
        spec.loader.exec_module(module)
        return module
    finally:
        for k, v in prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


class TestMalvertisingDetection(unittest.TestCase):
    def setUp(self) -> None:
        self.ts = _load_typosquat_sites()

    def test_detects_monetag_rotating_zone_loader_and_admaven_session_probe(self) -> None:
        page = """
        <html><head>
        <script src="/wp-includes/js/jquery/jquery.min.js"></script>
        <script src="/wp-includes/js/a.js"></script>
        <script src="/wp-includes/js/b.js"></script>
        <script src="/wp-includes/js/c.js"></script>
        <script src="/wp-includes/js/d.js"></script>
        <script src="/wp-includes/js/e.js"></script>
        <script src="/wp-includes/js/f.js"></script>
        <script src="/wp-includes/js/g.js"></script>
        <script src="/wp-includes/js/h.js"></script>
        <script src="https://www.googletagmanager.com/gtag/js?id=G-TEST"></script>
        <script data-cfasync="false" src="//d1zhmd1pxxxajf.cloudfront.net/?dmhzd=1229165"></script>
        <script>(function(s){s.dataset.zone='11912821',s.src='https://llvpn.com/tag.min.js'})([document.documentElement, document.body].filter(Boolean).pop().appendChild(document.createElement('script')))</script>
        </head><body><a href="https://github.com/dortania/OpenCore-Legacy-Patcher/releases">Download</a></body></html>
        """
        admaven_js = (
            'var FingerprintJS=function(){};'
            'this.identify("https://accounts.google.com/ServiceLogin?passive=true&continue=https%3A%2F%2Fwww.google.com%2Ffavicon.ico&uilel=3");'
            'var cfg={popunder:true};'
        )
        fetched = []

        def _fake_fetch(url, limit=1_500_000, error_body=False, any_type=False):
            fetched.append(url)
            if "d1zhmd1pxxxajf.cloudfront.net" in url:
                return (200, url, admaven_js)
            if "llvpn.com/tag.min.js" in url:
                return (200, url, "/* monetag tag */")
            return (200, url, "")

        with (
            mock.patch.object(self.ts, "fetch", side_effect=_fake_fetch),
            mock.patch.object(self.ts, "hosted_malware", return_value=[]),
        ):
            threats = self.ts.site_threats(page, "https://opencorelegacypatcher.org/")

        # Cross-origin non-benign scripts must be prioritized ahead of the 9 same-origin WP scripts
        self.assertEqual(fetched[0], "https://d1zhmd1pxxxajf.cloudfront.net/?dmhzd=1229165")
        self.assertEqual(fetched[1], "https://llvpn.com/tag.min.js")
        self.assertNotIn("https://www.googletagmanager.com/gtag/js?id=G-TEST", fetched)

        self.assertEqual(len(threats), 1)
        self.assertIn("Malvertising (popunder / click-hijack ads) [T1189]", threats[0])
        self.assertIn("probing browser login sessions", threats[0])
        self.assertIn("rotating anti-adblock zone ad loader", threats[0])
        self.assertEqual(self.ts.attack_names(threats), ["Malvertising (popunder / click-hijack ads)"])

    def test_detects_known_malvertising_network_in_script_or_iframe_only(self) -> None:
        mal_page = """
        <html><body>
        <script src="https://pl12345.effectivegatecpm.com/ab/cd/ef/invoke.js"></script>
        <iframe src="https://cdn.popads.net/frame.html"></iframe>
        </body></html>
        """
        with (
            mock.patch.object(self.ts, "fetch", return_value=(200, "", "")),
            mock.patch.object(self.ts, "hosted_malware", return_value=[]),
        ):
            threats = self.ts.site_threats(mal_page, "https://fake-oclp.example/")
        self.assertEqual(len(threats), 1)
        self.assertIn("effectivegatecpm", threats[0])
        self.assertIn("popads.net", threats[0])

    def test_benign_site_and_prose_mentions_have_no_false_positives(self) -> None:
        benign_page = """
        <html><head>
        <script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-123"></script>
        <script async src="https://www.googletagmanager.com/gtm.js?id=GTM-TEST"></script>
        <script src="/assets/app.js"></script>
        </head><body>
        <h1>Security write-up</h1>
        <p>This article documents admaven, propellerads, monetag, and popunder campaigns targeting users.</p>
        <a href="https://github.com/dortania/OpenCore-Legacy-Patcher/releases">Download</a>
        </body></html>
        """
        with (
            mock.patch.object(self.ts, "fetch", return_value=(200, "", "console.log('ok');")),
            mock.patch.object(self.ts, "hosted_malware", return_value=[]),
        ):
            threats = self.ts.site_threats(benign_page, "https://docs.example.com/")
        self.assertEqual(threats, [])

    def test_session_probe_without_popunder_marker_does_not_false_positive(self) -> None:
        page = '<html><body><script src="https://cdn.example.net/auth.js"></script></body></html>'
        auth_js = 'const u = "https://accounts.google.com/ServiceLogin?passive=true&continue=https%3A%2F%2Fwww.google.com%2Ffavicon.ico";'
        with (
            mock.patch.object(self.ts, "fetch", return_value=(200, "", auth_js)),
            mock.patch.object(self.ts, "hosted_malware", return_value=[]),
        ):
            threats = self.ts.site_threats(page, "https://app.example.com/")
        self.assertEqual(threats, [])


if __name__ == "__main__":
    unittest.main()
