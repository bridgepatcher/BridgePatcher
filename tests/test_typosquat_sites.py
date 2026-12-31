import hashlib
import http.server
import importlib.util
import io
import os
import sys
import tempfile
import threading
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


class TestBotCheckPage(unittest.TestCase):
    CHECK = "<html><head><title>One moment, please...</title></head><body>example patcher</body></html>"

    def setUp(self) -> None:
        self.ts = _load_typosquat_sites()

    def _serve(self, body):
        """A real HTTP answer (status 200) from a local server; returns its URL."""
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body(self.headers.get("User-Agent", "")).encode())

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        # fetch() doesn't connect to addresses like this one otherwise (safe_net.is_public())
        self.enterContext(mock.patch.object(self.ts.safe_net, "is_public", return_value=True))
        return f"http://127.0.0.1:{server.server_port}/"

    def test_bot_check_with_http_200_counts_as_blocked(self) -> None:
        with mock.patch.object(self.ts, "_fetch_tls", return_value=None) as tls:
            status, _final, page = self.ts.fetch(self._serve(lambda agent: self.CHECK))
        self.assertEqual((status, page), (200, self.CHECK))
        self.assertIn("bot check", self.ts.NO_ANSWER["127.0.0.1"])
        tls.assert_called_once()

    def test_another_user_agent_gets_past_the_bot_check(self) -> None:
        real = "<title>The real site</title>"
        page = self.ts.fetch(self._serve(lambda agent: self.CHECK if agent == self.ts.UA else real))[2]
        self.assertEqual(page, real)
        self.assertNotIn("127.0.0.1", self.ts.NO_ANSWER)

    def _status(self, page):
        import bridgepatcher_tracker
        host = "examplepatcher.example"
        with (
            mock.patch.object(self.ts, "resolve", return_value=["192.0.2.1"]),
            mock.patch.object(self.ts, "MARKERS", ["example patcher"]),
            mock.patch.object(self.ts, "nameservers", return_value=()),
            mock.patch.object(self.ts, "fetch", return_value=(200, f"https://{host}/", page)),
        ):
            result = self.ts.inspect(host, "/")
        entry = self.ts.tracker_entry(result, mock.Mock(entry=mock.Mock(return_value={"report": "x"})))[2]
        return entry["status"], bridgepatcher_tracker.name_only(entry)

    def test_unchecked_site_is_not_listed_for_its_name_only(self) -> None:
        status, note = self._status(self.CHECK)
        self.assertIn("content not checked", status)
        self.assertEqual(note, "")

    def test_attack_seen_by_hand_is_shown_even_if_the_scan_is_blocked(self) -> None:
        seen = [["examplepatcher.example", "fake_download_ad", "fake download button, seen 2026-12-26"]]
        with mock.patch.object(self.ts, "SEEN_THREATS", seen):
            status, note = self._status(self.CHECK)
        self.assertIn("⛔ Malvertising (fake download ads)", status)
        self.assertEqual(note, "")

    def test_misleading_site_is_marked_without_calling_it_malicious(self) -> None:
        with mock.patch.object(self.ts, "SEEN_MISLEADING", [["examplepatcher.example", "likely fake reviews, seen 2026-12-26"]]):
            status, note = self._status("<title>Example Patcher</title><p>Loved by everyone</p>")
        self.assertIn("⚠️ misleads visitors: likely fake reviews, seen 2026-12-26", status)
        self.assertNotIn("⛔", status)
        self.assertEqual(note, "")

    def test_page_mentioning_a_bot_check_is_still_checked(self) -> None:
        status, note = self._status("<title>Example Patcher</title><p>One moment, please...</p>")
        self.assertNotIn("not checked", status)
        self.assertIn("listed for its name", note)


class TestHostedBuilds(unittest.TestCase):
    GOOD = b"xar!" + b"official" * 50
    BAD = b"xar!" + b"tampered" * 40
    HOME = '<a href="/download/">Download</a><a href="/about/">About</a>'
    FILE = "https://files.lookalike.example/2.5.1/OpenCore-Patcher.pkg"

    def setUp(self) -> None:
        self.ts = _load_typosquat_sites()

    def _threats(self, content, official=None, clamav=(), url=FILE, lookalike=True, leads_to=None):
        """site_threats() of a site whose download page links url (which redirects to leads_to), serving content there."""
        pages = {"https://lookalike.example/download/": f'<a href="{url}">Download 2.5.1</a>'}

        def download(link, folder, n):
            path = Path(folder) / f"{n}-file.pkg"
            path.write_bytes(content)
            return str(path)

        if official is None:
            official = {"opencore-patcher.pkg": [(len(self.GOOD), hashlib.sha256(self.GOOD).hexdigest())]}
        scan = mock.Mock(ScanError=RuntimeError, clamav_findings=mock.Mock(return_value=list(clamav)))
        with (
            mock.patch.object(self.ts, "fetch", side_effect=lambda u, **_kw: (200, leads_to if leads_to and u == url else u, pages.get(u, ""))),
            mock.patch.object(self.ts, "_download_for_scan", side_effect=download),
            mock.patch.object(self.ts, "official_files", return_value=official),
            mock.patch.dict(sys.modules, {"lookalike_malware": scan}),
        ):
            return self.ts.site_threats(self.HOME, "https://lookalike.example/", lookalike=lookalike)

    def test_altered_installer_on_the_download_page_is_found(self) -> None:
        threats = self._threats(self.BAD)
        self.assertEqual(self.ts.attack_names(threats), ["Altered installer (not an official build)"])
        self.assertIn(hashlib.sha256(self.BAD).hexdigest(), threats[0])

    def test_malware_on_the_download_page_is_found(self) -> None:
        threats = self._threats(self.GOOD, clamav=["0-file.pkg: Osx.Trojan.Amos-1234-0"])
        self.assertEqual(self.ts.attack_names(threats), ["Malware distribution"])
        self.assertIn("infostealer (Amos, macOS)", threats[0])

    def _note(self):
        return self.ts.site_notes({"scan_note": self.ts.SCAN_NOTES["https://lookalike.example/"]})

    def test_unmodified_copy_is_not_flagged(self) -> None:
        self.assertEqual(self._threats(self.GOOD), [])
        self.assertIn("1 of 1 checked, 1 identical to official release files, ClamAV found no malware", self._note())

    def test_file_behind_a_link_without_a_file_name_is_checked(self) -> None:
        for link in ("https://lookalike.example/get?id=1", "https://dl.other.example/get?id=1"):
            with self.subTest(link=link):
                self.setUp()
                threats = self._threats(self.BAD, url=link, leads_to=self.FILE)
                self.assertEqual(self.ts.attack_names(threats), ["Altered installer (not an official build)"])

    def test_link_that_leads_to_the_official_file_is_not_scanned(self) -> None:
        official = "https://release-assets.githubusercontent.com/x"
        self.assertEqual(self._threats(self.BAD, url="https://dl.other.example/get", leads_to=official), [])
        self.assertEqual(self.ts.SCAN_NOTES, {})

    def test_same_files_are_scanned_once_and_a_skipped_scan_is_shown(self) -> None:
        self.ts.SITE_MALWARE_SCANS[0] = 1
        self.assertTrue(self._threats(self.BAD))
        self.assertTrue(self._threats(self.BAD))  # used up, but these files were scanned already
        self.assertEqual(self._threats(self.BAD, url="https://files.other.example/OpenCore-Patcher.pkg"), [])
        self.assertIn("not scanned in this run", self._note())

    def test_nothing_is_judged_without_a_reliable_comparison(self) -> None:
        self.assertEqual(self._threats(self.BAD, official={}), [])
        self.assertEqual(self._threats(self.BAD, official={"opencore-patcher.pkg": [(len(self.BAD), None)]}), [])
        self.assertEqual(self._threats(b"<html>One moment, please...</html>"), [])

    def test_builds_on_github_and_of_other_sites_are_not_compared(self) -> None:
        own = "https://github.com/someone/fork/releases/download/1/OpenCore-Patcher.pkg"
        self.assertEqual(self._threats(self.BAD, url=own), [])
        self.assertEqual(self._threats(self.BAD, lookalike=False), [])

    def test_unreadable_release_list_judges_nothing(self) -> None:
        with mock.patch.object(self.ts, "get", return_value=None):
            self.assertIsNone(self.ts.official_files())

    def test_cut_off_download_is_dropped(self) -> None:
        class Reply(io.BytesIO):
            headers = mock.Mock(get=mock.Mock(return_value="9999"))

        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(self.ts.safe_net, "open_url", return_value=Reply(self.GOOD)),
        ):
            self.assertIsNone(self.ts._download_for_scan(self.FILE, folder, 0))


class TestRedirects(unittest.TestCase):
    HOST = "examplepatcher.com"
    PROJECT = "<title>Example Patcher</title><p>example patcher</p>"
    OTHER = "<title>Shop</title><p>" + "We sell shoes. " * 60 + "</p>"

    def setUp(self) -> None:
        self.ts = _load_typosquat_sites()

    def _inspect(self, answers, host=HOST, ip="8.8.8.8", registered="2026-01-01"):
        """inspect()'s and cybersquats()'s result for host; answers: address -> (status, final address, page)."""
        ts = self.ts
        with (
            mock.patch.multiple(ts, KEYWORDS=["example-patcher", "expt"], FORMER_NAMES=[], PLATFORMS=["pages.dev"],
                                MARKERS=["example patcher"]),
            mock.patch.object(ts, "resolve", return_value=[ip]),
            mock.patch.object(ts, "nameservers", return_value=()),
            mock.patch.object(ts, "rdap", return_value={"registered": registered}),
            mock.patch.object(ts, "fetch", side_effect=lambda u, **_kw: answers.get(u, (None, u, ""))),
            mock.patch.object(ts, "hosted_malware", return_value=[]),
        ):
            result = ts.inspect(host, "/")
            return next(iter(ts.cybersquats([], [result], "2020-01-01")), None) if result else None

    def _does(self, final, page, status=200):
        result = self._inspect({f"https://{self.HOST}/": (status, final, page)})
        return result["redirect"]["to"], result["redirect"]["does"], result["threats"]

    def test_target_and_what_it_does(self) -> None:
        self.assertEqual(self._does("https://www.shop.example/", self.OTHER)[:2],
                         ("shop.example", "a website that doesn't name the project"))
        self.assertEqual(self._does("https://github.com/dortania/x", self.PROJECT)[:2],
                         ("github.com/dortania", "an official page"))
        self.assertIn("a page about the project", self._does("https://other.example/", self.PROJECT)[1])
        self.assertIn("couldn't be checked (HTTP 403)", self._does("https://other.example/", "no", 403)[1])
        self.assertIn("starts a download (x.dmg)", self._does("https://other.example/x.dmg", "")[1])

    def test_harmful_target_is_marked(self) -> None:
        page = self.OTHER + '<script src="https://cdn.popads.net/a.js"></script>'
        _to, does, threats = self._does("https://bad.example/", page)
        self.assertIn("attacks visitors: Malvertising", does)
        self.assertTrue(threats)

    def test_ordinary_sign_in_page_is_not_called_phishing(self) -> None:
        _to, does, threats = self._does("https://shop.example/", self.OTHER + '<input type="password">')
        self.assertEqual(threats, [])
        self.assertIn("asks for a password", does)

    def test_redirects_done_by_the_page_itself(self) -> None:
        for page in ('<meta http-equiv="refresh" content="0; url=https://shop.example/">',
                     "<META content='3;URL=https://shop.example/' http-equiv=refresh>",
                     '<script>window.location.replace("https://shop.example/")</script>'):
            with self.subTest(page=page):
                result = self._inspect({f"https://{self.HOST}/": (200, f"https://{self.HOST}/", page),
                                        "https://shop.example/": (200, "https://shop.example/", self.OTHER)})
                self.assertEqual(result["redirect"]["to"], "shop.example")

    def test_no_redirect_after_a_click_into_a_private_network_or_to_a_broken_page(self) -> None:
        home = f"https://{self.HOST}/"
        click = self.PROJECT + "<p>" + "text " * 200 + '</p><script>b.onclick=()=>{location.href="https://shop.example/"}</script>'
        broken = self.PROJECT + '<script>location.href="/gone"</script>'
        private = '<meta http-equiv="refresh" content="0; url=http://intranet.example/">'
        self.assertIsNone(self._inspect({home: (200, home, click)})["redirect"])
        self.assertIsNone(self._inspect({home: (200, home, broken), home + "gone": (404, home + "gone", "x")})["redirect"])
        with mock.patch.object(self.ts, "resolve", return_value=["10.0.0.1"]):
            self.assertIsNone(self.ts.page_redirect(private, home))

    def test_not_reported(self) -> None:
        moved = (200, "https://shop.example/", self.OTHER)
        self.assertIsNone(self._inspect({"https://expt.com/": moved}, host="expt.com"))  # a short, common name
        self.assertIsNone(self._inspect({"https://examplepatcher.pages.dev/": moved}, host="examplepatcher.pages.dev"))
        self.assertIsNone(self._inspect({f"https://{self.HOST}/": moved}, registered="2010-01-01"))
        same = self._inspect({f"https://{self.HOST}/": (200, f"https://www.{self.HOST}/", self.PROJECT)})
        self.assertIsNone(same["redirect"])

    def test_tracker_shows_the_target(self) -> None:
        result = self._inspect({f"https://{self.HOST}/": (200, "https://shop.example/", self.OTHER)})
        entry = self.ts.tracker_entry(result, mock.Mock(entry=mock.Mock(return_value={"report": "x"})))[2]
        self.assertIn("redirects to shop.example", entry["status"])
        self.assertIn("redirects to shop.example: a website that doesn't name the project", entry["what"])



class TestAllEndings(unittest.TestCase):
    LIST = ("// comment\ncom\ncn\ncom.cn\n公司.cn\n中国\n*.bd\n!www.ck\nuk\nco.uk\nac.uk\narpa\nbad_one\n"
            "// ===END ICANN DOMAINS===\ngithub.io\nco.example\n")

    def setUp(self) -> None:
        self.ts = _load_typosquat_sites()

    def test_reads_the_list(self) -> None:
        self.assertEqual(self.ts.suffixes(self.LIST), {"com", "cn", "com.cn", "xn--fiqs8s", "co.bd", "com.bd", "net.bd",
                                                       "org.bd", "uk", "co.uk"})

    def _found(self, addresses, servers, **settings):
        with (
            mock.patch.multiple(self.ts, ALL_TLDS=True, TLDS=["com", "中国"], **settings),
            mock.patch.object(self.ts, "all_endings", return_value=self.ts.suffixes(self.LIST)),
            mock.patch.object(self.ts, "resolve", side_effect=lambda h: addresses.get(h, [])) as resolve,
            mock.patch.object(self.ts, "nameservers", side_effect=lambda h: servers.get(h, [])),
        ):
            return self.ts.names_under_all_endings(["bridgepatcher"]), {c.args[0] for c in resolve.call_args_list}

    def test_only_registered_names_are_checked(self) -> None:
        up = ["192.0.2.1"]
        # .uk stands for a registry that gives every name an address; the lookup for co.uk failed
        found, asked = self._found({"bridgepatcher.cn": up, "bridgepatcher.uk": up, "bridgepatcher.co.uk": up},
                                   {"bridgepatcher.cn": ["ns1.example"], "bridgepatcher.co.uk": None})
        self.assertEqual(found, {"bridgepatcher.cn"})
        self.assertIn("bridgepatcher.com.cn", asked)
        self.assertFalse({"bridgepatcher.com", "bridgepatcher.xn--fiqs8s"} & asked)  # in TLDS already

    def test_stops_when_time_runs_out(self) -> None:
        self.assertEqual(self._found({}, {}, ENDINGS_BUDGET=-1), (set(), set()))

    def test_unusable_list_is_not_used(self) -> None:
        with mock.patch.object(self.ts.safe_net, "open_url", side_effect=OSError("down")):
            self.assertEqual(self.ts.all_endings(), set())
        with (mock.patch.object(self.ts.safe_net, "open_url", return_value=mock.MagicMock()),
              mock.patch.object(self.ts.safe_net, "read_limited", return_value=self.LIST.encode())):
            self.assertEqual(self.ts.all_endings(), set())


if __name__ == "__main__":
    unittest.main()
