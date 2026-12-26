"""Tests for parking detection and tracker deduplication in upstream typosquat watch."""

import http.client
import importlib
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / ".github" / "scripts"


def _load_modules():
    env_defaults = {
        "GH_TOKEN": "test-token",
        "UPSTREAM_REPO": "upstream-org/example-patcher",
        "ISSUE_REPO": "bridgepatcher/BridgePatcher",
        "ORIGINAL_REPO": "upstream-org/example-patcher",
        "KEYWORDS": "example-patcher examplepatcher expt",
        "FORMER_NAMES": "Example-Patcher-Legacy",
    }
    saved = {k: os.environ.get(k) for k in env_defaults}
    for k, v in env_defaults.items():
        os.environ.setdefault(k, v)
    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    try:
        ts = importlib.import_module("typosquat_sites")
        watch = importlib.import_module("upstream_typosquat_watch")
        return ts, watch
    finally:
        for k, prev in saved.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev


ts, watch = _load_modules()


class TestRequestRetries(unittest.TestCase):
    """A dropped connection to GitHub must not end a scan that has been running for hours."""

    def setUp(self):
        self.tw = importlib.import_module("typosquat_watch")
        self.sleep = self.enterContext(mock.patch.object(self.tw.time, "sleep"))

    def urlopen(self, *results):
        return self.enterContext(mock.patch.object(self.tw.urllib.request, "urlopen", side_effect=results))

    @staticmethod
    def reply():
        reply = mock.MagicMock(status=200, headers={})
        reply.__enter__.return_value = reply
        reply.read.return_value = b'{"items": []}'
        return reply

    def test_dropped_connections_are_retried(self):
        for method, path in (("GET", "/search/repositories?q=x"), ("PATCH", "/repos/a/b/issues/1"),
                             ("POST", "/graphql")):
            with self.subTest(method=method, path=path):
                self.urlopen(http.client.RemoteDisconnected("closed"), TimeoutError("timed out"), self.reply())
                self.assertEqual(self.tw.request(method, path)[:2], (200, {"items": []}))

    def test_posts_are_not_sent_twice(self):
        opened = self.urlopen(http.client.RemoteDisconnected("closed"), self.reply())
        with self.assertRaises(http.client.RemoteDisconnected):
            self.tw.request("POST", "/repos/a/b/issues", {"title": "x"})
        self.assertEqual(opened.call_count, 1)

    def test_gives_up_with_the_real_error(self):
        opened = self.urlopen(*[http.client.RemoteDisconnected("closed")] * 6)
        with self.assertRaises(http.client.RemoteDisconnected):
            self.tw.request("GET", "/x")
        self.assertEqual(opened.call_count, 6)


class TestCheckedStatus(unittest.TestCase):
    def test_bot_check_page_is_shown_as_not_checked(self):
        entry = {"status": watch.checked_status({"status": 200, "unchecked": True})}
        self.assertIn("content not checked", entry["status"])
        self.assertEqual(watch.name_only(entry), "")

    def test_redirect_is_shown_instead_of_its_name(self):
        redirect = {"to": "shop.example", "does": "a website that doesn't name the project"}
        entry = {"status": watch.checked_status({"status": 200, "redirect": redirect})}
        self.assertIn("redirects to shop.example", entry["status"])
        self.assertEqual(watch.name_only(entry), "")

    def test_checked_site_and_malvertising_keep_their_status(self):
        entry = {"status": watch.checked_status({"status": 200, "unchecked": False})}
        self.assertIn("listed for its name", watch.name_only(entry))
        threats = [ts.attack("malvertising", "risky ad network (popads.net)")]
        self.assertIn("⛔ Malvertising", watch.checked_status({"status": 200, "threats": threats}))


class TestParkingDetection(unittest.TestCase):
    def test_detects_sedo_inline_parking_assets(self):
        html = (
            '<!DOCTYPE html><html><head>'
            '<title>example-patcher.com - Resources and Information.</title>'
            '<link\n  rel="icon"\n  type="image/png"\n'
            '  href="//img.sedoparking.com/templates/logos/sedo_logo.png"\n/>'
            '</head><body>'
            '<img data-src="/placeholder.gif" src="https://img.sedoparking.com/images/js_preloader.gif">'
            '</body></html>'
        )
        self.assertTrue(
            ts.for_sale("https://example-patcher.com/", html, ("ns1dnx.name.com", "ns2fwz.name.com"))
        )

    def test_detects_spaceship_parking_assets(self):
        html = (
            '<!doctype html><html lang="en" class="sds-spaceship"><head>'
            '<title>Parking Page</title>'
            '<link href="https://parking.spaceship-cdn.com/parkingpagegrace.ui/main.css" rel="stylesheet">'
            '<script src="https://parking.spaceship-cdn.com/parkingpagegrace.ui/index.module.js"></script>'
            '</head><body><main class="sps-parkingpage"><h1>yourwebsite.com</h1></main></body></html>'
        )
        self.assertTrue(
            ts.for_sale("http://examplepatcher.dev/", html, ("launch1.spaceship.net", "launch2.spaceship.net"))
        )

    def test_ignores_prose_and_anchor_mentions_of_parking_domains(self):
        html = (
            '<html><head><title>Domain Security Guide</title>'
            '<link rel="stylesheet" href="https://example.com/app.css"></head><body>'
            '<p>Parked domains often load assets from sedoparking.com or parking.spaceship-cdn.com.</p>'
            '<a href="https://img.sedoparking.com/info">Read more about parking pages</a>'
            '</body></html>'
        )
        self.assertFalse(ts.for_sale("https://example.com/", html, ("ns1.example.com",)))

    def test_site_status_falls_back_to_http_for_spaceship_parking(self):
        spaceship_html = (
            '<html><head><title>Parking Page</title>'
            '<script src="https://parking.spaceship-cdn.com/parkingpagegrace.ui/index.js"></script>'
            '</head><body></body></html>'
        )

        def fake_fetch(url, error_body=False):
            if url.startswith("https://"):
                return None, url, ""
            return 200, url, spaceship_html

        with (
            mock.patch.object(ts, "nameservers", return_value=["launch1.spaceship.net"]),
            mock.patch.object(ts, "resolve", return_value=["44.233.250.75"]),
            mock.patch.object(ts, "fetch", side_effect=fake_fetch),
        ):
            self.assertEqual(watch.site_status("examplepatcher.dev"), watch.FOR_SALE)

    def test_site_status_returns_no_imitation_when_both_schemes_fail(self):
        with (
            mock.patch.object(ts, "nameservers", return_value=["ns1.example.com"]),
            mock.patch.object(ts, "resolve", return_value=["203.0.113.10"]),
            mock.patch.object(ts, "fetch", return_value=(None, "http://example.com/", "")),
        ):
            self.assertEqual(watch.site_status("example.com"), watch.NO_IMITATION)


class TestParkedGoneDeduplication(unittest.TestCase):
    def _base_state(self):
        return {
            "sites": {
                "example-patcher.com": {
                    "status": watch.FOR_SALE,
                    "title": "Example Patcher V2.4.1",
                    "downloads": "github.com/upstream-org",
                    "owner": "owner hidden, via Name.com, Inc., registered 2025-12-18, hosted by Cloudflare, Inc.",
                    "first_seen": "2026-10-28",
                    "last_seen": "2026-12-19",
                },
                "expt.no": {
                    "status": watch.NO_IMITATION,
                    "title": "Log into Facebook",
                    "downloads": "no download links",
                    "owner": "owner hidden",
                    "first_seen": "2026-11-14",
                    "last_seen": "2026-12-05",
                },
            },
            "repos": {},
            "spam": {},
            "watch": {"example-patcher.com": "2026-12-22"},
            "parked": {
                "example-patcher.com": {
                    "since": "2026-12-22",
                    "owner": "owner hidden, via Name.com, Inc., registered 2025-12-18, hosted by IX1-MNT",
                    "status": watch.FOR_SALE,
                    "report": {
                        "ips": "91.195.240.94",
                        "registered": "2025-12-18",
                        "registrar": "Name.com, Inc.",
                        "dns": "Name.com, Inc.",
                        "hosting": "IX1-MNT",
                    },
                }
            },
            "handled": {},
            "dismissed": {},
            "other": {},
        }

    def test_parked_domain_is_not_duplicated_in_gone_sites(self):
        state = self._base_state()
        seen = {"sites": set(), "repos": set(), "spam": set()}
        sites, _repos, gone_sites, gone_repos = watch.listings(state, seen, forks=False)
        self.assertEqual(sites, {})
        self.assertNotIn("example-patcher.com", gone_sites)
        self.assertIn("expt.no", gone_sites)
        self.assertEqual(gone_repos, {})

        rendered = watch.render(state, seen, forks_issue=954)
        self.assertEqual(rendered.count("| `example-patcher.com` |"), 2)  # parked table + report table
        gone_part = rendered.split("No longer imitating or reachable")[1]
        self.assertNotIn("example-patcher.com", gone_part)
        self.assertIn("expt.no", gone_part)

    def test_handled_site_in_parked_is_not_duplicated(self):
        state = self._base_state()
        state["sites"].pop("example-patcher.com")
        state["handled"]["example-patcher.com"] = {
            "kind": "sites",
            "status": "🔴 gone",
            "owner": "old owner",
            "last_seen": "2026-12-19",
        }
        seen = {"sites": set(), "repos": set(), "spam": set()}
        _sites, _repos, _gone_sites, gone_repos = watch.listings(state, seen, forks=False)
        self.assertNotIn("example-patcher.com", gone_repos)

    def test_active_site_is_not_duplicated_in_parked_table(self):
        state = self._base_state()
        seen = {"sites": {"example-patcher.com"}, "repos": set(), "spam": set()}
        rendered = watch.render(state, seen, forks_issue=954)
        self.assertNotIn("### Registered lookalike domains without a website yet", rendered)
        self.assertIn("### Websites (1)", rendered)

    def test_refresh_gone_reuses_parked_status_without_refetching(self):
        state = self._base_state()
        state["sites"]["example-patcher.com"]["status"] = watch.NO_IMITATION
        seen = {"sites": set(), "repos": set(), "spam": set()}
        checked = []

        def fake_site_status(host):
            checked.append(host)
            return watch.NO_IMITATION

        with mock.patch.object(watch, "site_status", side_effect=fake_site_status):
            watch.refresh_gone(state, seen)

        self.assertEqual(state["sites"]["example-patcher.com"]["status"], watch.FOR_SALE)
        self.assertEqual(checked, ["expt.no"])


if __name__ == "__main__":
    unittest.main()
