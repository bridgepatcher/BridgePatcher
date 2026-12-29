"""Attacks on the typosquat watches by the repositories and websites they check."""
import contextlib
import http.server
import lzma
import os
import shutil
import struct
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
import zipfile
import zlib
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / ".github" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
with mock.patch.dict(os.environ, {"GH_TOKEN": "test-token", "ORIGINAL_REPO": "bridgepatcher/BridgePatcher",
                                  "GITHUB_REPOSITORY": "bridgepatcher/BridgePatcher",
                                  "UPSTREAM_REPO": "dortania/OpenCore-Legacy-Patcher",
                                  "ISSUE_REPO": "bridgepatcher/BridgePatcher"}):
    import bridgepatcher_tracker as tracker
    import lookalike_malware
    import lookalike_triage as triage
    import release_assets
    import safe_net
    import typosquat_sites as ts
    import typosquat_watch as tw
    import upstream_typosquat_watch as upstream

# Harmless text that only the rule below calls malware, so the malware scans of this repository don't find any here
SAMPLE = "typosquat-hardening-test-sample\n"
SAMPLE_RULES = """// RULES-START
const RULES = [{ sev: 'high', res: [/typosquat-hardening-test-sample/], en: 'is the test sample' }];
// RULES-END
"""
FORGED = "<!-- tracker-state:e30= -->"


class TestTrackerState(unittest.TestCase):
    def test_a_finding_cannot_replace_the_state(self) -> None:
        state = tracker.load_state("")
        entry = {"status": "🟢 active", "first_seen": "2026-01-01", "last_seen": "2026-01-01", "source": "typosquat"}
        state["repos"]["a/b"] = {**entry, "name": f"a/b{FORGED}", "what": f"malware found: x.zip!{FORGED}/y"}
        body = tracker.render(state)
        self.assertEqual(body.count("<!-- tracker-state:"), 1)
        self.assertEqual(list(tracker.load_state(body)["repos"]), ["a/b"])
        self.assertEqual(list(tracker.load_state(FORGED + body)["repos"]), ["a/b"])

    def test_upstream_state(self) -> None:
        state = {"repos": {"a/b": {}}}
        real = f"<!-- state:{upstream.pack_state(state)} -->"
        self.assertEqual(upstream.load_state("<!-- state:e30= -->\n" + real)["repos"], {"a/b": {}})

    def test_text_from_elsewhere_is_inert(self) -> None:
        for cell in (tracker.cell, upstream.cell):
            text = cell("Hi @someone <img src=x> mail abuse@example.com")
            self.assertNotIn("@someone", text)
            self.assertNotIn("<img", text)
            self.assertIn("abuse@example.com", text)
        self.assertNotRegex(tw.unlinked("[x](https://bad.example) www.bad.example"), r"https?://|\]\(|www\.")


@unittest.skipUnless(shutil.which("node"), "needs Node.js")
class TestMalwareScan(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        rules = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, rules)
        path = Path(rules, "rules.yml")
        path.write_text(SAMPLE_RULES, encoding="utf-8")
        self.enterContext(mock.patch.object(lookalike_malware, "RULES_FILE", str(path)))

    @unittest.skipIf(os.name == "nt", "names Windows doesn't allow")
    def test_file_names_cannot_hide_malware(self) -> None:
        for name in ("a.sh", "a:b.sh", "a,b.sh", "a\nb.sh", "a%0Ab.sh", "a\u2028b.sh"):
            with self.subTest(name=name):
                folder = tempfile.mkdtemp(dir=self.root)
                Path(folder, name).write_text(SAMPLE, encoding="utf-8")
                self.assertEqual(len(lookalike_malware.tree_findings(folder, "code", True, [])), 1)

    def test_names_inside_archives(self) -> None:
        with zipfile.ZipFile(Path(self.root, "x.zip"), "w") as z:
            z.writestr("a:b,c.sh", SAMPLE)
        self.assertIn("x.zip!a:b,c.sh", lookalike_malware.tree_findings(self.root, "code", True, [])[0])

    def test_other_contents_under_a_scanner_file_name_are_noted(self) -> None:
        path = Path(self.root, ".github", "scripts", "kext_scan.js")
        path.parent.mkdir(parents=True)
        shutil.copy(SCRIPTS_DIR / "kext_scan.js", path)
        notes = []
        self.assertEqual(lookalike_malware.tree_findings(self.root, "code", True, notes), [])
        self.assertEqual(notes, [])
        path.write_text(SAMPLE, encoding="utf-8")
        lookalike_malware.tree_findings(self.root, "code", True, notes)
        self.assertIn("only ClamAV checked it", notes[0])

    def test_programs_do_not_get_the_tokens(self) -> None:
        with mock.patch.dict(os.environ, {"GH_TOKEN": "x", "BRAVE_API_KEY": "x", "GITHUB_ENV": "x", "KEPT": "x"}):
            env = safe_net.clean_env(MORE="y")
        self.assertFalse(set(safe_net.SECRET_ENV) & set(env))
        self.assertEqual((env["KEPT"], env["MORE"]), ("x", "y"))


class TestReleaseAssets(unittest.TestCase):
    @staticmethod
    def _xar(toc, toc_len=None):
        packed = zlib.compress(toc, 9)
        return b"xar!" + struct.pack(">HHQQI", 28, 1, len(packed), toc_len or len(toc), 0) + packed

    def _files(self, toc, toc_len=None):
        return release_assets.xar_files(release_assets.Stream([self._xar(toc, toc_len)]))

    def test_table_of_contents(self) -> None:
        item = b"<file><name>a</name><type>file</type><data><offset>0</offset><length>3</length></data></file>"
        self.assertEqual([f[0] for f in self._files(b"<xar><toc>" + item + b"</toc></xar>")], ["a"])
        with self.assertRaises(ValueError):
            self._files(b"<xar><toc>" + b"<file><name>a</name>" * 3000 + b"</file>" * 3000 + b"</toc></xar>")
        with self.assertRaises(release_assets.TooBig):
            self._files(b" " * (release_assets.MAX_TOC_BYTES + 1), 100)

    def test_pbzx_chunk(self) -> None:
        def unpack(data):
            packed = lzma.compress(data)
            stream = release_assets.Stream([b"pbzx" + b"\0" * 8 + struct.pack(">QQ", 0, len(packed)) + packed])
            return b"".join(release_assets.pbzx(stream))
        self.assertEqual(unpack(b"x" * 5000), b"x" * 5000)
        with mock.patch.object(release_assets, "MAX_PBZX_CHUNK", 1000), self.assertRaises(release_assets.TooBig):
            unpack(b"x" * 5000)

    def test_written_files_are_limited(self) -> None:
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(release_assets, "MAX_WRITTEN_BYTES", 10):
            budget = release_assets.Budget()
            self.assertTrue(release_assets.write_file(os.path.join(folder, "a"), [b"x" * 8], budget))
            with self.assertRaises(release_assets.TooBig):
                release_assets.write_file(os.path.join(folder, "b"), [b"x" * 8], budget)

    def test_deeply_nested_plist(self) -> None:
        count = 3000
        items = [b"\xa1" + struct.pack(">H", i + 1) for i in range(count)] + [b"\x08"]
        data, offsets = b"bplist00", []
        for item in items:
            offsets.append(len(data))
            data += item
        table = len(data)
        data += b"".join(struct.pack(">I", o) for o in offsets) + b"\0" * 6 + bytes([4, 2])
        self.assertIsNone(release_assets.parse_plist(data + struct.pack(">QQQ", len(items), 0, table)))


class TestHostilePages(unittest.TestCase):
    def test_start_tags_do_not_stall_the_checks(self) -> None:
        for piece in ("<script>", "<a ", "<title>", "<iframe ", "<input ", "<", "<meta http-equiv=refresh content="):
            with self.subTest(piece=piece):
                started = time.monotonic()
                page = ts.tame((piece * (1_000_000 // len(piece))) + ">")
                ts.page_redirect(page, "https://x.example/")
                ts.page_text(page)
                ts.download_links(page, "https://x.example/")
                self.assertLess(time.monotonic() - started, 20)

    def test_ordinary_pages_stay_as_they_are(self) -> None:
        page = "<html><title>x</title>" + '<p>1 < 2<a href="/a">a</a><script>if(a<b)c()</script>' * 200 + "</html>"
        self.assertEqual(ts.tame(page), page)

    def test_nothing_can_be_hidden_behind_start_tags(self) -> None:
        for filler in ("<a>" * 500, "<a " * 500, "<script " * 500 + "></script>"):
            self.assertIn('<iframe src="https://bad.example/x">', ts.tame(filler + '><iframe src="https://bad.example/x">'))


class TestNetwork(unittest.TestCase):
    def setUp(self) -> None:
        test, self.seen = self, []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                test.seen.append((self.headers["Host"].split(":")[0], self.headers.get("Authorization")))
                there = self.path.startswith("/to?")
                self.send_response(302 if there else 200)
                self.send_header("Content-Type", "text/html")
                if there:
                    self.send_header("Location", self.path[4:])
                self.end_headers()
                for _ in range(100 if self.path == "/drip" else 1):
                    with contextlib.suppress(OSError):
                        self.wfile.write(b"page")
                    if self.path == "/drip":
                        time.sleep(0.1)

            def log_message(self, *_args) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.port = server.server_port

    def _named(self):
        """ "site.example" leads to the test server as if it was public, "inside.example" as what it is."""
        real = safe_net.public_addresses
        local = [(2, 1, 6, "", ("127.0.0.1", self.port))]
        return mock.patch.object(safe_net, "public_addresses",
                                 lambda host, port: local if host == "site.example" else real(host, port))

    def test_which_addresses_are_public(self) -> None:
        for ip in ("8.8.8.8", "2606:4700::1111"):
            self.assertTrue(safe_net.is_public(ip), ip)
        for ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "168.63.129.16", "::1", "::ffff:127.0.0.1",
                   "fe80::1%eth0", "224.0.0.1", "0.0.0.0", "not an address"):
            self.assertFalse(safe_net.is_public(ip), ip)

    def test_internal_addresses_are_not_reached(self) -> None:
        self.assertEqual(ts.fetch(f"http://127.0.0.1:{self.port}/")[0], None)
        self.assertNotIn("127.0.0.1", ts.NO_ANSWER)  # not a block: no reason to try again through a VPN
        with self._named():
            self.assertEqual(ts.fetch(f"http://site.example:{self.port}/")[::2], (200, "page"))
            self.assertIsNone(ts.fetch(f"http://site.example:{self.port}/to?http://127.0.0.1:{self.port}/")[0])
        self.assertNotIn("127.0.0.1", [host for host, _token in self.seen])

    def test_slow_answers_end(self) -> None:
        with self._named(), safe_net.open_url(f"http://site.example:{self.port}/drip", deadline=1) as r:
            started = time.monotonic()
            r.read()
        self.assertLess(time.monotonic() - started, 5)

    def test_tokens_stay_with_their_host(self) -> None:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), safe_net.KeepTokens())
        base = f"http://127.0.0.1:{self.port}"
        for target in (f"http://localhost:{self.port}/", f"{base}/"):
            opener.open(urllib.request.Request(f"{base}/to?{target}", headers={"Authorization": "secret"})).close()
        self.assertEqual([token for _host, token in self.seen], ["secret", None, "secret", "secret"])
        with self.assertRaises(ValueError):
            tw.request("GET", "https://api.github.com.bad.example/x")


class TestDisputes(unittest.TestCase):
    ISSUE = {"number": 7, "author_association": "NONE", "title": "a/b", "body": "", "labels": [{"name": "false-positive"}]}

    def _names(self, edited=None, renamed=None, **issue):
        found = {"lastEditedAt": edited, "renamed": {"nodes": [{"createdAt": renamed}] if renamed else []},
                 "labeled": {"nodes": [{"createdAt": "2026-01-02T00:00:00Z", "label": {"name": "false-positive"}}]}}
        reply = (200, {"data": {"repository": {"issue": found}}}, {})
        listed = lambda path: [{**self.ISSUE, **issue}] if "labels=false-positive" in path else []
        return [names for _issue, names in triage.labelled(listed, lambda *_a: reply, "o/r", ())]

    def test_edits_after_the_label_undo_it(self) -> None:
        before, after = "2026-01-01T00:00:00Z", "2026-01-03T00:00:00Z"
        self.assertEqual(self._names(), [{"a/b"}])
        self.assertEqual(self._names(edited=before, renamed=before), [{"a/b"}])
        self.assertEqual(self._names(edited=after), [])
        self.assertEqual(self._names(renamed=after), [])
        self.assertEqual(self._names(edited=after, author_association="MEMBER"), [{"a/b"}])

    def test_unreadable_history_stops_the_run(self) -> None:
        with self.assertRaises(SystemExit):
            triage.changed_since_label(lambda *_a: (502, None, {}), "o/r", self.ISSUE)


if __name__ == "__main__":
    unittest.main()
