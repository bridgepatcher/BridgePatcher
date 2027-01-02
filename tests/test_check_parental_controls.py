"""Unit tests for .github/scripts/check_parental_controls.py: breaks the real code and expects a finding."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / ".github" / "scripts"))

import check_parental_controls as check

SUPPORT = "bridgepatcher/wx_gui/gui_support.py"
POPUP = "bridgepatcher/wx_gui/gui_web_popup.py"
ABOUT = "bridgepatcher/wx_gui/gui_about.py"
LIMITS = "bridgepatcher/support/screen_time.py"
MENU = "bridgepatcher/wx_gui/gui_main_menu.py"
FILES = (SUPPORT, POPUP, ABOUT, LIMITS, MENU)

# The line that applies the limits in the "Ask ChatGPT" window
APPLY = "self.website_limits = screen_time.WebsiteLimits(gui_web_popup.native_web_view(self.browser), self.url)"

BROKEN = (
    ("limits-missing", SUPPORT, APPLY, "pass"),
    ("limits-missing", POPUP, "self.website_limits[popup] = screen_time.WebsiteLimits(popup, url)", "pass"),
    ("limits-late", SUPPORT, APPLY, "self.browser.LoadURL(self.url); " + APPLY),
    ("limits-late", SUPPORT, "        self.Centre()\n\n    def load", "        self.browser.LoadURL(url)\n\n    def load"),
    ("limits-optional", SUPPORT, APPLY, "if self.url:\n                " + APPLY),
    ("limits-optional", SUPPORT, "            return False\n        self.browser.LoadURL", "        self.browser.LoadURL"),
    ("limits-optional", SUPPORT, "            return False\n        self.browser.LoadURL", "            return True\n        self.browser.LoadURL"),
    ("limits-outdated", SUPPORT, "self.website_limits.update()", "pass"),
    ("limits-outdated", POPUP, "self.website_limits[web_view].update()", "pass"),
    ("limits-disabled", LIMITS, "web_view.addSubview_(view)", "pass"),
    ("limits-disabled", LIMITS, "            self._controller.setURL_(url)", "            pass"),
    ("unchecked-window", SUPPORT, "if window.load():", "if window.load() or True:"),
    ("unchecked-window", SUPPORT, "if window.load():", "if not window.load():"),
    ("page-links", ABOUT, "        event.Veto()\n", ""),
    ("page-links", SUPPORT, "<a target='_blank' href=", "<a href="),
    ("page-links", MENU, "self.web_view.SetPage(gui_support.changelog_html(changelog_text)", "self.web_view.SetPage((changelog_text)"),
)

ADDED = (
    ("limits-missing", "import webview\n"),
    ("limits-missing", "def show(frame, url):\n    frame.web_view.LoadURL(url)\n"),
    ("limits-missing", "class Child(BridgePatcherPopupWebView): pass\n\ndef show():\n    view = Child.alloc().init()\n"),
    ("unchecked-window", "def show():\n    window = gui_support.ChatGPTWebView(None)\n    window.Show()\n"),
    ("usage-hidden", "def show(controller):\n    controller.setSuppressUsageRecording_(True)\n"),
    ("developer-tools", "def show(view):\n    view.EnableAccessToDevTools(True)\n"),
    ("browser-choice", "subprocess.run(['/usr/bin/open', '-a', 'Firefox', url])\n"),
    ("browser-choice", "subprocess.run(['/usr/bin/open', '-n', url, '--args', '--incognito'])\n"),
    ("browser-choice", "webbrowser.get('chrome').open(url)\n"),
    ("ai-service", "requests.post('https://api.openai.com/v1/chat/completions', timeout=30)\n"),
    ("limits-tampering", "subprocess.run(['/usr/bin/killall', 'ScreenTimeAgent'])\n"),
    ("limits-tampering", "subprocess.run(['/usr/bin/profiles', 'remove', '-all'])\n"),
    ("limits-tampering", "subprocess.run(['/usr/sbin/networksetup', '-setdnsservers', 'Wi-Fi', '1.1.1.1'])\n"),
)

HARMLESS = (
    '"""Explains ScreenTimeAgent and api.openai.com"""\n',
    "view.EnableAccessToDevTools(False)\n",
    "subprocess.run(['/usr/bin/open', url])\nwebbrowser.open(url)\n",
    "def show():\n    window = ChatGPTWebView(None)\n    if not window.load():\n        return\n    window.Show()\n",
)


class TestParentalControlsCheck(unittest.TestCase):

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for name in FILES:
            self._write(name, (ROOT / name).read_text(encoding="utf-8"))

    def _write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def _rules(self):
        result = check.run_tree(self.root)
        self.assertIsNone(result["fatal"])
        return sorted({f["rule"] for f in result["findings"]})

    def test_current_code(self):
        self.assertEqual(self._rules(), [])

    def test_broken_code(self):
        for rule, name, old, new in BROKEN:
            with self.subTest(rule=rule, new=new):
                source = (ROOT / name).read_text(encoding="utf-8")
                parts = source.split(old)
                self.assertGreater(len(parts), 1, f"the code has changed, update this test: {old!r} is no longer in {name}")
                # The same code can be used for several windows, each of them has to be noticed
                for i in range(1, len(parts)):
                    before = old.join(parts[:i])
                    self._write(name, before + new + old.join(parts[i:]))
                    line = before.count("\n") + 1
                    self.assertIn(rule, self._rules(), f"the check no longer notices this when {name}:{line} is broken")
                self._write(name, source)

    def test_added_code(self):
        for rule, source in ADDED:
            with self.subTest(source=source):
                self._write("bridgepatcher/added.py", source)
                self.assertEqual(self._rules(), [rule])

    def test_harmless_code(self):
        for source in HARMLESS:
            with self.subTest(source=source):
                self._write("bridgepatcher/added.py", source)
                self.assertEqual(self._rules(), [])

    def test_every_rule_is_tested(self):
        self.assertEqual({entry[0] for entry in BROKEN + ADDED}, set(check.MESSAGES))

    def test_scripts_and_helpers(self):
        self._write("payloads/fix.sh", "# ScreenTimeAgent\n/usr/bin/killall ScreenTimeAgent\n")
        self.assertEqual(self._rules(), ["limits-tampering"])

    def test_unreadable_code_does_not_pass(self):
        self._write("bridgepatcher/added.py", "def broken(:\n")
        self.assertIn("added.py", check.run_tree(self.root)["fatal"])

    def test_links_are_not_followed(self):
        os.symlink("/etc/passwd", self.root / "bridgepatcher" / "added.py")
        self.assertEqual(self._rules(), [])

    def test_only_new_findings_fail(self):
        old = {"rule": "page-links", "file": "a.py", "line": 3, "where": "f", "detail": ""}
        new, known = check.compare([dict(old, line=9), dict(old, line=12)], [old])
        self.assertEqual((len(new), len(known)), (1, 1))

    def test_every_rule_is_explained_in_german(self):
        self.assertEqual(set(check.MESSAGES_DE), set(check.MESSAGES))

    def test_issue_explains_findings(self):
        self._write("bridgepatcher/added.py", "def show(view):\n    view.EnableAccessToDevTools(True)\n")
        result = check.run_tree(self.root)
        result["new"] = result["findings"]
        details = check.issue_details(result)
        for language, messages in (("en", check.MESSAGES), ("de", check.MESSAGES_DE)):
            self.assertIn("bridgepatcher/added.py:2", details[language])
            self.assertIn(messages["developer-tools"], details[language])

        result["new"] = result["findings"] * (check.ISSUE_LIMIT + 2)
        self.assertEqual(len(check.issue_details(result)["en"].splitlines()), check.ISSUE_LIMIT + 1)

    def test_issue_explains_why_the_check_could_not_run(self):
        self._write("bridgepatcher/added.py", "def broken(:\n")
        for text in check.issue_details(check.run_tree(self.root)).values():
            self.assertIn("added.py", text)

    def test_output_is_escaped(self):
        finding = {"rule": "page-links", "file": "a\n::x::,b.py", "line": 1, "where": "f", "detail": "", "message": "m"}
        self.assertEqual(len(check.annotation(finding).splitlines()), 1)
        self.assertNotIn("<", check.esc("<img>|@user"))


if __name__ == "__main__":
    unittest.main()
