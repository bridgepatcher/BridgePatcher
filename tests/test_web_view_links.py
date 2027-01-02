"""Unit tests for links and navigation in the app's web views."""

import importlib
import pathlib
import unittest
from unittest import mock

import test_autopatch_followup as platform_stubs


def setUpModule():
    global chatgpt_navigation
    platform_stubs.setUpModule()
    chatgpt_navigation = importlib.import_module("bridgepatcher.support.chatgpt_navigation")


def tearDownModule():
    platform_stubs.tearDownModule()


class TestNavigationPolicy(unittest.TestCase):

    def setUp(self):
        self.policy = chatgpt_navigation.NavigationPolicy()

    def _go(self, url, clicked=False):
        return self.policy.allows(url, clicked)

    def test_listed_sites(self):
        for host in chatgpt_navigation.CHATGPT_HOSTS + chatgpt_navigation.LOGIN_HOSTS + chatgpt_navigation.BROWSER_CHECK_HOSTS:
            with self.subTest(host=host):
                self.assertTrue(self._go(f"https://{host}/path?x=1", clicked=True))

    def test_everything_else(self):
        self._go("https://chatgpt.com/")
        for url in ("https://example.com/", "http://chatgpt.com/", "https://chatgpt.com.example.com/",
                    "https://chatgpt.com@example.com/", "https://notchatgpt.com/", "https://[bad/",
                    "file:///Applications", "x-app://run", "data:text/html,x", ""):
            for clicked in (False, True):
                with self.subTest(url=url, clicked=clicked):
                    self.assertFalse(self._go(url, clicked))

    def test_sso_login(self):
        self._go("https://chatgpt.com/")
        self.assertFalse(self._go("https://login.example.edu/"))
        for url in ("https://auth.openai.com/authorize", "https://login.example.edu/", "https://mfa.example.com/"):
            self.assertTrue(self._go(url))
        self.assertTrue(self._go("https://mfa.example.com/other-method", clicked=True))
        self.assertFalse(self._go("https://www.google.com/", clicked=True))
        self.assertFalse(self._go("http://login.example.edu/"))
        self.assertTrue(self._go("https://auth.openai.com/callback"))
        self.assertTrue(self._go("https://chatgpt.com/"))
        self.assertFalse(self._go("https://login.example.edu/"))

    def test_2fa_login(self):
        for steps in (
            ("https://auth.openai.com/log-in/password", "https://auth.openai.com/mfa-challenge"),
            ("https://login.live.com/", "https://account.live.com/identity/confirm", "https://login.live.com/"),
            ("https://login.microsoftonline.com/", "https://login.microsoft.com/", "https://login.microsoftonline.com/"),
            ("https://appleid.apple.com/auth/authorize", "https://idmsa.apple.com/"),
            ("https://auth.openai.com/", "https://login.example.edu/", "https://api-1.duosecurity.com/", "https://login.example.edu/"),
        ):
            self.setUp()
            for url in ("https://chatgpt.com/", *steps, "https://auth.openai.com/callback", "https://chatgpt.com/"):
                with self.subTest(url=url):
                    self.assertTrue(self._go(url))

    def test_browser_check_is_not_a_login(self):
        self._go("https://www.whatismybrowser.com/")
        self.assertFalse(self._go("https://example.com/"))

    def test_login_popups(self):
        login = "https://accounts.google.com/o/oauth2"
        for opener in ("https://chatgpt.com/", "https://auth.openai.com/log-in", ""):
            with self.subTest(opener=opener):
                self.assertTrue(chatgpt_navigation.is_popup_login_url(login, opener))
        for url in ("https://www.whatismybrowser.com/", "https://example.com/", "http://accounts.google.com/", "https://[bad/"):
            with self.subTest(url=url):
                self.assertFalse(chatgpt_navigation.is_popup_login_url(url, "https://chatgpt.com/"))
        # Google's privacy and terms links are on the same host as its login
        self.assertFalse(chatgpt_navigation.is_popup_login_url(
            "https://accounts.google.com/TOS?privacy=true", "https://accounts.google.com/v3/signin/accountchooser"))

    def test_browser_check_links(self):
        for url, inside in (("https://www.whatismybrowser.com/?utm_source=chatgpt.com", True),
                            ("https://whatismybrowser.com.example.com/", False), ("http://www.whatismybrowser.com/", False),
                            ("https://example.com/", False), ("https://[bad/", False)):
            with self.subTest(url=url):
                self.assertEqual(chatgpt_navigation.is_browser_check_url(url), inside)


class TestPopupDelegate(unittest.TestCase):

    def test_no_navigation_check_in_python(self):
        # WebKit never gets its answer, which leaves every popup blank
        source = (pathlib.Path(__file__).parent.parent / "bridgepatcher/wx_gui/gui_web_popup.py").read_text(encoding="utf-8")
        self.assertNotIn("def webView_decidePolicyForNavigationAction", source)


class TestChatGPTWindow(unittest.TestCase):

    def setUp(self):
        try:
            self.gui_support = importlib.import_module("bridgepatcher.wx_gui.gui_support")
        except ImportError as error:
            self.skipTest(f"gui_support can't be imported here: {error}")
        if not isinstance(self.gui_support.ChatGPTWebView, type):
            self.skipTest("wx is stubbed without a usable wx.Frame")

    def _navigate(self, url, main_frame=True):
        window = mock.Mock(navigation_policy=chatgpt_navigation.NavigationPolicy())
        event = mock.Mock()
        event.GetURL.return_value = url
        event.IsTargetMainFrame.return_value = main_frame
        self.gui_support.ChatGPTWebView.on_navigating(window, event)
        self.assertEqual(event.Veto.called, window.open_link.called)
        return event.Veto.called

    def test_navigation(self):
        self.assertFalse(self._navigate("https://chatgpt.com/"))
        self.assertTrue(self._navigate("https://example.com/"))
        self.assertFalse(self._navigate("https://example.com/", main_frame=False))

    def test_browser_check_opens_in_the_app(self):
        for url, inside in (("https://www.whatismybrowser.com/", True), ("https://example.com/", False)):
            window = mock.Mock()
            with self.subTest(url=url), mock.patch.object(self.gui_support.wx, "CallAfter", create=True) as call_after, \
                    mock.patch.object(self.gui_support.network_handler, "open_web_link") as open_web_link:
                self.gui_support.ChatGPTWebView.open_link(window, url)
                self.assertEqual(call_after.called, inside)
                self.assertEqual(open_web_link.called, not inside)

    def test_passkeys_are_hidden(self):
        window = mock.Mock()
        with mock.patch.object(self.gui_support.wx, "html2", create=True) as html2:
            self.gui_support.ChatGPTWebView._hide_passkeys(window)
        window.browser.AddUserScript.assert_called_once_with(
            "delete window.PublicKeyCredential;", html2.WEBVIEW_INJECT_AT_DOCUMENT_START)

    def test_title_shows_the_site(self):
        for url, title in (("https://auth.openai.com/login", "ChatGPT - auth.openai.com"), ("about:blank", "ChatGPT")):
            with self.subTest(url=url):
                window = mock.Mock(base_title="ChatGPT")
                event = mock.Mock()
                event.GetURL.return_value = url
                self.gui_support.ChatGPTWebView.on_navigated(window, event)
                window.SetTitle.assert_called_once_with(title)
                window.website_limits.update.assert_called_once_with()

    def test_reload(self):
        for current, loads_again in (("https://chatgpt.com/c/1", False), ("", True), ("about:blank", True)):
            with self.subTest(current=current):
                window = mock.Mock(url="https://chatgpt.com")
                window.browser.GetCurrentURL.return_value = current
                self.gui_support.ChatGPTWebView.on_reload(window, mock.Mock())
                self.assertEqual(window.browser.Reload.called, not loads_again)
                self.assertEqual(window.browser.LoadURL.called, loads_again)

    def test_back_and_forward(self):
        for available in (True, False):
            with self.subTest(available=available):
                window = mock.Mock()
                window.browser.CanGoBack.return_value = window.browser.CanGoForward.return_value = available
                self.gui_support.ChatGPTWebView.on_back(window, mock.Mock())
                self.gui_support.ChatGPTWebView.on_forward(window, mock.Mock())
                self.assertEqual(window.browser.GoBack.called, available)
                self.assertEqual(window.browser.GoForward.called, available)


class TestReleaseNotesLinks(unittest.TestCase):

    def test_only_https_links_are_opened(self):
        try:
            network_handler = importlib.import_module("bridgepatcher.support.network_handler")
        except ImportError as error:
            self.skipTest(f"network_handler can't be imported here: {error}")
        for url, opened in (("https://example.com", True), ("http://example.com", False), ("file:///Applications", False), ("x-app://run", False), ("https://[bad/", False)):
            with self.subTest(url=url), mock.patch.object(network_handler.subprocess, "run") as run:
                network_handler.open_web_link(url, "release notes")
                self.assertEqual(run.called, opened)

    def test_every_release_notes_window_uses_the_check(self):
        for module, owner, handler in (
            ("bridgepatcher.wx_gui.gui_main_menu", "MainFrame", "_onWebviewNav"),
            ("bridgepatcher.wx_gui.gui_download", "DownloadFrame", "_on_changelog_link"),
            ("bridgepatcher.sys_patch.auto_patcher.start", "StartAutomaticPatching", "_onWebviewNav"),
        ):
            with self.subTest(module=module):
                try:
                    loaded = importlib.import_module(module)
                except ImportError as error:
                    self.skipTest(f"{module} can't be imported here: {error}")
                event = mock.Mock()
                event.GetURL.return_value = "file:///Applications"
                with mock.patch.object(loaded.network_handler, "open_web_link") as open_web_link:
                    getattr(getattr(loaded, owner), handler)(mock.Mock(), event)
                open_web_link.assert_called_once_with("file:///Applications", "release notes")


if __name__ == "__main__":
    unittest.main()
