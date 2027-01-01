"""Unit tests for "Ask ChatGPT" respecting a parent's Screen Time limits."""

import importlib
import sys
import types
import unittest
from unittest import mock

import test_autopatch_followup as platform_stubs


def setUpModule():
    platform_stubs.setUpModule()


def tearDownModule():
    platform_stubs.tearDownModule()


CATALINA = 19
VENTURA = 22
TAHOE = 25


class TestWebsiteLimits(unittest.TestCase):

    def setUp(self):
        self.controller = mock.Mock()
        framework = mock.Mock()
        framework.STWebpageController.alloc.return_value.init.return_value = self.controller
        appkit = types.SimpleNamespace(NSViewHeightSizable=16, NSViewWidthSizable=2)
        foundation = mock.Mock()
        foundation.NSURL.URLWithString_.side_effect = lambda url: url
        with mock.patch.dict(sys.modules, {"AppKit": appkit, "Foundation": foundation}):
            sys.modules.pop("bridgepatcher.support.screen_time", None)
            self.screen_time = importlib.import_module("bridgepatcher.support.screen_time")
        patcher = mock.patch.dict(sys.modules, {"ScreenTime": framework})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.web_view = mock.Mock()

    def test_covers_the_web_view(self):
        self.screen_time.WebsiteLimits(self.web_view, "https://chatgpt.com")
        self.web_view.addSubview_.assert_called_once_with(self.controller.view())
        self.controller.view().setAutoresizingMask_.assert_called_once_with(18)
        self.controller.setURL_.assert_called_once_with("https://chatgpt.com")

    def test_follows_navigation(self):
        limits = self.screen_time.WebsiteLimits(self.web_view, "https://chatgpt.com")
        self.controller.setURL_.reset_mock()
        self.web_view.URL.return_value = None
        limits.update()
        self.controller.setURL_.assert_not_called()
        self.web_view.URL.return_value = "https://www.google.com"
        limits.update()
        self.controller.setURL_.assert_called_once_with("https://www.google.com")

    def test_remove(self):
        self.screen_time.WebsiteLimits(self.web_view, "https://chatgpt.com").remove()
        self.controller.setSuppressUsageRecording_.assert_called_once_with(True)
        self.controller.view().removeFromSuperview.assert_called_once_with()


class TestOpenChatGPT(unittest.TestCase):

    def setUp(self):
        try:
            self.gui_support = importlib.import_module("bridgepatcher.wx_gui.gui_support")
        except ImportError as error:
            self.skipTest(f"gui_support can't be imported here: {error}")

    def _open(self, detected_os, loads=True):
        constants = types.SimpleNamespace(detected_os=detected_os, chatgpt_link="https://chatgpt.com")
        with mock.patch.object(self.gui_support, "ChatGPTWebView") as window, \
             mock.patch.object(self.gui_support.network_handler, "open_web_link") as browser:
            window.return_value.load.return_value = loads
            self.gui_support.open_chatgpt(None, constants, size=(500, 850))
        self.assertNotEqual(window.return_value.Show.called, browser.called)
        return window, browser.called

    def test_stays_in_the_app_with_limits(self):
        for detected_os in (VENTURA, TAHOE):
            with self.subTest(detected_os=detected_os):
                window, in_browser = self._open(detected_os)
                self.assertFalse(in_browser)
                window.return_value.load.assert_called_once_with()

    def test_browser_if_limits_cannot_be_applied(self):
        window, in_browser = self._open(VENTURA, loads=False)
        self.assertTrue(in_browser)
        window.return_value.Destroy.assert_called_once_with()

    def test_browser_before_big_sur(self):
        window, in_browser = self._open(CATALINA)
        self.assertTrue(in_browser)
        window.assert_not_called()


if __name__ == "__main__":
    unittest.main()
