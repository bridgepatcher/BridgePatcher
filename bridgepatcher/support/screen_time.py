"""
screen_time.py: Website limits set with Screen Time, for web views inside the app
"""

from AppKit import NSViewHeightSizable, NSViewWidthSizable
from Foundation import NSURL


class WebsiteLimits:
    """
    Apply Screen Time's website limits to a WKWebView, like Safari does

    Puts Apple's Screen Time view on top of the page. macOS covers the page with it while
    the website is blocked and counts the time spent on it, which daily limits need.

    Needs macOS 11. WebKit has its own version of this since macOS 26, but only uses it while
    macOS enforces child restrictions, so it isn't relied on here.
    """

    def __init__(self, web_view, url: str) -> None:
        """
        url: First page that will be loaded, so it's already blocked before it appears
        """
        from ScreenTime import STWebpageController

        self._web_view = web_view
        self._controller = STWebpageController.alloc().init()

        view = self._controller.view()
        view.setFrame_(web_view.bounds())
        view.setAutoresizingMask_(NSViewWidthSizable | NSViewHeightSizable)
        web_view.addSubview_(view)

        self._controller.setURL_(NSURL.URLWithString_(url))

    def update(self) -> None:
        """
        Call after every navigation, limits depend on the address
        """
        url = self._web_view.URL()
        if url is not None:
            self._controller.setURL_(url)

    def remove(self) -> None:
        """
        Call when the web view closes, stops counting the time
        """
        self._controller.setSuppressUsageRecording_(True)
        self._controller.setURL_(None)
        self._controller.view().removeFromSuperview()
