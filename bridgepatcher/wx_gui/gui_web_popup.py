"""
gui_web_popup.py: Sign-in popups for wx.html2.WebView

wxWidgets 3.2 refuses every window a page opens and only reports its URL. That is
enough for links, but not for "Sign in with Google": the login has to report back to
the page that opened it, which only works if WebKit creates the popup itself.
"""

import objc
import logging

from typing import Callable
from urllib.parse import urlsplit

from AppKit import (
    NSApp,
    NSBackingStoreBuffered,
    NSEventModifierFlagCommand,
    NSWindow,
    NSWindowStyleMaskClosable,
    NSWindowStyleMaskResizable,
    NSWindowStyleMaskTitled
)
from Foundation import NSMakeRect, NSObject
from WebKit import (
    WKNavigationActionPolicyAllow,
    WKNavigationActionPolicyCancel,
    WKNavigationTypeLinkActivated,
    WKWebView
)

from ..support import chatgpt_navigation, screen_time


POPUP_SIZE: tuple = (500, 650)

# BridgePatcher has no Edit menu, so these shortcuts need to be handled by the view
EDIT_SHORTCUTS: dict = {
    "a": "selectAll:",
    "c": "copy:",
    "v": "paste:",
    "x": "cut:",
}


class BridgePatcherPopupWebView(WKWebView):

    def performKeyEquivalent_(self, event) -> bool:
        if event.modifierFlags() & NSEventModifierFlagCommand:
            action = EDIT_SHORTCUTS.get(event.charactersIgnoringModifiers())
            if action and NSApp().sendAction_to_from_(action, None, self):
                return True
        return objc.super(BridgePatcherPopupWebView, self).performKeyEquivalent_(event)


class BridgePatcherPopupDelegate(NSObject, protocols=[objc.protocolNamed("WKUIDelegate"), objc.protocolNamed("WKNavigationDelegate"), objc.protocolNamed("NSWindowDelegate")]):
    """
    Opens sign-in and browser check popups in a window of the app, and every other popup
    with open_link.

    Everything else (file uploads, JavaScript dialogs) is passed on to the delegate
    wxWidgets installed.
    """

    # macOS can ask respondsToSelector_ before setup() ran
    wx_delegate = None

    @objc.python_method
    def setup(self, wx_delegate, open_link: Callable[[str], None]) -> None:
        self.wx_delegate = wx_delegate
        self.open_link = open_link
        self.windows = []
        self.website_limits = {}
        self.navigation_policies = {}

    @objc.python_method
    def close_windows(self) -> None:
        for window in list(self.windows):
            window.close()

    def respondsToSelector_(self, selector) -> bool:
        if objc.super(BridgePatcherPopupDelegate, self).respondsToSelector_(selector):
            return True
        return self.wx_delegate is not None and self.wx_delegate.respondsToSelector_(selector)

    def forwardingTargetForSelector_(self, selector):
        return self.wx_delegate

    def webView_createWebViewWithConfiguration_forNavigationAction_windowFeatures_(self, web_view, configuration, action, features):
        address = action.request().URL()
        url = str(address.absoluteString()) if address else ""
        page = web_view.URL()
        opener = str(page.absoluteString()) if page else ""
        if not chatgpt_navigation.is_popup_url(url, opener):
            self.open_link(url)
            return None

        logging.info(f"- Opening window for {urlsplit(url).hostname}")
        frame = NSMakeRect(0, 0, *POPUP_SIZE)
        # WebKit only accepts a view made with the configuration it passed in
        popup = BridgePatcherPopupWebView.alloc().initWithFrame_configuration_(frame, configuration)
        popup.setCustomUserAgent_(web_view.customUserAgent())
        popup.setUIDelegate_(self)
        popup.setNavigationDelegate_(self)
        # Other websites can be reached from the login page
        try:
            self.website_limits[popup] = screen_time.WebsiteLimits(popup, url)
        except Exception:
            logging.exception("Failed to apply Screen Time's website limits, not opening the window")
            return None
        if not chatgpt_navigation.is_popup_login_url(url):
            self.navigation_policies[popup] = chatgpt_navigation.NavigationPolicy()

        window = NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
            frame,
            NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable,
            NSBackingStoreBuffered,
            False
        )
        # Python owns the window, AppKit must not release it a second time
        window.setReleasedWhenClosed_(False)
        window.setDelegate_(self)
        window.setTitle_(urlsplit(url).hostname)
        window.setContentView_(popup)
        window.center()
        window.makeKeyAndOrderFront_(None)
        self.windows.append(window)
        return popup

    def webView_decidePolicyForNavigationAction_decisionHandler_(self, web_view, action, decision_handler) -> None:
        # WebKit raises an exception if the handler isn't called
        policy = WKNavigationActionPolicyCancel
        try:
            if self.allows_navigation(web_view, action):
                policy = WKNavigationActionPolicyAllow
        except Exception:
            logging.exception("Failed to check a website, not opening it")
        decision_handler(policy)

    @objc.python_method
    def allows_navigation(self, web_view, action) -> bool:
        """
        Open other websites in the default browser, like the "Ask ChatGPT" window

        Login windows have no policy and aren't restricted.
        """
        if web_view not in self.navigation_policies:
            return True
        # No frame: a new window, which is checked when it's created
        frame = action.targetFrame()
        if frame is None or not frame.isMainFrame():
            return True
        address = action.request().URL()
        url = str(address.absoluteString()) if address else ""
        clicked = action.navigationType() == WKNavigationTypeLinkActivated
        if self.navigation_policies[web_view].allows(url, clicked):
            return True
        self.open_link(url)
        return False

    def webView_didCommitNavigation_(self, web_view, navigation) -> None:
        if web_view in self.website_limits:
            self.website_limits[web_view].update()
        # There is no address bar, so show which site is asking for the password
        address = web_view.URL()
        if web_view.window() and address and address.host():
            web_view.window().setTitle_(address.host())

    def webViewDidClose_(self, web_view) -> None:
        if web_view.window() in self.windows:
            web_view.window().close()

    def windowWillClose_(self, notification) -> None:
        window = notification.object()
        if window in self.windows:
            self.windows.remove(window)
            self.navigation_policies.pop(window.contentView(), None)
            limits = self.website_limits.pop(window.contentView(), None)
            if limits:
                limits.remove()


def native_web_view(web_view):
    """
    WKWebView of a wx.html2.WebView
    """
    return objc.objc_object(c_void_p=int(web_view.GetNativeBackend()))


def install(web_view, open_link: Callable[[str], None]) -> BridgePatcherPopupDelegate:
    """
    Handle the popups of a wx.html2.WebView

    WebKit doesn't keep its delegate alive, so the caller has to hold on to the result.
    """
    native_view = native_web_view(web_view)
    delegate = BridgePatcherPopupDelegate.alloc().init()
    delegate.setup(native_view.UIDelegate(), open_link)
    native_view.setUIDelegate_(delegate)
    return delegate
