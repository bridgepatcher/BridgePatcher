"""
chatgpt_navigation.py: Which websites the "Ask ChatGPT" windows may show
"""

from urllib.parse import urlsplit

# Exact hosts, so lookalikes such as chatgpt.com.example.com don't match
CHATGPT_HOSTS: tuple = ("chatgpt.com", "www.chatgpt.com")

LOGIN_HOSTS: tuple = (
    "auth.openai.com",
    "auth0.openai.com",
    "accounts.google.com",
    "appleid.apple.com",
    "login.live.com",
    "login.microsoftonline.com",
)

# To check which browser websites see, from a link in one of ChatGPT's answers
BROWSER_CHECK_HOSTS: tuple = ("whatismybrowser.com", "www.whatismybrowser.com")

# Logins that report back to the page that opened them, so they need the popup WebKit creates
POPUP_LOGIN_HOSTS: tuple = ("accounts.google.com",)


def _https_host(url: str) -> str:
    """
    Host of an https address, or an empty string for everything else
    """
    try:
        parts = urlsplit(url)
        return (parts.hostname or "") if parts.scheme == "https" else ""
    except ValueError:
        return ""


def is_popup_url(url: str, opener: str) -> bool:
    """
    Whether a new window has to stay inside the app

    opener: Address of the page that opens it. New windows of a login page are its help,
    privacy and terms links, which can be on the same host as the login itself.
    """
    if _https_host(opener) in POPUP_LOGIN_HOSTS:
        return False
    return _https_host(url) in POPUP_LOGIN_HOSTS + BROWSER_CHECK_HOSTS


def is_popup_login_url(url: str) -> bool:
    """
    Whether a new window is a login, which may go to any website
    """
    return _https_host(url) in POPUP_LOGIN_HOSTS


class NavigationPolicy:
    """
    Decides where one web view may go, needs to see every navigation of its main frame

    Companies and schools use their own address for single sign-on (SSO), so those can't
    be listed. Instead, a login page may redirect to any https website until the login
    is back at ChatGPT. Links clicked during a login can't leave the website they're on.
    """

    def __init__(self) -> None:
        self._signing_in = False
        self._host = ""

    def allows(self, url: str, clicked: bool) -> bool:
        """
        clicked: Whether the user clicked a link, instead of the page redirecting
        """
        if url == "about:blank" or url.startswith("blob:https://chatgpt.com/"):
            return True

        host = _https_host(url)
        if not host:
            return False
        if host in LOGIN_HOSTS:
            self._signing_in = True
        elif host in CHATGPT_HOSTS + BROWSER_CHECK_HOSTS:
            self._signing_in = False
        elif not self._signing_in or (clicked and host != self._host):
            return False

        self._host = host
        return True
