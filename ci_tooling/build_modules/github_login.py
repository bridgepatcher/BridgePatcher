"""
github_login.py: Build-Project.command only builds with a working GitHub login

Every build has to show a GitHub token that GitHub accepts right now:

    GitHub Actions   the workflow's GITHUB_TOKEN (build-release.yml and update-python.yml pass it)
    local build      GITHUB_TOKEN or GH_TOKEN, else the GitHub CLI's login ('gh auth token').
                     Without one, the build asks whether to sign in to GitHub (in the browser,
                     through the GitHub CLI if installed, otherwise by pasting a token, which
                     is not stored anywhere) or to abort. Without a terminal to ask in, it stops.

The token is checked online, so a build fails when it is offline, when the token is invalid
or expired, or when GitHub has suspended the account. There is no switch to skip the check:
an Actions run is recognised by its token being a valid GitHub Actions token, not by an
environment variable that anyone could set.

After signing in, the account is checked against the typosquatting tracker issue that the
watches keep (label lookalike-tracker): an account that owns a repository listed there as an
active typosquat (typosquat watch) or impersonation (impersonation watch) of BridgePatcher can't
build. For typosquats this is the rule the typosquat PR gate uses for pull requests
(.github/scripts/typosquat_pr_gate.py, active_squats()). It can build again once the next watch
run has marked the repository as renamed, handled or taken down, or a maintainer has dismissed
the entry with "/dismiss owner/repo <reason>" on the tracker issue (counted from that watch run on).

This raises the effort for someone who wants to build and spread a modified BridgePatcher
without GitHub seeing it. It cannot stop someone who deletes this check from their own copy,
which is why the in-app updater relies on the build attestation instead.

Exit code 4 means the login check failed, exit code 5 that the account owns a listed typosquat or impersonation.
"""

import base64
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

import rich

from .release_guard import DEFAULT_REPO, ReleaseGuard

API_ROOT = "https://api.github.com"
EXIT_NO_LOGIN = 4
EXIT_TYPOSQUATTER = 5

# The typosquatting tracker issue, as .github/scripts/bridgepatcher_tracker.py writes it
TRACKER_LABEL = "lookalike-tracker"
TRACKER_MARKER = "<!-- bridgepatcher-tracker -->"
TRACKER_STATE_RE = re.compile(r"<!-- tracker-state:([A-Za-z0-9+/=]*) -->")
# Watches whose active findings block their owner from building: source -> what it is called
BLOCKING_SOURCES = {"typosquat": "typosquat", "impersonation": "impersonation"}
TOKEN_SETTINGS_URL = "https://github.com/settings/personal-access-tokens/new"


class GitHubLogin:

    def __init__(self, interactive: "bool | None" = None) -> None:
        self.interactive = sys.stdin.isatty() if interactive is None else interactive
        self.user_agent = (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
            f"Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0/BridgePatcher/{ReleaseGuard()._read_local_version()}"
        )


    def _get(self, path: str, token: str) -> "tuple[int, dict]":
        """
        GET an API path with the token. Returns (HTTP status, JSON body); raises URLError when offline.
        """
        request = urllib.request.Request(
            API_ROOT + path,
            headers={
                "Accept":               "application/vnd.github+json",
                "Authorization":        f"Bearer {token}",
                "User-Agent":           self.user_agent,
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            try:
                body = json.load(error)
            except (ValueError, OSError):
                body = {}
            return error.code, body


    def _gh_cli_token(self) -> "str | None":
        gh = shutil.which("gh")
        if gh is None:
            return None
        result = subprocess.run([gh, "auth", "token"], capture_output=True, text=True, timeout=30, check=False)
        token = result.stdout.strip()
        return token if result.returncode == 0 and token else None


    def _ask_sign_in_or_abort(self, rejected: bool) -> bool:
        """
        True when the user chose to sign in, False when they chose to abort
        """
        if rejected:
            rich.print("[yellow]GitHub did not accept the login that was found.[/yellow]")
        else:
            rich.print("[yellow]You are not signed in to GitHub.[/yellow]")
        rich.print("Building BridgePatcher needs a GitHub login. What would you like to do?")
        rich.print("  [bold]1[/bold]  Sign in to GitHub (opens github.com in your browser)")
        rich.print("  [bold]2[/bold]  Abort the build")
        while True:
            try:
                choice = input("Choose 1 or 2: ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return False
            if choice == "1":
                return True
            if choice == "2":
                return False
            rich.print("[yellow]Please type 1 or 2.[/yellow]")


    def _sign_in_with_gh(self, gh: str) -> "str | None":
        """
        Sign in through the GitHub CLI's browser login, then read its token
        """
        rich.print("[cyan]Signing in with the GitHub CLI. Follow the steps it shows.[/cyan]")
        result = subprocess.run(
            [gh, "auth", "login", "--hostname", "github.com", "--web", "--git-protocol", "https"],
            check=False,
        )
        if result.returncode != 0:
            rich.print("[yellow]The GitHub CLI sign-in did not finish.[/yellow]")
            return None
        return self._gh_cli_token()


    def _sign_in_with_token(self) -> "str | None":
        """
        Open GitHub's token page in the browser and let the user paste the new token
        """
        rich.print("[cyan]Opening GitHub in your browser. Sign in there if asked, then create a token:[/cyan]")
        rich.print("  - Give it any name. It needs no permissions and no repository access.")
        rich.print("  - Click 'Generate token', copy it and paste it here.")
        rich.print(f"  If the browser doesn't open, go to {TOKEN_SETTINGS_URL}")
        if sys.platform == "darwin":
            subprocess.run(["/usr/bin/open", TOKEN_SETTINGS_URL], check=False)
        try:
            token = getpass.getpass("Paste the token (not shown, not saved), or press Enter to go back: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        return token or None


    def _sign_in(self) -> "str | None":
        gh = shutil.which("gh")
        if gh is not None:
            return self._sign_in_with_gh(gh)
        return self._sign_in_with_token()


    def _check_token(self, token: str) -> "tuple[str, str | None] | None":
        """
        (shown name, user login) of the account the token belongs to, None if GitHub refuses it.
        An Actions token has no user: (repository name, None).
        """
        status, body = self._get("/user", token)
        if status == 200 and body.get("login"):
            return body["login"], body["login"]

        # The GITHUB_TOKEN of an Actions run is an app installation token: /user refuses it,
        # but it can list the repositories of its installation. It expires when the job ends.
        if os.environ.get("GITHUB_ACTIONS") == "true":
            status, body = self._get("/installation/repositories", token)
            if status == 200 and body.get("repositories"):
                return f"GitHub Actions ({body['repositories'][0].get('full_name', 'unknown repository')})", None

        message = body.get("message", "")
        rich.print(f"[red]GitHub refused the token (HTTP {status}{': ' + message if message else ''}).[/red]")
        return None


    def _offline(self, error: urllib.error.URLError) -> None:
        rich.print(f"[red]Error: GitHub could not be reached to check the login ({error.reason}).[/red]")
        rich.print("[yellow]      Building BridgePatcher needs an internet connection and a GitHub login.[/yellow]")
        sys.exit(EXIT_NO_LOGIN)


    def _active_squats(self, token: str) -> "dict | None":
        """
        Owner login (lowercase) -> "repository (typosquat|impersonation)" for each of their repositories
        listed as active by a watch in BLOCKING_SOURCES, or None when the tracker is closed (paused by a
        maintainer, or closed because it lists nothing). For typosquats the same rule as active_squats()
        in .github/scripts/typosquat_pr_gate.py.
        """
        status, issues = self._get(f"/repos/{DEFAULT_REPO}/issues?labels={TRACKER_LABEL}&state=all&per_page=100", token)
        if status != 200 or not isinstance(issues, list):
            rich.print(f"[red]Error: the typosquatting tracker of {DEFAULT_REPO} could not be read (HTTP {status}).[/red]")
            rich.print("[yellow]      Try the build again later.[/yellow]")
            sys.exit(EXIT_NO_LOGIN)
        issue = next((i for i in issues if TRACKER_MARKER in (i.get("body") or "") and "pull_request" not in i), None)
        if issue is None or issue.get("state") == "closed":
            return None
        match = TRACKER_STATE_RE.search(issue.get("body") or "")
        state = json.loads(base64.b64decode(match.group(1))) if match else {}
        squats = {}
        for key, entry in (state.get("repos") or {}).items():
            kind = BLOCKING_SOURCES.get(entry.get("source"))
            if kind is None or str(entry.get("status", "")).startswith(("🔴", "✅")):
                continue  # other watches' findings, or renamed / handled / taken down
            squats.setdefault(key.split("/")[0].lower(), []).append(f"{entry.get('name') or key} ({kind})")
        return {owner: sorted(repos) for owner, repos in squats.items()}


    def _check_not_typosquatter(self, login: str, token: str) -> None:
        """
        Exit when the signed-in account owns a repository listed as an active typosquat or impersonation
        """
        try:
            squats = self._active_squats(token)
        except urllib.error.URLError as error:
            self._offline(error)
        if squats is None:
            rich.print("[yellow]The typosquatting tracker is closed right now, so the account was not checked against it.[/yellow]")
            return
        repos = squats.get(login.lower())
        if not repos:
            return
        tracker = f"https://github.com/{DEFAULT_REPO}/issues?q=label%3A{TRACKER_LABEL}"
        rich.print(f"[red]Error: the GitHub account {login} owns a repository listed as a typosquat or impersonation of BridgePatcher:[/red]")
        for repo in repos:
            rich.print(f"[red]        {repo}[/red]")
        rich.print("[yellow]      Accounts that own a listed typosquat or impersonation can't build BridgePatcher. Rename the[/yellow]")
        rich.print("[yellow]      repository and change its description so it no longer presents itself as BridgePatcher (or delete[/yellow]")
        rich.print("[yellow]      it), then build again after the next watch run (once a day) has marked it as renamed or handled.[/yellow]")
        rich.print("[yellow]      If this is a mistake, reply on the tracker issue:[/yellow]")
        rich.print(f"[yellow]      {tracker}[/yellow]")
        sys.exit(EXIT_TYPOSQUATTER)


    def _try(self, source: str, token: str) -> "str | None":
        try:
            account = self._check_token(token)
        except urllib.error.URLError as error:
            self._offline(error)
        if account is None:
            rich.print(f"[yellow]The token from {source} was not accepted.[/yellow]")
            return None
        shown, login = account
        rich.print(f"[green]Signed in to GitHub as {shown} ({source})[/green]")
        if login is not None:
            self._check_not_typosquatter(login, token)
        return shown


    def check(self) -> str:
        """
        Exit unless a token GitHub accepts is available. Returns the account name.

        When none is found, the user can sign in to GitHub or abort; without a terminal to
        ask in (for example on a CI runner), the build stops.
        """
        sources = [
            ("GITHUB_TOKEN", lambda: os.environ.get("GITHUB_TOKEN")),
            ("GH_TOKEN",     lambda: os.environ.get("GH_TOKEN")),
            ("GitHub CLI",   self._gh_cli_token),
        ]
        rejected = False
        for source, read in sources:
            token = (read() or "").strip()
            if not token:
                continue
            account = self._try(source, token)
            if account is not None:
                return account
            rejected = True

        while self.interactive and self._ask_sign_in_or_abort(rejected):
            token = self._sign_in()
            if not token:
                continue
            account = self._try("sign-in", token)
            if account is not None:
                return account
            rejected = True

        if self.interactive:
            rich.print("[red]Build aborted: no GitHub login.[/red]")
        else:
            rich.print("[red]Error: building BridgePatcher needs a GitHub login, and none was accepted.[/red]")
            rich.print("[yellow]      Sign in with 'gh auth login', or set GITHUB_TOKEN to a token from[/yellow]")
            rich.print(f"[yellow]      {TOKEN_SETTINGS_URL} (no permissions needed), then build again.[/yellow]")
        sys.exit(EXIT_NO_LOGIN)
