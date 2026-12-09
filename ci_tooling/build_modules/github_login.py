"""
github_login.py: Build-Project.command only builds with a working GitHub login

Every build has to show a GitHub token that GitHub accepts right now:

    GitHub Actions   the workflow's GITHUB_TOKEN (build-release.yml and update-python.yml pass it)
    local build      GITHUB_TOKEN or GH_TOKEN, else the GitHub CLI's login ('gh auth token'),
                     else a token typed in when asked (not stored anywhere)

The token is checked online, so a build fails when it is offline, when the token is invalid
or expired, or when GitHub has suspended the account. There is no switch to skip the check:
an Actions run is recognised by its token being a valid GitHub Actions token, not by an
environment variable that anyone could set.

This raises the effort for someone who wants to build and spread a modified BridgePatcher
without GitHub seeing it. It cannot stop someone who deletes this check from their own copy,
which is why the in-app updater relies on the build attestation instead.

Exit code 4 means the login check failed.
"""

import getpass
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

import rich

from .release_guard import ReleaseGuard

API_ROOT = "https://api.github.com"
EXIT_NO_LOGIN = 4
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


    def _prompt_token(self) -> "str | None":
        if self.interactive is False:
            return None
        rich.print("[yellow]Building BridgePatcher needs a GitHub login.[/yellow]")
        rich.print(f"[yellow]Create a token at {TOKEN_SETTINGS_URL} (it needs no permissions),[/yellow]")
        rich.print("[yellow]or sign in with the GitHub CLI ('gh auth login') and run the build again.[/yellow]")
        try:
            token = getpass.getpass("GitHub token (not shown, not saved): ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        return token or None


    def _check_token(self, token: str) -> "str | None":
        """
        Name of the account or Actions repository the token belongs to, or None if GitHub refuses it
        """
        status, body = self._get("/user", token)
        if status == 200 and body.get("login"):
            return body["login"]

        # The GITHUB_TOKEN of an Actions run is an app installation token: /user refuses it,
        # but it can list the repositories of its installation. It expires when the job ends.
        if os.environ.get("GITHUB_ACTIONS") == "true":
            status, body = self._get("/installation/repositories", token)
            if status == 200 and body.get("repositories"):
                return f"GitHub Actions ({body['repositories'][0].get('full_name', 'unknown repository')})"

        message = body.get("message", "")
        rich.print(f"[red]GitHub refused the token (HTTP {status}{': ' + message if message else ''}).[/red]")
        return None


    def check(self) -> str:
        """
        Exit unless a token GitHub accepts is available. Returns the account name.
        """
        sources = [
            ("GITHUB_TOKEN", lambda: os.environ.get("GITHUB_TOKEN")),
            ("GH_TOKEN",     lambda: os.environ.get("GH_TOKEN")),
            ("GitHub CLI",   self._gh_cli_token),
            ("prompt",       self._prompt_token),
        ]
        tried = False
        for source, read in sources:
            token = (read() or "").strip()
            if not token:
                continue
            tried = True
            try:
                account = self._check_token(token)
            except urllib.error.URLError as error:
                rich.print(f"[red]Error: GitHub could not be reached to check the login ({error.reason}).[/red]")
                rich.print("[yellow]      Building BridgePatcher needs an internet connection and a GitHub login.[/yellow]")
                sys.exit(EXIT_NO_LOGIN)
            if account is not None:
                rich.print(f"[green]Signed in to GitHub as {account} ({source})[/green]")
                return account
            rich.print(f"[yellow]The token from {source} was not accepted.[/yellow]")

        if tried is False:
            rich.print("[red]Error: building BridgePatcher needs a GitHub login, and none was found.[/red]")
        else:
            rich.print("[red]Error: none of the GitHub logins found was accepted.[/red]")
        rich.print("[yellow]      Sign in with 'gh auth login', or set GITHUB_TOKEN to a token from[/yellow]")
        rich.print(f"[yellow]      {TOKEN_SETTINGS_URL} (no permissions needed), then build again.[/yellow]")
        sys.exit(EXIT_NO_LOGIN)
