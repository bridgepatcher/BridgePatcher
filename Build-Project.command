#!/bin/sh
''':'
# sh part: runs when this file is started directly (./Build-Project.command, double-click,
# or its full path from any folder). Python reads these lines as one string and skips them.
#
# The old "#!./.bridgepatcher-venv/bin/python" shebang was resolved against the folder the
# command was started FROM, not this script's folder, so starting it by its full path from
# the home folder failed with "bad interpreter: ./.bridgepatcher-venv/bin/python".
script_dir=$(cd "$(dirname "$0")" && pwd -P) || exit 1
venv_python="$script_dir/.bridgepatcher-venv/bin/python"

venv_runs() {
    [ -x "$venv_python" ] && "$venv_python" -c "" >/dev/null 2>&1
}

# .bridgepatcher-venv/bin/python3.13 links to python.org's framework build in
# /Library/Frameworks/Python.framework/Versions/3.13. On a Mac without it, the version pinned
# in .python-version is downloaded from python.org and installed, then the build goes on.
# The installer only runs when it is signed with the Python Software Foundation's Developer ID
# and Gatekeeper accepts it as notarized.
install_python_org() {
    version=$(tr -d '[:space:]' < "$script_dir/.python-version" 2>/dev/null)
    case "$version" in
        3.13.[0-9]*) ;;
        *) echo "Error: .python-version does not name a Python 3.13 release: '$version'" >&2; return 1 ;;
    esac
    pkg_name="python-$version-macos11.pkg"
    pkg_url="https://www.python.org/ftp/python/$version/$pkg_name"
    work_dir=$(mktemp -d) || return 1
    pkg="$work_dir/$pkg_name"

    echo "Python $version from python.org is not installed, the build environment needs it."
    echo "Downloading $pkg_url"
    if ! /usr/bin/curl --fail --location --proto =https --tlsv1.2 --progress-bar -o "$pkg" "$pkg_url"; then
        echo "Error: the download failed." >&2
        rm -rf "$work_dir"; return 1
    fi

    signature=$(/usr/sbin/pkgutil --check-signature "$pkg" 2>&1)
    case "$signature" in
        *"signed by a developer certificate issued by Apple"*"Developer ID Installer: Python Software Foundation (BMM5U3QVKW)"*) ;;
        *)
            echo "Error: $pkg_name is not signed by the Python Software Foundation, it was not installed:" >&2
            echo "$signature" >&2
            rm -rf "$work_dir"; return 1 ;;
    esac
    if ! /usr/sbin/spctl --assess --type install "$pkg" >/dev/null 2>&1; then
        echo "Error: Gatekeeper rejected $pkg_name, it was not installed." >&2
        rm -rf "$work_dir"; return 1
    fi

    echo "Installing Python $version (macOS asks for your administrator password)..."
    if [ "$(id -u)" = "0" ]; then
        /usr/sbin/installer -pkg "$pkg" -target /
    else
        /usr/bin/sudo /usr/sbin/installer -pkg "$pkg" -target /
    fi
    status=$?
    rm -rf "$work_dir"
    if [ "$status" != "0" ]; then
        echo "Error: installing Python $version failed." >&2
        return 1
    fi
}

if ! venv_runs && [ "$(uname -s)" = "Darwin" ]; then
    install_python_org || exit 1
fi
if venv_runs; then
    exec "$venv_python" "$script_dir/$(basename "$0")" "$@"
fi
echo "Error: the build environment in .bridgepatcher-venv cannot start." >&2
echo "       Its python3.13 links to /Library/Frameworks/Python.framework/Versions/3.13," >&2
echo "       which only exists after installing Python 3.13 from https://www.python.org/downloads/macos/" >&2
echo "       (the universal2 installer). Install it, then run this command again." >&2
exit 1
'''
"""
Build-Project.command: Generates BridgePatcher.app and BridgePatcher.pkg
"""

import os
import re
import sys
import time
import shlex
import shutil
import argparse
import traceback
import subprocess
import threading
import importlib.metadata


# The build dependencies (requirements.txt) come with the committed .bridgepatcher-venv. Both
# checks below run before the first of them is imported ('import rich'), with the standard
# library only, so a Python without them gets them installed instead of failing.
BUILD_DIR = os.path.dirname(os.path.realpath(__file__))
BUILD_VENV_PYTHON = os.path.join(BUILD_DIR, ".bridgepatcher-venv", "bin", "python")
REQUIREMENTS_FILE = os.path.join(BUILD_DIR, "requirements.txt")


def _clear_venv_quarantine() -> None:
    """
    Remove com.apple.quarantine from .bridgepatcher-venv, and from nothing else.

    A source ZIP downloaded with a browser is quarantined, and so is every file unpacked from
    it, including the libraries in the committed venv. They aren't notarized, so macOS refuses
    to load them ("library load disallowed by system policy") and the build stops at its first
    PyObjC import. A git clone isn't quarantined. Gatekeeper itself stays on.
    """
    venv = os.path.join(BUILD_DIR, ".bridgepatcher-venv")
    if sys.platform != "darwin" or not os.path.isdir(venv):
        return
    # -s: bin/python3.13 links to the Python in /Library/Frameworks, which must stay untouched
    result = subprocess.run(
        ["/usr/bin/xattr", "-d", "-r", "-s", "com.apple.quarantine", venv],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        print("Warning: could not remove the download quarantine from .bridgepatcher-venv.", file=sys.stderr)
        print("         If the build stops with 'library load disallowed by system policy', use a git clone instead.", file=sys.stderr)
        print(result.stderr.strip()[-500:], file=sys.stderr)


def _use_build_venv() -> None:
    """
    Started with another Python (e.g. 'python3 Build-Project.command', as the build guide
    says), restart in .bridgepatcher-venv when it works: the venv the start script and the
    release workflow use, with every build dependency already in it.
    """
    if sys.prefix != sys.base_prefix or not os.access(BUILD_VENV_PYTHON, os.X_OK):
        return
    if subprocess.run([BUILD_VENV_PYTHON, "-c", ""], capture_output=True, check=False).returncode != 0:
        return
    print("Restarting in the build environment (.bridgepatcher-venv)", flush=True)
    os.execv(BUILD_VENV_PYTHON, [BUILD_VENV_PYTHON, os.path.realpath(__file__), *sys.argv[1:]])


def _missing_requirements() -> list:
    """
    'name==version' of every requirement that isn't installed in exactly that version
    """
    missing = []
    with open(REQUIREMENTS_FILE, encoding="utf-8") as file:
        for line in file:
            requirement = line.split("#", 1)[0].split()
            if not requirement or requirement[0].startswith("-"):
                continue
            name, _, version = requirement[0].partition("==")
            try:
                installed = importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:
                installed = None
            if installed is None or (version and installed != version):
                missing.append(requirement[0])
    return missing


def _install_requirements() -> None:
    """
    Install requirements.txt into the running Python when anything in it is missing.

    Done by ci_tooling/build_modules/universal2.py, which installs them with pip and then
    replaces single architecture packages (e.g. wxPython) with universal2 ones, so
    .bridgepatcher-venv stays usable on Intel and Apple Silicon Macs.
    """
    missing = _missing_requirements()
    if not missing:
        return
    print(f"Build dependencies missing from {sys.prefix}: {', '.join(missing)}", flush=True)
    print("Installing them from requirements.txt...", flush=True)
    result = subprocess.run(
        [sys.executable, "-m", "ci_tooling.build_modules.universal2", "--requirements", REQUIREMENTS_FILE],
        cwd=BUILD_DIR, check=False,
    )
    still_missing = _missing_requirements()
    if result.returncode != 0 or still_missing:
        print(f"Error: installing the build dependencies failed{': ' + ', '.join(still_missing) if still_missing else ''}.", file=sys.stderr)
        print(f"       Run '{sys.executable} -m ci_tooling.build_modules.universal2 --requirements requirements.txt'", file=sys.stderr)
        print("       in this folder to see why, then build again.", file=sys.stderr)
        sys.exit(3)
    # Modules imported later in this process must see the new packages
    importlib.invalidate_caches()


if __name__ == "__main__":
    # Also for --help: the imports below load libraries from the venv either way
    _clear_venv_quarantine()

if __name__ == "__main__" and not any(arg in ("-h", "--help") for arg in sys.argv[1:]):
    _use_build_venv()
    _install_requirements()


from pathlib import Path

import rich
from rich.live import Live
from rich.spinner import Spinner

# Fix: Force the execution directory immediately before importing local modules.
# This guarantees that 'ci_tooling' looks for assets in the right relative path.
SCRIPT_DIR = Path(__file__).resolve().parent
os.chdir(SCRIPT_DIR)


# OpenSSL 3 comes from MacPorts only. Homebrew is not used: it now only supports macOS
# on Apple Silicon, so it is unavailable on the Intel/T2 Macs this project is built on.
#
# MacPorts' openssl3 port keeps headers, libs and pkgconfig files together under
# libexec/openssl3 and symlinks the dylibs into /opt/local/lib.
MACPORTS_OPENSSL3_PREFIXES = [
    Path("/opt/local/libexec/openssl3"),
    Path("/opt/local"),
]
MACPORTS_PORT = "/opt/local/bin/port"


def _openssl3_prefix_is_valid(prefix: Path) -> bool:
    return (prefix / "lib" / "libssl.3.dylib").exists() and (prefix / "lib" / "libcrypto.3.dylib").exists()


def _find_port() -> "str | None":
    if Path(MACPORTS_PORT).exists():
        return MACPORTS_PORT
    return shutil.which("port")


def _print_failed_install(command: str, result: subprocess.CompletedProcess) -> None:
    rich.print(f"[red]Error: '{command}' failed with exit code {result.returncode}[/red]")
    print(result.stdout)
    print(result.stderr)


def _first_valid_prefix(prefixes: list) -> "Path | None":
    for prefix in prefixes:
        if _openssl3_prefix_is_valid(prefix):
            return prefix
    return None


def _run_as_root(install: list, label: str) -> subprocess.CompletedProcess:
    """
    Run an install command as root. 'label' is what the admin password dialog says is being installed.

    The order is: already root -> run directly; cached sudo credentials -> 'sudo -n'; otherwise
    ask for the admin password through a macOS authentication dialog. An interactive sudo password
    prompt is avoided on purpose: the rich Live spinner in the main thread would draw over it.
    Every argument is quoted for the dialog's shell, so arguments may contain spaces, but none
    may contain a double quote or backslash (they would end the AppleScript string).
    """
    if any(('"' in arg or "\\" in arg) for arg in install + [label]):
        raise ValueError("refusing to run a command with a double quote or backslash through osascript")

    if os.geteuid() == 0:
        result = subprocess.run(install, capture_output=True, text=True)
    else:
        result = subprocess.run(["/usr/bin/sudo", "-n", *install], capture_output=True, text=True)
        if result.returncode != 0 and "password" in (result.stderr or "").lower():
            shell_command = " ".join(shlex.quote(arg) for arg in install)
            result = subprocess.run(
                ["/usr/bin/osascript", "-e",
                 f'do shell script "{shell_command}" with prompt "BridgePatcher needs to install {label}." with administrator privileges'],
                capture_output=True, text=True,
            )
    return result


def _install_openssl3_macports() -> Path:
    """
    Install MacPorts' openssl3 port
    """
    port = _find_port()
    if port is None:
        rich.print("[red]Error: OpenSSL 3 not found and MacPorts is not installed.[/red]")
        rich.print("[yellow]      Install MacPorts (https://www.macports.org/install.php), then run 'sudo port install openssl3'.[/yellow]")
        sys.exit(3)

    rich.print("[yellow]OpenSSL 3 not found, installing openssl3 via MacPorts...[/yellow]")
    result = _run_as_root([port, "-N", "install", "openssl3"], "OpenSSL 3 via MacPorts")
    if result.returncode != 0:
        _print_failed_install("port install openssl3", result)
        rich.print("[yellow]      Run 'sudo port install openssl3' manually, then build again.[/yellow]")
        sys.exit(3)

    prefix = _first_valid_prefix(MACPORTS_OPENSSL3_PREFIXES)
    if prefix is None:
        rich.print("[red]Error: openssl3 was installed, but libssl.3.dylib/libcrypto.3.dylib were not found under /opt/local.[/red]")
        sys.exit(3)
    return prefix


# softwareupdate only lists the Command Line Tools while this file exists. The name is fixed by
# Apple (it is what the "Install Command Line Tools" dialog creates); Homebrew's installer uses
# the same file to install them without the dialog.
CLT_IN_PROGRESS_FLAG = "/tmp/.com.apple.dt.CommandLineTools.installondemand.in-progress"
CLT_PATH = "/Library/Developer/CommandLineTools"
# "* Label: Command Line Tools for Xcode-16.2" (macOS 10.15+) or
# "* Command Line Tools (macOS High Sierra version 10.13) for Xcode-10.1" (older)
CLT_LABEL_RE = re.compile(r"^\*\s*(?:Label:\s*)?(Command Line Tools[A-Za-z0-9 .()_-]*)$")


def _command_line_tools_installed() -> bool:
    # xcrun is only run once xcode-select names a developer folder: without one, the xcrun
    # shim opens the "Install Command Line Tools" dialog instead of answering.
    if subprocess.run(["/usr/bin/xcode-select", "-p"], capture_output=True, check=False).returncode != 0:
        return False
    return subprocess.run(["/usr/bin/xcrun", "--find", "clang"], capture_output=True, check=False).returncode == 0


def _newest_command_line_tools_label() -> "str | None":
    result = subprocess.run(["/usr/sbin/softwareupdate", "--list"], capture_output=True, text=True, check=False)
    labels = [match.group(1).strip() for line in result.stdout.splitlines() if (match := CLT_LABEL_RE.match(line.strip()))]
    if not labels:
        return None
    # The version after "Xcode-", compared as numbers (16.10 is newer than 16.9)
    return max(labels, key=lambda label: [int(part) for part in re.findall(r"\d+", label.rpartition("Xcode")[2])])


def ensure_command_line_tools() -> None:
    """
    Install the Xcode Command Line Tools when they are missing: the Privileged Helper Tool is
    built with make and clang, which on a Mac without them are only stubs that fail.

    Installed through Software Update without its dialog, as root (see _run_as_root).
    Exits when they can't be installed.
    """
    if sys.platform != "darwin" or _command_line_tools_installed():
        return

    rich.print("[yellow]Xcode Command Line Tools not found (the build needs make and clang), installing them via Software Update...[/yellow]")
    rich.print("[yellow]This can take several minutes.[/yellow]")
    created_flag = False
    try:
        # O_EXCL | O_NOFOLLOW: never write through a file or symlink someone else put there
        os.close(os.open(CLT_IN_PROGRESS_FLAG, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644))
        created_flag = True
    except FileExistsError:
        pass
    try:
        label = _newest_command_line_tools_label()
        if label is None:
            rich.print("[red]Error: Software Update doesn't offer the Command Line Tools for this Mac.[/red]")
            rich.print("[yellow]      Run 'xcode-select --install' (or install Xcode), then build again.[/yellow]")
            sys.exit(3)
        rich.print(f"[cyan]Installing {label}[/cyan]")
        result = _run_as_root(["/usr/sbin/softwareupdate", "--install", label], "the Xcode Command Line Tools")
    finally:
        if created_flag:
            Path(CLT_IN_PROGRESS_FLAG).unlink(missing_ok=True)

    if result.returncode == 0 and _command_line_tools_installed() is False and Path(CLT_PATH).is_dir():
        # Installed, but xcode-select still points somewhere else (e.g. a deleted Xcode)
        result = _run_as_root(["/usr/bin/xcode-select", "--switch", CLT_PATH], "the Xcode Command Line Tools")
    if result.returncode != 0 or _command_line_tools_installed() is False:
        if result.returncode != 0:
            _print_failed_install(f"softwareupdate --install '{label}'", result)
        else:
            rich.print(f"[red]Error: Software Update installed {label}, but make and clang still can't be found.[/red]")
        rich.print("[yellow]      Run 'xcode-select --install' (or install Xcode), then build again.[/yellow]")
        sys.exit(3)
    rich.print("[green]Installed the Xcode Command Line Tools[/green]")


def ensure_github_cli() -> None:
    """
    Install the GitHub CLI (MacPorts port gh) when it is missing, so a local build that has to
    sign in to GitHub can do it in the browser and keep the login like 'gh auth login' would.

    Only for local builds on macOS with a terminal: GitHub Actions builds use the workflow's
    GITHUB_TOKEN. A failed install doesn't stop the build; the sign-in then asks for a token instead.
    """
    if sys.platform != "darwin" or os.environ.get("GITHUB_ACTIONS") == "true" or sys.stdin.isatty() is False:
        return
    from ci_tooling.build_modules import github_login
    if github_login.find_gh() is not None:
        return
    port = _find_port()
    if port is None:
        rich.print("[yellow]The GitHub CLI is not installed and MacPorts isn't either, so signing in to GitHub will ask for a token.[/yellow]")
        return
    rich.print("[yellow]GitHub CLI not found, installing gh via MacPorts...[/yellow]")
    result = _run_as_root([port, "-N", "install", "gh"], "the GitHub CLI via MacPorts")
    if result.returncode != 0 or github_login.find_gh() is None:
        _print_failed_install("port install gh", result)
        rich.print("[yellow]      Signing in to GitHub will ask for a token instead.[/yellow]")
        return
    rich.print("[green]Installed the GitHub CLI[/green]")


def ensure_openssl3(allow_install: bool = True) -> "Path | None":
    """
    Make sure OpenSSL 3 is present on the build machine, using MacPorts' openssl3 port

    'openssl version' is deliberately not used: on macOS it reports Apple's bundled LibreSSL,
    which says nothing about whether OpenSSL 3 is installed. The dylibs are checked instead.

    Returns the OpenSSL 3 prefix, or None when not building on macOS. Exits when OpenSSL 3
    is missing and cannot (or may not) be installed.
    """
    if sys.platform != "darwin":
        return None

    prefix = _first_valid_prefix(MACPORTS_OPENSSL3_PREFIXES)
    if prefix is not None:
        return prefix

    if allow_install is False:
        rich.print("[red]Error: OpenSSL 3 not found and --no-install-openssl was passed.[/red]")
        rich.print("[yellow]      Install it with 'sudo port install openssl3', then build again.[/yellow]")
        sys.exit(3)

    prefix = _install_openssl3_macports()
    rich.print(f"[green]Installed OpenSSL 3 at {prefix}[/green]")
    return prefix


def python_bundles_openssl3() -> bool:
    """
    True when this Python's ssl module loads and is linked against OpenSSL 3

    python.org's installers ship their own OpenSSL 3 inside Python.framework (universal2,
    like the rest of that Python), so a build with --use-python-openssl does not need
    MacPorts - which also isn't installed on GitHub's macOS runners.
    """
    try:
        import ssl
    except ImportError:
        return False
    return ssl.OPENSSL_VERSION.startswith("OpenSSL 3")


def export_openssl3_environment(prefix: Path) -> None:
    """
    Point compilers, pkg-config and wheel builds run later in this process at OpenSSL 3
    """
    for key, value in {
        "LDFLAGS":         f"-L{prefix}/lib",
        "CPPFLAGS":        f"-I{prefix}/include",
        "PKG_CONFIG_PATH": f"{prefix}/lib/pkgconfig",
    }.items():
        existing = os.environ.get(key, "")
        if value not in existing.split(" " if key != "PKG_CONFIG_PATH" else ":"):
            separator = ":" if key == "PKG_CONFIG_PATH" else " "
            os.environ[key] = f"{value}{separator}{existing}" if existing else value
    os.environ["OPENSSL_DIR"] = str(prefix)


def verify_python_ssl() -> None:
    """
    The release guard talks to the GitHub API over HTTPS through urllib, which needs Python's
    ssl module - and depending on how this Python was built, that module links against
    OpenSSL 3. urllib decides once, at import time, whether HTTPS is available: when ssl fails
    to load there, urlopen() later raises URLError and the release guard silently skips the
    version check ("could not reach GitHub"). Load it here so that case is reported clearly.
    """
    try:
        import ssl
    except ImportError as e:
        rich.print(f"[red]Error: Python's ssl module failed to load: {e}[/red]")
        rich.print(f"[yellow]      OpenSSL 3 is installed, but {sys.executable} cannot use it.[/yellow]")
        rich.print("[yellow]      The version check against the latest release needs HTTPS.[/yellow]")
        sys.exit(3)


CA_BUNDLE_CANDIDATES = [
    Path("/opt/local/libexec/openssl3/etc/openssl/cert.pem"),    # MacPorts openssl3
    Path("/opt/local/share/curl/curl-ca-bundle.crt"),            # MacPorts curl-ca-bundle
    Path("/opt/local/etc/openssl/cert.pem"),                     # MacPorts
    Path("/etc/ssl/cert.pem"),                                   # macOS system bundle
]


def configure_ca_certificates() -> None:
    """
    Make sure Python's ssl module has root certificates to verify HTTPS against

    Pythons from python.org ship their own OpenSSL but no root certificates until
    "Install Certificates.command" was run once. Without them every HTTPS request fails with
    CERTIFICATE_VERIFY_FAILED ("unable to get local issuer certificate"), which made the
    release guard skip the version check. When the default context has no CA certificates,
    SSL_CERT_FILE is pointed at a known bundle: certifi's if installed, otherwise the one from
    MacPorts OpenSSL 3 or macOS itself. Set before any HTTPS context is created, so
    urllib (release guard) and every subprocess started by the build pick it up.
    An SSL_CERT_FILE the user set is left alone.
    """
    import ssl

    if os.environ.get("SSL_CERT_FILE"):
        return

    try:
        if ssl.create_default_context().cert_store_stats().get("x509_ca", 0) > 0:
            return
    except ssl.SSLError:
        pass

    candidates = []
    try:
        import certifi
        candidates.append(Path(certifi.where()))
    except ImportError:
        pass
    candidates += CA_BUNDLE_CANDIDATES

    for bundle in candidates:
        if bundle.is_file() is False:
            continue
        os.environ["SSL_CERT_FILE"] = str(bundle)
        try:
            if ssl.create_default_context().cert_store_stats().get("x509_ca", 0) > 0:
                rich.print(f"[yellow]Note: this Python has no root certificates, using {bundle}[/yellow]")
                return
        except ssl.SSLError:
            pass
        del os.environ["SSL_CERT_FILE"]

    rich.print("[red]Error: Python's ssl module has no root certificates to verify HTTPS with.[/red]")
    rich.print("[yellow]      For a python.org Python, run 'Install Certificates.command' from its Applications folder,[/yellow]")
    rich.print("[yellow]      or set SSL_CERT_FILE to a CA bundle, then build again.[/yellow]")
    sys.exit(3)


# OpenSSL 3 is needed by the version check (release_guard), which runs before any build step.
# It is ensured here, BEFORE ci_tooling is imported: release_guard imports urllib.request, and
# urllib probes for ssl at that moment. Installing OpenSSL 3 only after that import - e.g. from
# inside main() - would leave urllib without HTTPS support for the rest of this process.
# This also runs before the rich Live spinner starts, so install output and the MacPorts
# admin password dialog are not drawn over.
if __name__ == "__main__" and not any(arg in ("-h", "--help") for arg in sys.argv[1:]):
    _use_python_openssl = "--use-python-openssl" in sys.argv[1:]
    # A fresh Mac usually has neither MacPorts nor its openssl3, but the python.org Python the
    # venv runs on (installed by the sh header above if it was missing) ships OpenSSL 3. Use
    # that instead of stopping with "MacPorts is not installed".
    if (
        _use_python_openssl is False
        and sys.platform == "darwin"
        and _first_valid_prefix(MACPORTS_OPENSSL3_PREFIXES) is None
        and _find_port() is None
        and python_bundles_openssl3()
    ):
        rich.print("[cyan]MacPorts is not installed: using the OpenSSL 3 bundled with this Python instead.[/cyan]")
        _use_python_openssl = True
    if _use_python_openssl and sys.platform == "darwin":
        if python_bundles_openssl3() is False:
            rich.print(f"[red]Error: --use-python-openssl was passed, but {sys.executable} has no working OpenSSL 3.[/red]")
            rich.print("[yellow]      Use a python.org Python 3.13, or drop the flag to use MacPorts' openssl3.[/yellow]")
            sys.exit(3)
        import ssl
        rich.print(f"[cyan]Using the OpenSSL bundled with this Python: {ssl.OPENSSL_VERSION}[/cyan]")
        configure_ca_certificates()
    else:
        _openssl3_prefix = ensure_openssl3(allow_install="--no-install-openssl" not in sys.argv[1:])
        if _openssl3_prefix is not None:
            export_openssl3_environment(_openssl3_prefix)
            verify_python_ssl()
            configure_ca_certificates()


# Import der internen Module
from ci_tooling.build_modules import (
    application,
    disk_images,
    package,
    release_guard,
    sign_notarize,
    print_scripts
)
from bridgepatcher import constants


TOTAL_STEPS = 8

# Written by the build thread, read by the spinner in the main thread.
status = f"[0/{TOTAL_STEPS}] Starting"

# Filled in by _run_build(). "completed" is only True when main() returned normally,
# so the "Build script completed" line can never be printed after a failed build.
# Do NOT replace this with a module level flag assigned inside main(): an assignment
# there creates a function local unless 'global' is declared, and the module level
# value stays False forever - the failure mode this structure exists to prevent.
build_result = {"exit_code": 0, "completed": False, "cancelled": False}


def check_file_exists(path: Path) -> None:
    if not path.exists():
        rich.print(f"[red]Error: Expected file/directory not found: {path}[/red]")
        sys.exit(3)

def available_codesigning_identities() -> list:
    """
    Return (SHA-1 hash, name, status) for every valid code signing identity in the keychain

    'security find-identity -v' already filters out expired or otherwise unusable
    certificates. A self signed "Code Signing" certificate made in Keychain Access shows
    up here exactly like a Developer ID one.
    """
    if sys.platform != "darwin":
        return []

    try:
        result = subprocess.run(
            ["/usr/bin/security", "find-identity", "-v", "-p", "codesigning"],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as e:
        rich.print(f"[yellow]Warning: could not query signing identities: {e}[/yellow]")
        return []

    identities = []
    for line in result.stdout.splitlines():
        # "security find-identity" hängt bei nicht vertrauenswuerdigen Zertifikaten
        # eine Statusmeldung an, z.B. (CSSMERR_TP_NOT_TRUSTED). Ein selbst signiertes
        # Zertifikat ist damit trotzdem brauchbar: das Helper Tool vergleicht nur die
        # Zertifikatsketten und fuehrt keine Trust-Pruefung durch.
        #
        # "security find-identity" appends a status note for certificates that are not
        # trusted, e.g. (CSSMERR_TP_NOT_TRUSTED). A self signed certificate still works:
        # the helper tool only compares certificate chains and runs no trust evaluation.
        match = re.match(r'\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"(.+?)"\s*(\(CSSMERR_[A-Z_]+\))?\s*$', line)
        if match:
            identities.append((match.group(1), match.group(2), match.group(3)))
    return identities


SIGNING_KEYCHAIN = Path.home() / "Library/Keychains/bridgepatcher-signing.keychain-db"
# Keychain name of setups from before the rename to BridgePatcher, used while it is the one that exists
LEGACY_SIGNING_KEYCHAIN = Path.home() / "Library/Keychains/oclp-signing.keychain-db"
if not SIGNING_KEYCHAIN.exists() and LEGACY_SIGNING_KEYCHAIN.exists():
    SIGNING_KEYCHAIN = LEGACY_SIGNING_KEYCHAIN


def lock_signing_keychain() -> None:
    """
    Lock the dedicated signing keychain (ci_tooling/privileged_helper_tool/create-signing-certificate.sh)
    again once signing is done, success or not.

    The privileged helper trusts exactly the certificate whose key lives there, so the key
    should only be usable while a build is signing. codesign unlocks it on demand (macOS
    asks for the keychain password); it also auto-locks after 5 minutes idle and on sleep.
    """
    if not SIGNING_KEYCHAIN.exists():
        return
    subprocess.run(["/usr/bin/security", "lock-keychain", str(SIGNING_KEYCHAIN)],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def resolve_application_identity(requested: str, auto_detect: bool) -> "str | None":
    """
    Decide which identity the app and the privileged helper tool get signed with

    Both must end up carrying the same certificate: at runtime the helper requires its parent
    process to be signed with the helper's own leaf certificate (compared by SHA-256), plus the
    app's identifier and the hardened runtime (ci_tooling/privileged_helper_tool/main.m), and
    refuses to run anything as root otherwise. It runs no trust evaluation, so a
    self signed certificate satisfies it just as well as a Developer ID one - but an unsigned
    or ad-hoc signed build carries no certificates at all and can never pass.
    """
    requested = requested or os.environ.get("MACOS_SIGNING_IDENTITY")
    identities = available_codesigning_identities()

    if requested:
        # Only reject when the lookup actually returned something; an empty list means the
        # query failed or we are not on macOS, which is not evidence the identity is missing.
        if identities and not any(requested in (identity_hash, name) for identity_hash, name, _ in identities):
            rich.print(f"[red]Error: no valid signing identity found matching: {requested}[/red]")
            available = ", ".join(f'"{name}"' for _, name, _ in identities) or "none"
            rich.print(f"[yellow]Available: {available}[/yellow]")
            sys.exit(3)
        return requested

    if auto_detect is False:
        return None

    if not identities:
        rich.print("[yellow]Note: no code signing certificate found, the app and helper tool stay unsigned.[/yellow]")
        rich.print("[yellow]      The privileged helper tool will refuse to run commands as root unless it was[/yellow]")
        rich.print("[yellow]      compiled with 'make debug' (ci_tooling/privileged_helper_tool/README.md).[/yellow]")
        rich.print("[yellow]      To sign locally, create a self signed certificate in Keychain Access:[/yellow]")
        rich.print("[yellow]      Certificate Assistant > Create a Certificate > Self Signed Root, type Code Signing.[/yellow]")
        return None

    if len(identities) > 1:
        rich.print("[yellow]Note: multiple code signing certificates found, none picked automatically:[/yellow]")
        for _, name, _ in identities:
            rich.print(f"[yellow]      - {name}[/yellow]")
        rich.print("[yellow]      Pass --application-signing-identity \"<name>\" to choose one.[/yellow]")
        return None

    _, name, identity_status = identities[0]
    rich.print(f"[yellow]Automatically selected signing identity: {name}[/yellow]")
    if identity_status:
        rich.print(f"[yellow]      Note: certificate is not trusted {identity_status} - that is enough for signing,[/yellow]")
        rich.print("[yellow]      the helper tool only compares certificate chains.[/yellow]")
    return name


def main() -> None:
    global status
    parser = argparse.ArgumentParser(description="Build BridgePatcher Suite")

    # Signing & Notarization
    parser.add_argument("--application-signing-identity", type=str, help="Application Signing Identity")
    parser.add_argument("--installer-signing-identity", type=str, help="Installer Signing Identity")
    parser.add_argument("--notarization-apple-id", type=str, help="Notarization Apple ID")
    parser.add_argument("--notarization-password", type=str, help="Notarization Password (Alternative: Env Var)")
    parser.add_argument("--notarization-team-id", type=str, help="Notarization Team ID")

    # CI/CD & Local Build Parameters
    parser.add_argument("--git-branch", type=str, default=None)
    parser.add_argument("--git-commit-url", type=str, default=None)
    parser.add_argument("--git-commit-date", type=str, default=None)
    parser.add_argument("--reset-dmg-cache", action="store_true")
    parser.add_argument("--reset-pyinstaller-cache", action="store_true")
    parser.add_argument("--no-auto-detect-identity", action="store_true", help="Never pick a signing identity from the keychain automatically")
    parser.add_argument("--ignore-release", action="store_true", help="Build even when the version does not line up with the latest release")
    parser.add_argument("--no-install-openssl", action="store_true", help="Fail instead of installing OpenSSL 3 via MacPorts when it is missing")
    parser.add_argument("--use-python-openssl", action="store_true", help="Use the OpenSSL 3 bundled with this Python (python.org builds) instead of MacPorts' openssl3")
    parser.add_argument("--update-channel", type=str, default=None, choices=["official"], help="Set the default update channel for this build")
    parser.add_argument("--nightly-build", action="store_true", help="Mark the app and packages as a nightly build (GitHub Actions build that isn't a release): the app shows it next to its version, and the installer warns that it's untested and unverified instead of checking for a published checksum")

    # Steps
    parser.add_argument("--run-as-individual-steps", action="store_true")
    parser.add_argument("--prepare-application", action="store_true")
    parser.add_argument("--prepare-package", action="store_true")
    parser.add_argument("--prepare-assets", action="store_true")

    args = parser.parse_args()

    # Passwort-Sicherheit: Umgebungsvariable hat Vorrang vor CLI-Argument
    notarization_password = os.environ.get("NOTARIZATION_PASSWORD") or args.notarization_password

    # The channel is embedded into the app's Info.plist by GenerateApplication.
    # An environment variable set here only lives as long as this build process,
    # the finished app never sees it - which is why the flag used to have no effect.
    if args.update_channel:
        rich.print(f"[cyan]Default update channel for this build: {args.update_channel}[/cyan]")

    # Resolved once, so the app and the helper tool can never end up signed with two different
    # certificates - which would make the helper reject the app at runtime.
    application_signing_identity = resolve_application_identity(
        args.application_signing_identity,
        auto_detect=args.no_auto_detect_identity is False,
    )
    # check that the PHT exists
    if not Path("./ci_tooling/privileged_helper_tool/com.bridgepatcher.privileged-helper").exists():
        project_root = Path(__file__).resolve().parent
        pht_dir = str(project_root) + "/ci_tooling/privileged_helper_tool"
        build = subprocess.run(["/usr/bin/make", "release"], cwd=pht_dir, text=True, capture_output=True)
        if build.returncode != 0:
            rich.print(f"[red]building the Privileged Helper failed, {build.stderr}[/red]")
            sys.exit(1)

    # A build that could never become a usable release is stopped before the first step:
    # a version that is behind a release without assets is corrected, and a version that
    # would collide with a release that already has its assets is refused. --ignore-release
    # builds anyway.
    status = f"[0/{TOTAL_STEPS}] Checking the release state"
    release_guard.ReleaseGuard(ignore_release=args.ignore_release).check()

    try:
        # 1. Assets
        if (args.run_as_individual_steps is False) or (args.run_as_individual_steps and args.prepare_assets):
            status = f"[1/{TOTAL_STEPS}] Generating disk images"
            disk_images.GenerateDiskImages(args.reset_dmg_cache, signing_identity=application_signing_identity).generate()

        # 2. Application
        if (args.run_as_individual_steps is False) or (args.run_as_individual_steps and args.prepare_application):
            status = f"[2/{TOTAL_STEPS}] Signing Helper Tool"
            sign_notarize.SignAndNotarize(
                path=Path("./ci_tooling/privileged_helper_tool/com.bridgepatcher.privileged-helper"),
                signing_identity=application_signing_identity,
                notarization_apple_id=args.notarization_apple_id,
                notarization_password=notarization_password,
                notarization_team_id=args.notarization_team_id,
            ).sign_and_notarize()

            status = f"[3/{TOTAL_STEPS}] Building the app"
            application.GenerateApplication(
                reset_pyinstaller_cache=args.reset_pyinstaller_cache,
                git_branch=args.git_branch,
                git_commit_url=args.git_commit_url,
                git_commit_date=args.git_commit_date,
                update_channel=args.update_channel,
                nightly=args.nightly_build,
            ).generate()

            check_file_exists(Path("dist") / constants.APP_BUNDLE_NAME)
            status = f"[4/{TOTAL_STEPS}] Signing the app"
            sign_notarize.SignAndNotarize(
                path=Path("dist") / constants.APP_BUNDLE_NAME,
                signing_identity=application_signing_identity,
                notarization_apple_id=args.notarization_apple_id,
                notarization_password=notarization_password,
                notarization_team_id=args.notarization_team_id,
                entitlements=Path("./ci_tooling/entitlements/entitlements.plist"),
            ).sign_and_notarize()

        # 3. Packages
        if (args.run_as_individual_steps is False) or (args.run_as_individual_steps and args.prepare_package):
            # First, we need to check that the syntax of the package scripts is correct
            files = [
                "preinstall_pkg.txt",
                "preinstall_autopkg.txt",
                "postinstall_pkg.txt",
                "postinstall_autopkg.txt",
                "uninstall.txt"
            ]
            print_scripts.main(nightly=args.nightly_build)
            for file in files:
                result = subprocess.run(["/bin/zsh", "-n", file], text=True, stderr=subprocess.PIPE, stdout=subprocess.PIPE)
                if result.returncode == 0 and result.stderr == "" and result.stdout == "":
                    rich.print(f"[green]{file} is OK[/green]")
                else:
                    raise Exception("zsh syntax errors: "+result.stdout+result.stderr)

            # Compressing the app with its disk images (well over 1 GB) into the installer
            # takes several minutes with no output, which reads as a hang otherwise.
            status = f"[5/{TOTAL_STEPS}] Building packages - this can take several minutes"
            package_generator = package.GeneratePackage(nightly=args.nightly_build)
            package_generator.generate()

            # AutoPkg-Assets.pkg is installed by the app itself during auto patching,
            # so it needs a signature just as much as the user facing packages.
            step = 6
            for pkg in package_generator.installer_packages + [package_generator.uninstaller_package, "AutoPkg-Assets.pkg"]:
                pkg_path = Path(f"dist/{pkg}")
                check_file_exists(pkg_path)
                status = f"[{step}/{TOTAL_STEPS}] Signing {pkg}"
                sign_notarize.SignAndNotarize(
                    path=pkg_path,
                    signing_identity=args.installer_signing_identity,
                    notarization_apple_id=args.notarization_apple_id,
                    notarization_password=notarization_password,
                    notarization_team_id=args.notarization_team_id,
                ).sign_and_notarize()
                step += 1
    except Exception as e:
        if build_result["cancelled"]:
            # Ctrl+C reaches the running tool (pkgbuild, productbuild, ...) too, which
            # then fails - that failure is the cancellation, not a build error.
            rich.print("\n[yellow]Build cancelled (Ctrl+C), the current step was stopped.[/yellow]")
            sys.exit(130)
        # Closing tag must match the opening one - rich raises MarkupError on a mismatch,
        # which would replace the real build error with a markup error.
        rich.print(f"\n[red] Building the app stopped because of some error: {e}[/red]")
        # Print the traceback too. Without it the message alone gives no file or line,
        # which turns any error raised deep in a build module into a repo-wide hunt.
        traceback.print_exc()
        sys.exit(3)
    finally:
        lock_signing_keychain()


def _run_build() -> None:
    """
    Thread entry point

    sys.exit() inside a thread only unwinds that thread, it does not set the process
    exit code. Every failure is recorded here instead, so __main__ can exit non-zero
    and CI actually fails on a broken build.
    """
    try:
        main()
    except SystemExit as e:
        build_result["exit_code"] = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    except BaseException:
        traceback.print_exc()
        build_result["exit_code"] = 1
    else:
        build_result["completed"] = True


if __name__ == '__main__':
    _start = time.time()

    # Every build needs a GitHub login that GitHub accepts right now (see github_login.py).
    # Checked here, before the rich Live spinner starts, so the token prompt is not drawn over.
    if not any(arg in ("-h", "--help") for arg in sys.argv[1:]):
        # Missing tools are installed before anything else, so the build doesn't stop halfway.
        ensure_command_line_tools()
        ensure_github_cli()
        from ci_tooling.build_modules import github_login
        github_login.GitHubLogin().check()

    thread = threading.Thread(target=_run_build)
    thread.start()

    def _with_elapsed(text: str, since: float) -> str:
        # Show how long the current step has been running, so a long step without
        # output (e.g. compressing the installer) doesn't look like a hang.
        minutes, seconds = divmod(int(time.time() - since), 60)
        return f"{text} ({minutes}:{seconds:02d})"

    spinner = Spinner("dots", text=status)
    try:
        with Live(spinner, refresh_per_second=10):
            shown_status, step_start = status, time.time()
            while thread.is_alive():
                if status != shown_status:
                    shown_status, step_start = status, time.time()
                spinner.update(text=_with_elapsed(shown_status, step_start))
                time.sleep(0.1)
            spinner.update(text=status)
    except KeyboardInterrupt:
        # Set before the build thread reports the failure Ctrl+C causes in the tool it
        # is running, so main() reports a cancellation instead of a build error.
        build_result["cancelled"] = True
        rich.print("\n[yellow]Cancelling the build (Ctrl+C), waiting for the current step to stop...[/yellow]")
        thread.join()
        sys.exit(130)

    thread.join()

    if build_result["exit_code"] != 0:
        sys.exit(build_result["exit_code"])

    if build_result["completed"] is False:
        # main() left early without failing, e.g. argparse handled --help.
        sys.exit(0)
    else: # behebt einen Fehler, indem es ohne Bedingung Build script completed ausdruckt; diesmal nicht richtig eine Sicherheitslücke
        rich.print(f"\n[green]Build script completed in {str(round(time.time() - _start, 2))} seconds.[/green]")
