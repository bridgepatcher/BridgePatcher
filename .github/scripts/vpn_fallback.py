#!/usr/bin/env python3
"""
vpn_fallback.py: run a website watch, and run it again through a VPN when a site blocks the runner

  vpn_fallback.py SCRIPT [ARGS...]

Runs SCRIPT (typosquat_sites.py or upstream_typosquat_watch.py) with VPN_FALLBACK=true. When a site
that's about to be reported as down blocked the runner or didn't answer it (an IP block can look like
that), the script stops before anything is filed, with exit code 3 (see typosquat_sites.confirm_down()).
This then connects the runner to Cloudflare WARP (free, no account needed) and runs the script again
with VPN_ACTIVE=true, from a Cloudflare address instead of GitHub's, so the site is still checked and
reported as what it is.

If WARP can't be set up, or a site blocks the VPN as well, the script's own fallback applies: on the
Windows job it stops again (exit 3) and the Linux fallback job takes over; on Linux the scan is run
once more without the VPN step, and a site that still blocks counts as down, as before.

The WARP client is installed from Cloudflare only: on Linux from its signed apt repository, on Windows
from its MSI, which is only installed when its Authenticode signature is valid and Cloudflare's.
Nothing else is downloaded, and nothing from the scanned websites decides what runs here.
"""

import base64
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

from safe_net import clean_env
from user_agent import user_agent

SITE_BLOCKED = 3  # typosquat_sites: exit code when a site blocks the runner (SiteBlocked)
WINDOWS = os.name == "nt"

WARP_TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
# Linux: Cloudflare's apt repository (https://pkg.cloudflareclient.com), signed with this key
APT_KEY_URL = "https://pkg.cloudflareclient.com/pubkey.gpg"
APT_REPO = "https://pkg.cloudflareclient.com/"
APT_KEYRING = "/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg"
APT_SOURCE = "/etc/apt/sources.list.d/cloudflare-client.list"
# Windows: the client's MSI, and where it installs warp-cli
MSI_URL = "https://1111-releases.cloudflareclient.com/windows/Cloudflare_WARP_Release-x64.msi"
WINDOWS_WARP_CLI = r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe"
LINUX_WARP_CLI = "/usr/bin/warp-cli"


def tool(name):
    """Absolute path of a program, or None."""
    path = shutil.which(name)
    return os.path.abspath(path) if path else None


def run(cmd, timeout=300, **kwargs):
    """Run cmd (an argument list starting with an absolute path); True if it succeeded."""
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False,
                             **{"env": clean_env(), **kwargs})
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"  {os.path.basename(cmd[0])}: {e}")
        return False
    if out.returncode != 0:
        print(f"  {os.path.basename(cmd[0])} {' '.join(cmd[1:3])} failed ({out.returncode}): "
              f"{(out.stderr or out.stdout).strip()[-300:]}")
    return out.returncode == 0


def download(url, dest, limit=400 * 1024 * 1024):
    req = urllib.request.Request(url, headers={"User-Agent": user_agent()})
    with urllib.request.urlopen(req, timeout=120) as r, open(dest, "wb") as f:
        size = 0
        while chunk := r.read(1024 * 1024):
            size += len(chunk)
            if size > limit:
                raise OSError(f"{url} is larger than {limit // (1024 * 1024)} MB")
            f.write(chunk)


def install_linux():
    """Install the WARP client from Cloudflare's signed apt repository. Returns warp-cli's path or None."""
    if os.path.exists(LINUX_WARP_CLI):
        return LINUX_WARP_CLI
    sudo, gpg, apt, tee = tool("sudo"), tool("gpg"), tool("apt-get"), tool("tee")
    if not (sudo and gpg and apt and tee):
        print("  sudo, gpg, apt-get or tee is missing")
        return None
    codename = ""
    with open("/etc/os-release", encoding="utf-8") as f:
        for line in f:
            if line.startswith("VERSION_CODENAME="):
                codename = line.split("=", 1)[1].strip().strip('"')
    if not codename.isalnum():
        print(f"  unknown Ubuntu release {codename!r}")
        return None
    temp = tempfile.mkdtemp(prefix="warp-")
    try:
        key = os.path.join(temp, "pubkey.gpg")
        download(APT_KEY_URL, key, limit=1024 * 1024)
        source = f"deb [signed-by={APT_KEYRING}] {APT_REPO} {codename} main\n"
        if not (run([sudo, gpg, "--batch", "--yes", "--dearmor", "-o", APT_KEYRING, key])
                and run([sudo, tee, APT_SOURCE], input=source)
                and run([sudo, apt, "-o", f"Dir::Etc::sourcelist={APT_SOURCE}", "-o", "Dir::Etc::sourceparts=-",
                         "-o", "APT::Get::List-Cleanup=0", "update"])
                and run([sudo, "/usr/bin/env", "DEBIAN_FRONTEND=noninteractive", apt, "install", "-y",
                         "--no-install-recommends", "cloudflare-warp"], timeout=600)):
            return None
    finally:
        shutil.rmtree(temp, ignore_errors=True)
    return LINUX_WARP_CLI if os.path.exists(LINUX_WARP_CLI) else None


def install_windows():
    """Install the WARP client from Cloudflare's MSI after checking its signature. Returns warp-cli's
    path or None."""
    if os.path.exists(WINDOWS_WARP_CLI):
        return WINDOWS_WARP_CLI
    pwsh, msiexec = tool("pwsh") or tool("powershell"), tool("msiexec")
    if not (pwsh and msiexec):
        print("  PowerShell or msiexec is missing")
        return None
    temp = tempfile.mkdtemp(prefix="warp-")
    try:
        msi = os.path.join(temp, "Cloudflare_WARP.msi")
        download(MSI_URL, msi)
        # The installer's path goes in through the environment, not into the script text. (Arguments after
        # -Command don't reach $args: PowerShell joins them into the command.) The subject is matched as a
        # whole, since the organization's own name has a comma in it (O="Cloudflare, Inc.").
        check = ("$s = Get-AuthenticodeSignature -LiteralPath $env:WARP_MSI; "
                 "if ($s.Status -ne 'Valid') { Write-Output \"signature: $($s.Status) $($s.StatusMessage)\"; exit 1 }; "
                 "$subject = $s.SignerCertificate.Subject; "
                 "if ($subject -notmatch '(^|,\\s*)O=\"?Cloudflare, Inc\\.?\"?\\s*(,|$)') "
                 "{ Write-Output \"signed by $subject\"; exit 1 }; "
                 "Write-Output \"signed by $subject\"")
        # -EncodedCommand (UTF-16LE, base64), so Windows' command-line quoting can't change the script
        encoded = base64.b64encode(check.encode("utf-16-le")).decode("ascii")
        if not run([pwsh, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                   env=clean_env(WARP_MSI=msi)):
            print("  the WARP installer's signature isn't Cloudflare's; not installed")
            return None
        if not run([msiexec, "/i", msi, "/qn", "/norestart"], timeout=600):
            return None
    finally:
        shutil.rmtree(temp, ignore_errors=True)
    for _ in range(30):  # the service needs a moment after the install
        if os.path.exists(WINDOWS_WARP_CLI):
            return WINDOWS_WARP_CLI
        time.sleep(2)
    return None


def warp_on():
    """Whether this runner's traffic goes through WARP (Cloudflare's trace says warp=on or plus)."""
    try:
        req = urllib.request.Request(WARP_TRACE, headers={"User-Agent": user_agent()})
        with urllib.request.urlopen(req, timeout=15) as r:
            trace = r.read(4096).decode("utf-8", "replace")
    except OSError:
        return False
    return any(line in ("warp=on", "warp=plus") for line in trace.splitlines())


def connect():
    """Install, register and connect Cloudflare WARP. True once the runner's traffic goes through it."""
    print("::group::Connecting to Cloudflare WARP")
    try:
        try:
            cli = install_windows() if WINDOWS else install_linux()
        except OSError as e:
            print(f"  couldn't download the WARP client: {e}")
            cli = None
        if not cli:
            return False
        warp = [cli, "--accept-tos"]
        for _ in range(10):  # the daemon may not take commands right after the install
            if run(warp + ["registration", "new"], timeout=60) or run(warp + ["registration", "show"], timeout=30):
                break
            time.sleep(3)
        else:
            return False
        run(warp + ["mode", "warp"], timeout=30)
        if not run(warp + ["connect"], timeout=60):
            return False
        for _ in range(30):
            if warp_on():
                print("  connected: this runner's traffic now goes through Cloudflare WARP")
                return True
            time.sleep(2)
        print("  WARP didn't connect in time")
        return False
    finally:
        print("::endgroup::")


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    cmd = [sys.executable] + sys.argv[1:]
    env = {**os.environ, "VPN_FALLBACK": "true", "VPN_ACTIVE": "false"}
    code = subprocess.run(cmd, env=env, check=False).returncode
    if code != SITE_BLOCKED:
        return code
    print("::notice::A website blocked this runner; running the scan again through a VPN (Cloudflare WARP)")
    if connect():
        return subprocess.run(cmd, env={**env, "VPN_ACTIVE": "true"}, check=False).returncode
    print("::warning::Couldn't connect to Cloudflare WARP")
    if os.environ.get("SITE_BLOCK_FALLBACK", "false").lower() == "true":
        return code  # the Linux fallback job takes over
    # No VPN and nowhere else to go: run once more, counting a blocked site as down, as before
    return subprocess.run(cmd, env={**env, "VPN_FALLBACK": "false"}, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
