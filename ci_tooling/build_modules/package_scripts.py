"""
package_scripts.py: Generate pre/postinstall scripts for PKG and AutoPkg
"""


import os

from bridgepatcher import constants
from bridgepatcher.support import (
    attestation,
    global_settings,
    network_handler,
    system_lock,
)

from . import curl_impersonate

# Apple's captive network check page. Plain HTTP, so a Wi-Fi login page can take it over
# and show itself when the installer opens it for the user to sign in.
SIGN_IN_URL = "http://captive.apple.com/hotspot-detect.html"

# Identifiers of legacy installs, only used to find and clean them up
DORTANIA_DOMAIN = "com.dortania.opencore-legacy-patcher"
LEGACY_DOMAIN   = "com.albert-mueller.opencore-legacy-patcher"
NEW_DOMAIN      = "com.bridgepatcher.bridgepatcher"
HELPER_LABEL    = "com.bridgepatcher.privileged-helper"
HELPER_PATH     = f"Library/PrivilegedHelperTools/{HELPER_LABEL}"
HELPER_PLIST    = f"Library/LaunchDaemons/{HELPER_LABEL}.plist"

# Install locations, relative to the target volume
_INSTALL_DIRECTORY   = constants.APP_INSTALL_DIRECTORY.lstrip("/")
MAIN_APP_PATH        = f"{_INSTALL_DIRECTORY}/{constants.APP_BUNDLE_NAME}"
SHIM_APP_PATH        = f"Applications/{constants.APP_BUNDLE_NAME}"
EXECUTABLE_PATH      = f"{MAIN_APP_PATH}/Contents/MacOS/{constants.APP_EXECUTABLE_NAME}"

# Same locations under the bundle name used before the rename to BridgePatcher
LEGACY_MAIN_APP_PATH   = f"{_INSTALL_DIRECTORY}/{constants.LEGACY_APP_BUNDLE_NAME}"
LEGACY_SHIM_APP_PATH   = f"Applications/{constants.LEGACY_APP_BUNDLE_NAME}"
LEGACY_EXECUTABLE_PATH = f"{LEGACY_MAIN_APP_PATH}/Contents/MacOS/{constants.LEGACY_APP_EXECUTABLE_NAME}"

# Parent of the install directory ('albert-mueller'), removed by the uninstaller once empty
_INSTALL_PARENT_DIRECTORY = os.path.dirname(_INSTALL_DIRECTORY)

# Per-user data, relative to each home folder. Only removed by the uninstaller.
# The log folders mirror logging_handler.py's LOG_DIRECTORY and
# PRE_RENAME_LOG_DIRECTORY (that module needs PyObjC, so it can't be imported here).
USER_LOG_PARENT_DIRECTORY = "Library/Logs/albert-mueller"
USER_FILES = [
    f"{USER_LOG_PARENT_DIRECTORY}/{constants.APP_NAME}",
    f"{USER_LOG_PARENT_DIRECTORY}/OpenCore-Patcher-T2",
    # What macOS keeps for an app under its bundle identifier
    f"Library/Preferences/{constants.Constants().bundle_identifier}.plist",
    f"Library/Caches/{constants.Constants().bundle_identifier}",
    f"Library/HTTPStorages/{constants.Constants().bundle_identifier}",
    f"Library/HTTPStorages/{constants.Constants().bundle_identifier}.binarycookies",
    f"Library/WebKit/{constants.Constants().bundle_identifier}",
    f"Library/Saved Application State/{constants.Constants().bundle_identifier}.savedState",
    # Marker file of Settings > "Enable Experimental Features" (gui_settings.py)
    global_settings.DEVELOPER_MARKER_PATH.removeprefix("~/"),
]

# Held by an open app, relative to each home folder (utilities.py _gui_lock_path())
GUI_LOCK_FILE = f"Library/Caches/{constants.Constants().bundle_identifier}/gui.lock"

# Settings of legacy installs, shared with Dortania's app. The app imports them again when
# its own settings file is missing, so left behind they come back after a reinstall.
LEGACY_SETTINGS_PATH = global_settings.LEGACY_SETTINGS_PLIST_PATH.lstrip("/")
LEGACY_USER_SETTINGS = [
    global_settings.LEGACY_DEFAULTS_PATH.removeprefix("~/"),
    # Marker file of Settings > "Enable Experimental Features" of legacy installs
    global_settings.LEGACY_DEVELOPER_MARKER_PATH.removeprefix("~/"),
]

# Install directory before it was renamed to BridgePatcher (legacy installs only)
LEGACY_INSTALL_DIRECTORY = constants.LEGACY_APP_INSTALL_DIRECTORY.lstrip("/")
# Links left in LEGACY_INSTALL_DIRECTORY point here; relative, so they also
# resolve when installing to another volume
LEGACY_DIRECTORY_LINK_TARGET = os.path.relpath(
    f"/{MAIN_APP_PATH}", start=constants.LEGACY_APP_INSTALL_DIRECTORY
)

# Every executable path launch services of legacy installs may still point at
LEGACY_EXECUTABLE_PATHS = [
    f"{LEGACY_INSTALL_DIRECTORY}/{constants.APP_BUNDLE_NAME}/Contents/MacOS/{constants.APP_EXECUTABLE_NAME}",
    f"{LEGACY_INSTALL_DIRECTORY}/{constants.LEGACY_APP_BUNDLE_NAME}/Contents/MacOS/{constants.LEGACY_APP_EXECUTABLE_NAME}",
    LEGACY_EXECUTABLE_PATH,
]


# @USER_AGENT@: the app's user agent (network_handler.USER_AGENT), so the checksum
# download looks the same to GitHub as the app's own requests.
_VERIFY_BODY ='    local packageHash=""\n    if [[ -f $pathToPackage ]]; then\n        packageHash=$(/usr/bin/shasum -a 256 "$pathToPackage" | /usr/bin/awk \'{print $1}\')\n        echo "Package SHA256: $packageHash"\n    else\n        echo "Package file not found ($pathToPackage), can\'t compute its checksum"\n    fi\n\n    local url list reached unrecognized connectArg=""\n    while true; do\n        reached=0 unrecognized=0\n        for url in $checksumUrls; do\n            list=$(_curl --fail --silent --location --max-time 20 --retry 1 --retry-delay 2 --user-agent "@USER_AGENT@" "$url" 2>/dev/null) || continue\n            # A captive portal or filtering proxy answers with its own page and HTTP 200.\n            # That is not a checksum file: count it as a failed download, not as a mismatch,\n            # or a genuine package gets a false tampering warning.\n            if ! print -r -- "$list" | /usr/bin/grep -qE \'^[0-9a-fA-F]{64}[[:space:]]+[*]?[^[:space:]]\'; then\n                echo "Ignoring $url: the response contains no SHA256 checksums (captive portal or filtering proxy?)"\n                unrecognized=1\n                continue\n            fi\n            reached=1\n            if [[ -n $packageHash ]] && print -r -- "$list" | /usr/bin/grep -qiE -- "^${packageHash}[[:space:]]"; then\n                echo "Verified: checksum matches $url"\n                return 0\n            fi\n        done\n\n        # Nothing answered at all: tell no connection, a Wi-Fi login page and a version\n        # whose checksums aren\'t published apart. Offline, help the user connect.\n        if (( ! reached && ! unrecognized )) && [[ -n $packageHash ]]; then\n            case $(_internetState) in\n                offline)\n                    _connectToInternet $connectArg\n                    case $? in\n                        0) connectArg=again; continue ;;\n                        2) return 0 ;;\n                        3) return 1 ;;\n                    esac\n                    ;;\n                captive)\n                    _signInToNetwork && continue\n                    ;;\n            esac\n            break\n        fi\n\n        # Only pages instead of checksums, as from a Wi-Fi login page: let the user sign\n        # in and check again, instead of warning and making them start over.\n        if (( ! unrecognized || reached )) || [[ -z $packageHash ]]; then\n            break\n        fi\n        _signInToNetwork || break\n    done\n\n    local reason\n    if [[ -z $packageHash ]]; then\n        reason="The installer couldn\'t compute this package\'s checksum."\n    elif (( reached )); then\n        reason="Its SHA256 checksum doesn\'t match any checksum published for version @VERSION@."\n    elif (( unrecognized )); then\n        reason="The published checksums for version @VERSION@ couldn\'t be downloaded: the network answered with its own page instead (a Wi-Fi login page or a filter). Sign in to the network or use another one, then run the installer again."\n    else\n        reason="The published checksums for version @VERSION@ couldn\'t be downloaded (no internet connection, or this version was never released)."\n    fi\n    _confirmUnverifiedPackage "Unverified BridgePatcher build" \\\n        "This build of BridgePatcher @VERSION@ has not been verified and could include malware." \\\n        "$reason" \\\n        "Official builds are only published on @SOURCES@. Only continue if you built this package yourself or fully trust where you downloaded it." \\\n        "$packageHash"\n'

# Nightly builds (GitHub Actions builds of a push, Build-Project.command --nightly-build)
# have no published checksum, so only the nightly warning is shown.
_VERIFY_NIGHTLY_BODY = '    local packageHash=""\n    if [[ -f $pathToPackage ]]; then\n        packageHash=$(/usr/bin/shasum -a 256 "$pathToPackage" | /usr/bin/awk \'{print $1}\')\n        echo "Package SHA256: $packageHash"\n    else\n        echo "Package file not found ($pathToPackage), can\'t compute its checksum"\n    fi\n\n    # A nightly build is made by GitHub Actions for a push, not for a release, so no\n    # checksum is ever published for it: looking one up could only fail and show the\n    # warning for a tampered release build.\n    echo "Nightly build: no published checksum to check it against"\n    _confirmUnverifiedPackage "Nightly BridgePatcher build" \\\n        "This is a nightly build of BridgePatcher @VERSION@. GitHub Actions built it automatically from the latest code in the repository, not for a release." \\\n        "Nightly builds are not tested and not verified yet: no checksum is published for them and they have no build attestation. If an attacker got access to the BridgePatcher repository, a nightly build could contain malware." \\\n        "Nightly builds are only made on @SOURCES@ (Actions tab). Only continue if you need a change that isn\'t released yet and you trust where you downloaded this package. Otherwise, install the latest release instead." \\\n        "$packageHash"\n'

# Asks the logged-in user whether to install a package that couldn't be verified.
# Arguments: dialog title, headline, reason, advice, the package's SHA256.
_CONFIRM_UNVERIFIED_BODY = '    local title=$1 headline=$2 reason=$3 advice=$4 packageHash=$5\n    echo "WARNING: this package is not verified. $headline $reason"\n\n    # \'installer\' on the command line (the app\'s own updater, MDM): nobody to ask\n    if [[ -n $COMMAND_LINE_INSTALL ]]; then\n        echo "Command line install, continuing without asking"\n        return 0\n    fi\n\n    local consoleUser\n    if ! consoleUser=$(_consoleUser); then\n        echo "No logged-in user to confirm installing an unverified package, cancelling"\n        return 1\n    fi\n\n    local answer\n    answer=$(_runAsConsoleUser $consoleUser /usr/bin/osascript - "$title" "$headline" "$reason" "$advice" "${packageHash:-unknown}" 2>/dev/null <<\'APPLESCRIPT\'\non run argv\n    set msg to (item 2 of argv) & return & return & (item 3 of argv) & return & return & (item 4 of argv) & return & return & "SHA256: " & (item 5 of argv)\n    try\n        set r to display dialog msg with title (item 1 of argv) buttons {"Cancel Installation", "Install Anyway"} default button "Cancel Installation" cancel button "Cancel Installation" with icon caution giving up after 600\n        if gave up of r then return "cancel"\n        return button returned of r\n    on error\n        return "cancel"\n    end try\nend run\nAPPLESCRIPT\n)\n    if [[ $answer == "Install Anyway" ]]; then\n        echo "User chose to install the unverified package"\n        return 0\n    fi\n    echo "Installation of the unverified package cancelled"\n    return 1\n'

# The uninstaller checks its own package with the same functions as the installer. Wording
# that differs, applied by generate_verify_uninstaller().
_UNINSTALLER_WORDING = {
    "Cancel Installation": "Cancel Uninstalling",
    "Install Anyway": "Uninstall Anyway",
    "and the installation continues": "and uninstalling continues",
    "then run the installer again": "then run the uninstaller again",
    "The installer needs": "The uninstaller needs",
    "The installer couldn't": "The uninstaller couldn't",
    "This build of BridgePatcher @VERSION@": "This uninstaller of BridgePatcher @VERSION@",
    "This is a nightly build of BridgePatcher @VERSION@.": "This is the uninstaller of a nightly build of BridgePatcher @VERSION@.",
    "Only continue if you need a change that isn't released yet and you trust where you downloaded this package. Otherwise, install the latest release instead.": "Only continue if you trust where you downloaded this package.",
    # The published checksum matches: check the build attestation too
    'echo "Verified: checksum matches $url"\n                return 0': 'echo "Verified: checksum matches $url"\n                _verifyAttestation "$packageHash"\n                return',
}

# Lets the installed app check the uninstaller's build attestation: macOS has no tool for it.
# Runs before anything is removed. Argument: the package's SHA256.
# Only an app of the same version is asked: older ones don't know the option, and every
# version only looks at its own release.
# As the logged-in user, not as root: the check needs no rights. -H: Sigstore keeps its trust
# root in the home folder.
_VERIFY_ATTESTATION_BODY = """    local packageHash=$1 installedApp="/@MAIN_APP_PATH@" consoleUser installedVersion output reason
    installedVersion=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$installedApp/Contents/Info.plist" 2>/dev/null)
    if [[ $installedVersion != "@VERSION@" ]]; then
        reason="BridgePatcher checks the attestation, but version @VERSION@ isn't installed on this Mac. Use the uninstaller of the installed version, if there is one."
    elif ! consoleUser=$(_consoleUser); then
        reason="No user is logged in to check the attestation."
    elif output=$(/usr/bin/sudo -H -u "$consoleUser" "/@EXECUTABLE_PATH@" --verify_uninstaller "$packageHash" 2>/dev/null); then
        echo "Verified: build attestation"
        return 0
    else
        reason=${output:-"BridgePatcher couldn't check the attestation."}
    fi
    _confirmUnverifiedPackage "Unverified BridgePatcher uninstaller" \\
        "The build attestation of this uninstaller could not be verified. It could include malware." \\
        "$reason" \\
        "Official builds are only published on @SOURCES@. Only continue if you fully trust where you downloaded it." \\
        "$packageHash"
"""

# Returns 0 while the app is open: it then holds the GUI lock file in the user's Caches folder
# (utilities.py hold_gui_lock()). Background checks don't.
_APP_IS_OPEN_BODY = """    if [[ $pathToTargetVolume != "/" ]]; then
        return 1
    fi
    local -a guiLocks=(/Users/*/@GUI_LOCK@(N))
    (( $#guiLocks )) && [[ -n $(/usr/sbin/lsof -t -- $guiLocks 2>/dev/null) ]]
"""

# Asks the logged-in user to quit BridgePatcher before it is uninstalled. Returns 0 to go on
# (_quitApp closes it), 1 to stop uninstalling.
# Only asks while the app is open. Background checks are closed without asking.
_CONFIRM_QUIT_APP_BODY = """    local processName="@PROCESS_NAME@"
    if ! _appIsOpen; then
        return 0
    fi

    # 'installer' on the command line (MDM): nobody to ask
    if [[ -n $COMMAND_LINE_INSTALL ]]; then
        echo "Command line uninstall, closing $processName without asking"
        return 0
    fi

    local consoleUser
    if ! consoleUser=$(_consoleUser); then
        echo "No logged-in user to ask, closing $processName"
        return 0
    fi

    local answer
    answer=$(_runAsConsoleUser $consoleUser /usr/bin/osascript 2>/dev/null <<'APPLESCRIPT'
try
    set r to display dialog "BridgePatcher is still open. It has to be closed before it can be uninstalled." & return & return & "Quit BridgePatcher closes it and continues. Anything it is doing right now, such as a download or creating a macOS installer, is stopped." & return & return & "Stop Uninstalling keeps BridgePatcher and its settings. The Installer then reports that the installation failed, which is expected." with title "Quit BridgePatcher?" buttons {"Stop Uninstalling", "Quit BridgePatcher"} default button "Stop Uninstalling" cancel button "Stop Uninstalling" with icon caution giving up after 600
    if gave up of r then return "stop"
    return button returned of r
on error
    return "stop"
end try
APPLESCRIPT
)
    if [[ $answer == "Quit BridgePatcher" ]]; then
        echo "User chose to quit $processName"
        return 0
    fi
    echo "Uninstalling stopped, $processName is still open"
    return 1
"""

# Runs last. A leftover log or cache in a home folder (failedUserFiles) alone doesn't fail an
# uninstall that removed everything else.
_REPORT_UNINSTALL_RESULT_BODY = """    local title message
    if (( $#failedFiles || ( ! $#removedFiles && $#failedUserFiles ) )); then
        title="BridgePatcher was not completely uninstalled"
        message="These files could not be removed:"$'\\n\\n'"${(F)failedFiles}${failedFiles:+$'\\n'}${(F)failedUserFiles}"
    elif (( ! $#removedFiles )); then
        title="Nothing to uninstall"
        message="BridgePatcher is not installed on this disk, so nothing was removed."
    else
        echo "BridgePatcher was uninstalled"
        return 0
    fi

    echo "ERROR: $title. $message"
    local consoleUser
    # 'installer' on the command line (MDM): the exit code has to do
    if [[ -z $COMMAND_LINE_INSTALL ]] && consoleUser=$(_consoleUser); then
        _runAsConsoleUser $consoleUser /usr/bin/osascript - "$title" "$message" >/dev/null 2>&1 <<'APPLESCRIPT'
on run argv
    display alert (item 1 of argv) message (item 2 of argv) & return & return & "The Installer now reports that the installation failed, which is expected." as warning giving up after 600
end run
APPLESCRIPT
    fi
    return 1
"""

# The installer asks to quit an open app with the same functions as the uninstaller. Wording
# that differs, applied by generate_close_open_app().
_INSTALLER_WORDING = {
    "before it can be uninstalled": "before this version can be installed",
    "Stop Uninstalling keeps BridgePatcher and its settings.": "Cancel Installation leaves BridgePatcher open and changes nothing.",
    "Stop Uninstalling": "Cancel Installation",
    "Uninstalling stopped": "Installation cancelled",
    "Command line uninstall": "Command line install",
    "not uninstalling": "not installing",
    "run the uninstaller again": "run the installer again",
}

# Has an open app quit before the installer replaces it. Returns 0 to go on installing, 1 to
# cancel. Background processes stay open unless the user chose to quit the app.
_CLOSE_OPEN_APP_BODY = """    # 'installer' on the command line: the app's own updater stays open while it installs the
    # update, then starts the new version and quits itself. MDM: nobody to ask.
    if [[ -n $COMMAND_LINE_INSTALL ]]; then
        return 0
    fi

    _checkSystemChange || return 1
    if ! _appIsOpen; then
        return 0
    fi
    _confirmQuitApp || return 1
    # Again: root patching may have started while the question was open
    _checkSystemChange || return 1
    _quitApp
"""

# Find the logged-in user and run a command as them (dialogs, opening a browser).
_CONSOLE_USER_FUNCTIONS = 'function _consoleUser() {\n    local consoleUser=$(/usr/bin/stat -f%Su /dev/console)\n    if [[ -z $consoleUser || $consoleUser == root || $consoleUser == loginwindow ]]; then\n        return 1\n    fi\n    echo $consoleUser\n}\n\nfunction _runAsConsoleUser() {\n    local consoleUser=$1\n    shift\n    /bin/launchctl asuser $(/usr/bin/id -u $consoleUser) /usr/bin/sudo -u $consoleUser "$@"\n}\n'

# Lets the user sign in to a network whose login page answered instead of the
# published checksums. Returns 0 to check again, 1 to give up (the warning follows).
# @SIGN_IN_URL@: an unencrypted page the login page can take over.
_SIGN_IN_TO_NETWORK_BODY = '    # \'installer\' on the command line (the app\'s own updater, MDM): nobody to sign in\n    if [[ -n $COMMAND_LINE_INSTALL ]]; then\n        return 1\n    fi\n\n    local consoleUser\n    if ! consoleUser=$(_consoleUser); then\n        echo "No logged-in user to sign in to the network"\n        return 1\n    fi\n\n    local answer opened=0\n    while true; do\n        answer=$(_runAsConsoleUser $consoleUser /usr/bin/osascript - "$opened" 2>/dev/null <<\'APPLESCRIPT\'\non run argv\n    set msg to "The installer couldn\'t check this BridgePatcher package yet: the network answered with its own page instead of the published checksums. This usually means you have to sign in to the Wi-Fi first, for example in a hotel or an office." & return & return & "Click Open Login Page and sign in in the browser window that opens. Then come back here and click Check Again, and the installation continues."\n    set defaultButton to "Open Login Page"\n    if (item 1 of argv) is "1" then set defaultButton to "Check Again"\n    try\n        set r to display dialog msg with title "Sign in to the network" buttons {"Skip Check", "Open Login Page", "Check Again"} default button defaultButton cancel button "Skip Check" with icon caution giving up after 600\n        if gave up of r then return "skip"\n        return button returned of r\n    on error\n        return "skip"\n    end try\nend run\nAPPLESCRIPT\n)\n        case $answer in\n            "Open Login Page")\n                # Plain HTTP on purpose: a login page can only take over an unencrypted\n                # request. Opened in the user\'s own browser, as the user, never as root.\n                echo "Opening the network\'s login page"\n                _runAsConsoleUser $consoleUser /usr/bin/open "@SIGN_IN_URL@"\n                opened=1\n                ;;\n            "Check Again")\n                echo "Checking the published checksums again"\n                return 0\n                ;;\n            *)\n                echo "Signing in to the network skipped"\n                return 1\n                ;;\n        esac\n    done\n'

# Prints "online", "captive" (a Wi-Fi login page answered) or "offline" (nothing answered),
# so a failed checksum download can be told apart: no connection, a login page, or a
# version that was never released.
# Every request of the scripts goes through _curl: Safari's TLS and HTTP/2 handshake, like the
# app's own requests, with the curl-impersonate the package carries next to the script
# (curl_impersonate.py). macOS's own curl where that doesn't run (macOS 10.15 and older) or can't
# complete the handshake: exit code 35 (TLS handshake), 16 or 92 (HTTP/2). Any other failure (no
# connection, a certificate error, an HTTP error) would be the same with macOS's curl.
# @SAFARI_TLS_ARGUMENTS@: curl_impersonate.safari_tls_shell_arguments().
_CURL_BODY = """    local browserCurl="${pathToScript:h}/@CURL_IMPERSONATE@" exitCode
    if [[ -z $_browserCurlWorks ]]; then
        _browserCurlWorks=0
        if [[ -f $browserCurl && -x $browserCurl ]] && "$browserCurl" --version > /dev/null 2>&1; then
            _browserCurlWorks=1
        else
            echo "Safari's TLS handshake isn't available on this Mac, using macOS's curl" >&2
        fi
    fi
    if (( _browserCurlWorks )); then
        "$browserCurl" @SAFARI_TLS_ARGUMENTS@ "$@"
        exitCode=$?
        if (( exitCode != 35 && exitCode != 16 && exitCode != 92 )); then
            return $exitCode
        fi
        echo "Safari's TLS handshake failed (curl exit code $exitCode), retrying with macOS's curl" >&2
    fi
    /usr/bin/curl "$@"
"""

# @USER_AGENT@: the app's user agent. @SIGN_IN_URL@: Apple's captive network check page.
_INTERNET_STATE_BODY = '    # Apple\'s captive network check page answers "Success" on a working connection, a\n    # Wi-Fi login page answers with its own page instead, and nothing answers offline.\n    local page\n    if ! page=$(_curl --silent --location --max-time 10 --user-agent "@USER_AGENT@" "@SIGN_IN_URL@" 2>/dev/null); then\n        echo "offline"\n    elif print -r -- "$page" | /usr/bin/grep -qi "<TITLE>Success</TITLE>"; then\n        echo "online"\n    else\n        echo "captive"\n    fi\n'

# Prints how to connect this Mac to the internet, for the hardware it has: Wi-Fi (on or
# off), Ethernet (built in or an adapter), both or neither.
_NETWORK_HELP_BODY = '    # Wi-Fi port and its device (en0, en1, ...): "Wi-Fi", or "AirPort" on older macOS\n    local ports wifiDevice hasEthernet=0 help\n    ports=$(/usr/sbin/networksetup -listallhardwareports 2>/dev/null)\n    wifiDevice=$(print -r -- "$ports" | /usr/bin/awk \'/^Hardware Port: (Wi-Fi|AirPort)$/ { getline; print $2; exit }\')\n    # Built-in Ethernet, Thunderbolt or USB Ethernet adapters ("... LAN"), not the Thunderbolt Bridge\n    if print -r -- "$ports" | /usr/bin/grep \'^Hardware Port: \' | /usr/bin/grep -v \'Bridge\' | /usr/bin/grep -qE \'Ethernet|LAN\'; then\n        hasEthernet=1\n    fi\n\n    if [[ -n $wifiDevice ]]; then\n        if /usr/sbin/networksetup -getairportpower "$wifiDevice" 2>/dev/null | /usr/bin/grep -q \': Off$\'; then\n            help="Wi-Fi is turned off. Click the Wi-Fi icon in the menu bar, turn Wi-Fi on and choose your network."\n        else\n            help="Connect this Mac to Wi-Fi: click the Wi-Fi icon in the menu bar and choose your network."\n        fi\n        if (( hasEthernet )); then\n            help+=" Or connect an Ethernet cable from your router to this Mac."\n        fi\n    elif (( hasEthernet )); then\n        help="This Mac has no Wi-Fi it can use right now (on some older Macs, Wi-Fi only works after BridgePatcher\'s root patches). Connect an Ethernet cable from your router to this Mac."\n    else\n        help="This Mac has no Wi-Fi or Ethernet it can use right now. Connect a USB or Thunderbolt Ethernet adapter, or share an iPhone\'s internet connection over USB (Personal Hotspot)."\n    fi\n    print -r -- "$help"\n'

# Asks the logged-in user to connect to the internet when the published checksums couldn't
# be downloaded because the Mac is offline. Argument: "again" after a Check Again that
# didn't help. Returns 0 to check again, 1 when nobody can be asked (the warning follows),
# 2 to install without checking (Install Anyway), 3 to cancel the installation.
# @VERSION@ / @SOURCES@: this version and where official builds are published.
_CONNECT_TO_INTERNET_BODY = '    # \'installer\' on the command line (the app\'s own updater, MDM): nobody to ask\n    if [[ -n $COMMAND_LINE_INSTALL ]]; then\n        return 1\n    fi\n\n    local consoleUser\n    if ! consoleUser=$(_consoleUser); then\n        echo "No logged-in user to help connect to the internet"\n        return 1\n    fi\n\n    local help=$(_networkHelp)\n    echo "No internet connection. $help"\n\n    local answer\n    answer=$(_runAsConsoleUser $consoleUser /usr/bin/osascript - "$help" "$1" 2>/dev/null <<\'APPLESCRIPT\'\non run argv\n    set intro to "The installer needs an internet connection to check that this BridgePatcher package is genuine: it compares it with the checksums published for version @VERSION@."\n    if (item 2 of argv) is "again" then set intro to "Still no internet connection. " & intro\n    set msg to intro & return & return & (item 1 of argv) & return & return & "Then click Check Again, and the installation continues." & return & return & "Install Anyway skips the check. The package could then include malware without anyone noticing: only do that if you built it yourself or downloaded it from @SOURCES@."\n    try\n        set r to display dialog msg with title "No internet connection" buttons {"Cancel Installation", "Install Anyway", "Check Again"} default button "Check Again" cancel button "Cancel Installation" with icon caution giving up after 600\n        if gave up of r then return "cancel"\n        return button returned of r\n    on error\n        return "cancel"\n    end try\nend run\nAPPLESCRIPT\n)\n    case $answer in\n        "Check Again")\n            echo "Checking the published checksums again"\n            return 0\n            ;;\n        "Install Anyway")\n            echo "User chose to install without checking the package (no internet connection)"\n            return 2\n            ;;\n        *)\n            echo "Installation cancelled (no internet connection)"\n            return 3\n            ;;\n    esac\n'

# Prints the first of the given packages (download URLs, newest version first) that is on its
# release and has a valid SHA256 and build attestation, or fails if none is.
# macOS has no tool for the attestation and the installed app may be missing or too old, so
# the app inside this package checks them. It's unpacked without its disk images (about 1 GB),
# which the check doesn't need.
# As the logged-in user, not as root: neither unpacking nor the check needs rights. Only
# reading the package stays with root, the user may not have access to where it is.
# -H: Sigstore keeps its trust root in the home folder.
# Arguments: the logged-in user, the download URLs. Messages go to stderr (the install log).
_NEWEST_VERIFIED_PACKAGE_BODY = """    local consoleUser=$1 appDirectory verifiedUrl
    shift
    if ! appDirectory=$(/usr/bin/sudo -H -u "$consoleUser" /usr/bin/mktemp -d "/private/tmp/bridgepatcher-verify.XXXXXXXXXX"); then
        echo "Couldn't create a folder to check newer versions in" >&2
        return 1
    fi
    /usr/bin/sudo -H -u "$consoleUser" /usr/bin/tar -xOf - "*/Payload" < "$pathToPackage" | /usr/bin/sudo -H -u "$consoleUser" /usr/bin/tar -xf - -C "$appDirectory" --exclude "*.dmg"
    if [[ -x "$appDirectory/@EXECUTABLE_PATH@" ]]; then
        verifiedUrl=$(/usr/bin/sudo -H -u "$consoleUser" "$appDirectory/@EXECUTABLE_PATH@" --newest_verified_package "$@")
    else
        echo "Couldn't unpack BridgePatcher to check newer versions" >&2
    fi
    /usr/bin/sudo -H -u "$consoleUser" /bin/rm -rf "$appDirectory"

    # Only ever one of the given URLs, whatever was printed
    if [[ -z $verifiedUrl ]] || (( ! ${@[(Ie)$verifiedUrl]} )); then
        return 1
    fi
    print -r -- "$verifiedUrl"
"""

# Looks for a release newer than this package in every update channel's repository and,
# if there is one, recommends installing it instead. Returns 0 to go on installing (no
# newer release, the check failed, nobody to ask or "Install Anyway"), 1 to cancel.
# Only stable releases that carry the installer package count, the same releases the
# app's own updater offers by default, and only if the package's SHA256 and build
# attestation are valid (_newestVerifiedPackage). Otherwise a tampered release would be
# recommended over a genuine package. A failed check never blocks the installation.
# @VERSION@: this version. @USER_AGENT@: the app's user agent. @PKG_NAME@: the installer package.
# @ATTESTATION_NAME@: its build attestation.
_CHECK_NEWER_VERSION_BODY = """    # 'installer' on the command line (the app's own updater, MDM): nobody to ask, and
    # the app's updater picks the newest release itself
    if [[ -n $COMMAND_LINE_INSTALL ]]; then
        return 0
    fi

    local consoleUser
    if ! consoleUser=$(_consoleUser); then
        echo "No logged-in user to recommend a newer version to, skipping the check"
        return 0
    fi

    local repo releasesFile found newerVersion
    local -a newerPackages=()
    for repo in $releaseRepos; do
        releasesFile=$(/usr/bin/mktemp) || return 0
        if _curl --fail --silent --location --proto '=https' --max-time 20 --user-agent "@USER_AGENT@" --header "Accept: application/vnd.github+json" --output "$releasesFile" "https://api.github.com/repos/${repo#https://github.com/}/releases?per_page=100" 2>/dev/null; then
            # Parsed with JavaScript for Automation (JSON.parse), never run: prints the
            # stable releases newer than this version that have all the given files.
            found=$(/usr/bin/osascript -l JavaScript - "$releasesFile" "@VERSION@" "@PKG_NAME@" "SHA256SUMS" "@ATTESTATION_NAME@" 2>/dev/null <<'JAVASCRIPT'
ObjC.import("Foundation");
function compareVersions(a, b) {
    var x = a.split("."), y = b.split(".");
    for (var i = 0; i < Math.max(x.length, y.length); i++) {
        var d = Number(x[i] || 0) - Number(y[i] || 0);
        if (d !== 0) return d;
    }
    return 0;
}
function run(argv) {
    var text = $.NSString.stringWithContentsOfFileEncodingError(argv[0], $.NSUTF8StringEncoding, null);
    if (text.isNil()) return "";
    var releases;
    try { releases = JSON.parse(text.js); } catch (e) { return ""; }
    if (!Array.isArray(releases)) return "";
    var numeric = /^[0-9]+([.][0-9]+)*$/;
    return releases.filter(function (r) {
        if (!r || r.draft || r.prerelease || typeof r.tag_name !== "string" || !numeric.test(r.tag_name)) return false;
        return compareVersions(r.tag_name, argv[1]) > 0 && Array.isArray(r.assets) && argv.slice(2).every(function (name) {
            return r.assets.some(function (a) { return a && a.name === name && a.state === "uploaded"; });
        });
    }).map(function (r) { return r.tag_name; }).join("\\n");
}
JAVASCRIPT
)
            for newerVersion in ${(f)found}; do
                # Only a plain version number ever ends up in a URL
                if [[ $newerVersion =~ '^[0-9]+([.][0-9]+)*$' ]]; then
                    newerPackages+=("$newerVersion ${repo}/releases/download/${newerVersion}/@PKG_NAME@")
                fi
            done
        else
            echo "Couldn't look for a newer version in $repo, skipping it"
        fi
        /bin/rm -f "$releasesFile"
    done

    if (( ! $#newerPackages )); then
        echo "No newer version than @VERSION@ found"
        return 0
    fi

    # Newest version first (sorted by number), then only the URLs. No more than three, or the
    # installer could wait for minutes if the connection drops while they're checked.
    newerPackages=(${${(On)newerPackages}[1,3]})
    newerPackages=(${newerPackages#* })
    local newestPackage
    if ! newestPackage=$(_newestVerifiedPackage "$consoleUser" $newerPackages); then
        echo "WARNING: there is a newer version than @VERSION@, but no SHA256 and build attestation could be verified for it, not recommending it"
        return 0
    fi
    local newestVersion=${newestPackage:h:t} newestRepo=${newestPackage%/releases/download/*}

    local releasePage="${newestRepo}/releases/tag/${newestVersion}"
    echo "Newer version available: $newestVersion ($releasePage)"

    local answer
    answer=$(_runAsConsoleUser $consoleUser /usr/bin/osascript - "$newestVersion" 2>/dev/null <<'APPLESCRIPT'
on run argv
    set msg to "This package installs BridgePatcher @VERSION@, but a newer version is available: " & (item 1 of argv) & "." & return & return & "We recommend installing the newer version instead: it may have patched the latest bugs and security vulnerabilities. Click Download Newer Version to open its release page, then download and open " & "@PKG_NAME@" & " there. This installation stops." & return & return & "Install Anyway installs this older version."
    try
        set r to display dialog msg with title "Newer BridgePatcher version available" buttons {"Cancel Installation", "Install Anyway", "Download Newer Version"} default button "Download Newer Version" cancel button "Cancel Installation" with icon caution giving up after 600
        if gave up of r then return "cancel"
        return button returned of r
    on error
        return "cancel"
    end try
end run
APPLESCRIPT
)
    case $answer in
        "Install Anyway")
            echo "User chose to install @VERSION@ instead of the newer $newestVersion"
            return 0
            ;;
        "Download Newer Version")
            # Opened in the user's own browser, as the user, never as root
            echo "Opening $releasePage, installation cancelled"
            _runAsConsoleUser $consoleUser /usr/bin/open "$releasePage"
            return 1
            ;;
        *)
            echo "Installation cancelled (newer version $newestVersion available)"
            return 1
            ;;
    esac
"""


class ZSHFunctions:

    def __init__(self) -> None:
        pass


    def generate_standard_pkg_parameters(self) -> str:
        """
        ZSH variables for standard PackageKit parameters
        """

        _script = ""

        _script += "# MARK: PackageKit Parameters\n"
        _script += "# " + "-" * 27 + "\n\n"

        _script += "pathToScript=$0          # ex. /tmp/PKInstallSandbox.*/Scripts/*/preinstall\n"
        _script += "pathToPackage=$1         # ex. ~/Downloads/Installer.pkg\n"
        _script += "pathToTargetLocation=$2  # ex. '/', '/Applications', etc (depends on pkgbuild's '--install-location' argument)\n"
        _script += "pathToTargetVolume=$3    # ex. '/', '/Volumes/MyVolume', etc\n"
        _script += "pathToStartupDisk=$4     # ex. '/'\n"

        return _script


    def generate_script_remove_file(self) -> str:
        """
        ZSH function to remove files

        Records the result in removedFiles or failedFiles, which the uninstaller reports
        (generate_report_uninstall_result()).
        """

        _script = ""

        _script += "function _removeFile() {\n"
        _script += "    local file=$1\n\n"

        _script += "    if [[ -L \"$file\" ]]; then\n"
        _script += "        echo \"Removing symbolic link: $file\"\n"
        _script += "        /bin/rm -f \"$file\"\n"
        _script += "    elif [[ ! -e \"$file\" ]]; then\n"
        _script += "        return 0\n"
        _script += "    else\n"
        _script += "        echo \"Removing file: $file\"\n"
        _script += "        # Check if file is a directory\n"
        _script += "        if [[ -d \"$file\" ]]; then\n"
        _script += "            /bin/rm -rf \"$file\"\n"
        _script += "        else\n"
        _script += "            /bin/rm -f \"$file\"\n"
        _script += "        fi\n"
        _script += "    fi\n\n"

        _script += "    if [[ -e \"$file\" || -L \"$file\" ]]; then\n"
        _script += "        echo \"Could not remove $file\"\n"
        _script += "        failedFiles+=(\"$file\")\n"
        _script += "    else\n"
        _script += "        removedFiles+=(\"$file\")\n"
        _script += "    fi\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_script_create_parent_directory(self) -> str:
        """
        ZSH function to create parent directory
        """

        _script = ""

        _script += "function _createParentDirectory() {\n"
        _script += "    local file=$1\n\n"

        _script += "    local parentDirectory=\"$(/usr/bin/dirname \"$file\")\"\n\n"

        _script += "    # Check if parent directory exists\n"
        _script += "    if [[ ! -d \"$parentDirectory\" ]]; then\n"
        _script += "        echo \"Creating parent directory: $parentDirectory\"\n"
        _script += "        /bin/mkdir -p \"$parentDirectory\"\n"
        _script += "    fi\n"
        _script += "}\n"

        return _script


    def generate_install_helper_daemon(self) -> str:
        """
        ZSH function to set permissions on the Privileged Helper Tool binary and
        its LaunchDaemon plist (0755 / 0644, no setuid bit) and register the
        on-demand XPC LaunchDaemon with launchd.
        """

        _script = ""

        _script += "function _installHelperDaemon() {\n"
        _script += "    local binaryPath=$1\n"
        _script += "    local plistPath=$2\n"
        _script += f"    local label=\"{HELPER_LABEL}\"\n\n"

        _script += "    if [[ -L \"$binaryPath\" || ! -f \"$binaryPath\" ]]; then\n"
        _script += "        echo \"Refusing to configure symlink or non-regular helper binary: $binaryPath\"\n"
        _script += "        return 1\n"
        _script += "    fi\n"
        _script += "    if [[ -L \"$plistPath\" || ! -f \"$plistPath\" ]]; then\n"
        _script += "        echo \"Refusing to configure symlink or non-regular LaunchDaemon plist: $plistPath\"\n"
        _script += "        return 1\n"
        _script += "    fi\n\n"

        _script += "    echo \"Setting helper daemon permissions: $binaryPath (0755), $plistPath (0644)\"\n"
        _script += "    /usr/sbin/chown root:wheel \"$binaryPath\"\n"
        _script += "    /bin/chmod 0755 \"$binaryPath\"\n"
        _script += "    /usr/sbin/chown root:wheel \"$plistPath\"\n"
        _script += "    /bin/chmod 0644 \"$plistPath\"\n\n"

        _script += "    if [[ $pathToTargetVolume != \"/\" ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        # If this package is being installed by the running helper daemon during an
        # in-app update, booting it out here would terminate /usr/sbin/installer
        # mid-install. Only reload when the daemon is not currently running; a
        # running daemon detects the replaced binary and exits once its reply flushes.
        _script += "    local statusOutput\n"
        _script += "    if ! statusOutput=$(/bin/launchctl print \"system/$label\" 2>/dev/null); then\n"
        _script += "        echo \"Bootstrapping privileged helper daemon: $plistPath\"\n"
        _script += "        /bin/launchctl bootstrap system \"$plistPath\" || return 1\n"
        _script += "    elif print -r -- \"$statusOutput\" | /usr/bin/grep -q \"state = not running\"; then\n"
        _script += "        echo \"Reloading idle privileged helper daemon: $plistPath\"\n"
        _script += "        /bin/launchctl bootout \"system/$label\" 2>/dev/null || true\n"
        _script += "        /bin/launchctl bootstrap system \"$plistPath\" || { /bin/sleep 1; /bin/launchctl bootstrap system \"$plistPath\"; } || return 1\n"
        _script += "    else\n"
        _script += "        echo \"Privileged helper daemon is active; updated binary takes effect once it exits\"\n"
        _script += "    fi\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_unload_helper_daemon(self) -> str:
        """
        ZSH function to unload the Privileged Helper XPC LaunchDaemon before uninstalling.
        """

        _script = ""

        _script += "function _unloadHelperDaemon() {\n"
        _script += f"    local label=\"{HELPER_LABEL}\"\n"
        _script += "    if [[ $pathToTargetVolume != \"/\" ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n"
        _script += "    /bin/launchctl bootout \"system/$label\" 2>/dev/null || true\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_cleanup_stale_update_staging_dirs(self) -> str:
        """
        ZSH function to remove leftover update-pkg-* staging directories from prior
        in-app updates without touching the directory containing the active package.
        """

        _script = ""

        _script += "function _cleanupStaleUpdateStagingDirs() {\n"
        _script += "    if [[ $pathToTargetVolume != \"/\" ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        _script += "    local stateDir=\"/var/db/com.bridgepatcher.bridgepatcher\"\n"
        _script += "    if [[ -L \"$stateDir\" || ! -d \"$stateDir\" ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        _script += "    local stateUid stateMode\n"
        _script += "    stateUid=$(/usr/bin/stat -f %u \"$stateDir\" 2>/dev/null) || return 0\n"
        _script += "    stateMode=$(/usr/bin/stat -f %Lp \"$stateDir\" 2>/dev/null) || return 0\n"
        _script += "    if [[ \"$stateUid\" != \"0\" ]] || ! print -r -- \"$stateMode\" | /usr/bin/grep -qE '^[0-7]{3,4}$' || (( (8#$stateMode & 8#022) != 0 )); then\n"
        _script += "        echo \"Skipping update staging cleanup: $stateDir is not root-only\"\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        _script += "    local activePkgDir=\"\"\n"
        _script += "    if [[ -n \"$pathToPackage\" ]]; then\n"
        _script += "        activePkgDir=\"${pathToPackage:h:A}\"\n"
        _script += "    fi\n\n"

        _script += "    local entry name entryUid\n"
        _script += "    for entry in \"$stateDir\"/update-pkg-*(N); do\n"
        _script += "        name=\"${entry:t}\"\n"
        _script += "        print -r -- \"$name\" | /usr/bin/grep -qE '^update-pkg-[0-9a-f]{24}$' || continue\n"
        _script += "        [[ ! -L \"$entry\" && -d \"$entry\" ]] || continue\n"
        _script += "        [[ -n \"$activePkgDir\" && \"${entry:A}\" == \"$activePkgDir\" ]] && continue\n"
        _script += "        entryUid=$(/usr/bin/stat -f %u \"$entry\" 2>/dev/null) || continue\n"
        _script += "        [[ \"$entryUid\" == \"0\" ]] || continue\n"
        _script += "        echo \"Cleaning up stale update staging directory: $entry\"\n"
        _script += "        /bin/rm -rf -- \"$entry\"\n"
        _script += "    done\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_create_alias(self) -> str:
        """
        ZSH function to create alias
        """

        _script = ""

        _script += "function _createAlias() {\n"
        _script += "    local mainPath=$1\n"
        _script += "    local aliasPath=$2\n\n"

        _script += "    if [[ -L \"$aliasPath\" ]]; then\n"
        _script += "        echo \"Removing old symbolic link: $aliasPath\"\n"
        _script += "        /bin/rm -f \"$aliasPath\"\n"
        _script += "    elif [[ -e \"$aliasPath\" ]]; then\n"
        _script += "        echo \"Removing old file: $aliasPath\"\n"
        _script += "        /bin/rm -rf \"$aliasPath\"\n"
        _script += "    fi\n\n"

        _script += "    # Create symbolic link\n"
        _script += "    echo \"Creating symbolic link: $aliasPath\"\n"
        _script += "    /bin/ln -s \"$mainPath\" \"$aliasPath\"\n"
        _script += "}\n"

        return _script


    def generate_start_patching(self) -> str:
        """
        ZSH function to start patching
        """

        _script = ""

        _script += "function _startPatching() {\n"
        _script += "    local executable=$1\n"
        _script += "    local logPath\n"
        _script += "    logPath=$(_logFile) || return 1\n\n"

        _script += "    # Start patching (logPath is created safely via mktemp under /var/log)\n"
        _script += "    \"$executable\" \"--patch_sys_vol\" > \"$logPath\" 2>&1\n"
        _script += "}\n"

        return _script


    def generate_log_file(self) -> str:
        """
        ZSH function to generate a root-owned log file safely under /var/log
        """

        _script = ""

        _script += "function _logFile() {\n"
        _script += "    local stamp=$(/bin/date +\"%Y_%m_%d_%H_%M_%S\")\n"
        _script += "    /usr/bin/mktemp \"/var/log/BridgePatcher-AutoPatcher-Log-${stamp}.XXXXXX\"\n"
        _script += "}\n"

        return _script


    def generate_fix_settings_file_permission(self) -> str:
        """
        ZSH function to fix settings file permission without following symlinks
        or leaving the file world-writable
        """

        _script = ""

        _script += "function _fixSettingsFilePermission() {\n"
        _script += f"    local settingsPath=\"$pathToTargetVolume/Users/Shared/{global_settings.SETTINGS_FILE_NAME}\"\n\n"

        _script += "    if [[ -L \"$settingsPath\" || ! -f \"$settingsPath\" ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        _script += "    echo \"Fixing settings file permissions: $settingsPath\"\n"
        _script += "    /bin/chmod 600 \"$settingsPath\"\n"
        _script += "    local consoleUID=$(/usr/bin/stat -f %u /dev/console 2>/dev/null)\n"
        _script += "    if [[ -n \"$consoleUID\" && \"$consoleUID\" != \"0\" ]]; then\n"
        _script += "        /usr/sbin/chown \"$consoleUID\" \"$settingsPath\"\n"
        _script += "    fi\n"

        _script += "}\n"

        return _script


    def generate_reboot(self) -> str:
        """
        ZSH function to reboot
        """

        _script = ""

        _script += "function _reboot() {\n"
        _script += "    /sbin/reboot\n"
        _script += "}\n"

        return _script


    def generate_prewarm_gatekeeper(self) -> str:
        """
        ZSH function to prewarm Gatekeeper
        """

        _script = ""

        _script += "function _prewarmGatekeeper() {\n"
        _script += "    local appPath=$1\n\n"

        _script += "    # Check if /usr/bin/gktool exists\n"
        _script += "    if [[ ! -e /usr/bin/gktool ]]; then\n"
        _script += "        echo \"Host doesn't support Gatekeeper prewarming, skipping...\"\n"
        _script += "        return\n"
        _script += "    fi\n\n"

        _script += "    echo \"Prewarming Gatekeeper for application: $appPath\"\n"
        _script += "    /usr/bin/gktool scan $appPath\n"
        _script += "}\n"

        return _script


    def generate_clean_launch_service(self) -> str:
        """
        ZSH function to clean Launch Service
        """

        _script = ""

        _script += "function _cleanLaunchService() {\n"
        _script += f"    local domain=\"{NEW_DOMAIN}\"\n"
        _script += f"    local legacyDomain=\"{LEGACY_DOMAIN}\"\n"
        _script += f"    local dortaniaDomain=\"{DORTANIA_DOMAIN}\"\n"
        _script += f"    local ourApp=\"{constants.APP_BUNDLE_NAME}\"\n"
        _script += f"    local ourLegacyApp=\"{constants.LEGACY_APP_BUNDLE_NAME}\"\n\n"

        _script += "    # Iterate over launch agents and daemons\n"
        _script += "    for launchServiceVariant in \"$pathToTargetVolume/Library/LaunchAgents\" \"$pathToTargetVolume/Library/LaunchDaemons\"; do\n"
        _script += "        # Check if directory exists\n"
        _script += "        if [[ ! -d $launchServiceVariant ]]; then\n"
        _script += "            continue\n"
        _script += "        fi\n\n"

        _script += "        # Our own launch services. Globbed rather than parsed out of\n"
        _script += "        # `ls` output, so filenames cannot be split on whitespace.\n"
        _script += "        for launchServicePath in \"$launchServiceVariant\"/$domain*.plist(N); do\n"
        _script += "            _removeFile \"$launchServicePath\"\n"
        _script += "        done\n\n"

        _script += "        # Installs from before the rename used Dortania's filenames for\n"
        _script += "        # our services. Only remove the ones whose ProgramArguments point\n"
        _script += "        # at our app, so a side-by-side Dortania install keeps its own.\n"
        _script += "        for launchServicePath in \"$launchServiceVariant\"/$dortaniaDomain*.plist(N); do\n"
        _script += "            local program=$(/usr/libexec/PlistBuddy -c \"Print :ProgramArguments:0\" \"$launchServicePath\" 2>/dev/null)\n"
        _script += "            if [[ $program == *$ourApp* || $program == *$ourLegacyApp* ]]; then\n"
        _script += "                echo \"Removing legacy launch service: $launchServicePath\"\n"
        _script += "                _removeFile \"$launchServicePath\"\n"
        _script += "            fi\n"
        _script += "        done\n"
        _script += "    done\n"
        _script += "}\n"

        return _script


    def generate_migrate_launch_services(self) -> str:
        """
        ZSH function to point existing launch services at the renamed app

        The auto-patch, macos-update and os-caching services are written by the
        app itself (sys_patch/auto_patcher/install.py), not by this package, so
        installs from before the rename still have them pointing at
        OpenCore-Patcher-T2.app/Contents/MacOS/OpenCore-Patcher-T2. That bundle is
        removed by the preinstall script, which would leave launchd with nothing to
        exec until root patches were installed again. Only services whose program
        is exactly one of the old executables are touched.

        The same goes for services of installs from before the install directory
        was renamed to BridgePatcher: their program is still the executable under
        the old directory, which the preinstall script removes as well.
        """

        _script = ""

        _script += "function _migrateLaunchServices() {\n"
        _script += f"    local domain=\"{NEW_DOMAIN}\"\n"
        _script += "    local -a legacyBinaries=(\n"
        for _path in LEGACY_EXECUTABLE_PATHS:
            _script += f"        \"/{_path}\"\n"
        _script += "    )\n"
        _script += f"    local newBinary=\"/{EXECUTABLE_PATH}\"\n\n"
        _script += "    for launchServiceVariant in \"$pathToTargetVolume/Library/LaunchAgents\" \"$pathToTargetVolume/Library/LaunchDaemons\"; do\n"
        _script += "        if [[ ! -d $launchServiceVariant ]]; then\n"
        _script += "            continue\n"
        _script += "        fi\n\n"

        _script += "        for launchServicePath in \"$launchServiceVariant\"/$domain*.plist(N); do\n"
        _script += "            # Never write through a symlink as root\n"
        _script += "            if [[ -L $launchServicePath ]]; then\n"
        _script += "                continue\n"
        _script += "            fi\n"
        _script += "            local program=$(/usr/libexec/PlistBuddy -c \"Print :ProgramArguments:0\" \"$launchServicePath\" 2>/dev/null)\n"
        _script += "            if (( ! ${legacyBinaries[(Ie)$program]} )); then\n"
        _script += "                continue\n"
        _script += "            fi\n"
        _script += "            echo \"Pointing launch service at the renamed app: $launchServicePath\"\n"
        _script += "            /usr/bin/plutil -replace ProgramArguments.0 -string \"$newBinary\" \"$launchServicePath\"\n"
        _script += "            /usr/sbin/chown root:wheel \"$launchServicePath\"\n"
        _script += "            /bin/chmod 644 \"$launchServicePath\"\n"
        _script += "        done\n"
        _script += "    done\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_migrate_legacy_install_directory(self) -> str:
        """
        ZSH function (preinstall) moving installs out of the install directory
        used before the rename to BridgePatcher (LEGACY_INSTALL_DIRECTORY)

        The package installs into the new directory; the copy in the old one is
        removed here. If the old directory still held a real app, this install is
        the update that moves it: the directory is kept for now, so the postinstall
        script can leave a link to the new location in it (see
        generate_link_legacy_install_directory()). If it only holds such links, they
        are from that earlier move and are removed together with the directory.
        """

        _script = ""

        _script += "function _migrateLegacyInstallDirectory() {\n"
        _script += f"    local legacyDirectory=\"$pathToTargetVolume/{LEGACY_INSTALL_DIRECTORY}\"\n\n"

        _script += "    if [[ -L $legacyDirectory || ! -d $legacyDirectory ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        _script += "    local bundle moving=0\n"
        _script += f"    for bundle in \"$legacyDirectory/{constants.APP_BUNDLE_NAME}\" \"$legacyDirectory/{constants.LEGACY_APP_BUNDLE_NAME}\"; do\n"
        _script += "        if [[ -d $bundle && ! -L $bundle ]]; then\n"
        _script += "            moving=1\n"
        _script += "        fi\n"
        _script += "        _removeFile \"$bundle\"\n"
        _script += "    done\n\n"

        _script += "    if (( moving )); then\n"
        _script += f"        echo \"Moving the app to /{_INSTALL_DIRECTORY}\"\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        _script += "    # rmdir refuses non-empty directories, so nothing else in it is touched\n"
        _script += "    /bin/rmdir \"$legacyDirectory\" 2>/dev/null && echo \"Removed legacy install directory: $legacyDirectory\"\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_link_legacy_install_directory(self) -> str:
        """
        ZSH function (postinstall) linking the app in the old install directory to
        the new one, only while generate_migrate_legacy_install_directory() kept that
        directory (i.e. during the update that moves the app)

        The built-in updater of the build being replaced checks for
        <its install directory>/BridgePatcher.app to decide whether the update
        succeeded, and launches the new version from there. Without this link it
        would report a failed update. The next update removes the link and the
        old directory.
        """

        _script = ""

        _script += "function _linkLegacyInstallDirectory() {\n"
        _script += f"    local legacyDirectory=\"$pathToTargetVolume/{LEGACY_INSTALL_DIRECTORY}\"\n"
        _script += f"    local linkPath=\"$legacyDirectory/{constants.APP_BUNDLE_NAME}\"\n\n"

        _script += "    if [[ -L $legacyDirectory || ! -d $legacyDirectory || -e $linkPath ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n"
        _script += "    echo \"Creating link for the previous version's updater: $linkPath\"\n"
        _script += f"    /bin/ln -sfh \"{LEGACY_DIRECTORY_LINK_TARGET}\" \"$linkPath\"\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_clean_legacy_helper(self) -> str:
        """
        ZSH function to clean up the pre-rename Privileged Helper Tool.

        The helper moved to its own path in 8c11f87, but installs from before that
        leave the old one behind as an orphaned setuid-root binary. It cannot simply
        be deleted: Dortania's patcher installs the same file at the same location,
        so remove it only when their app is absent.
        """

        _script = ""

        _script += "function _cleanLegacyHelper() {\n"
        _script += f"    local legacyHelper=\"$pathToTargetVolume/Library/PrivilegedHelperTools/{LEGACY_DOMAIN}.privileged-helper\"\n"
        _script += "    local dortaniaApp=\"$pathToTargetVolume/Library/Application Support/Dortania/OpenCore-Patcher.app\"\n"
        _script += "    local oldPht=\"$pathToTargetVolume/Library/PrivilegedHelperTools/io.github.bridgepatcher.privileged-helper\"\n\n"
        _script += "    if [[ ! -e $legacyHelper ]]; then\n"
        _script += "        return\n"
        _script += "    fi\n\n"
        _script += "    # remove the old pre-release helper tool\n"
        _script += "    if [[ -e $oldPht ]]; then\n"
        _script += "        _removeFile \"$oldPht\"\n"
        _script += "    fi\n\n"
        _script += "    if [[ -e $dortaniaApp ]]; then\n"
        _script += "        echo \"Leaving legacy helper in place, Dortania's patcher is installed\"\n"
        _script += "        return\n"
        _script += "    fi\n\n"

        _script += "    echo \"Removing legacy helper: $legacyHelper\"\n"
        _script += "    _removeFile \"$legacyHelper\"\n"
        _script += "}\n"

        return _script


    def generate_clean_legacy_install_location(self) -> str:
        """
        ZSH function to clean up the pre-move install location.

        The app used to install to /Library/Application Support/Dortania, the same
        directory Dortania's patcher uses, and the helper used the
        com.albert-mueller.opencore-legacy-patcher identifier. Both moved; remove
        our copies from the old locations. Every path in legacyFilesToRemove is
        one only this fork ever writes, so nothing of Dortania's is touched, and
        the Dortania directory itself is only removed once it is empty.
        """

        _script = ""

        _script += "function _cleanLegacyInstallLocation() {\n"
        _script += "    for file in $legacyFilesToRemove; do\n"
        _script += "        _removeFile \"$pathToTargetVolume/$file\"\n"
        _script += "    done\n\n"

        _script += "    # rmdir refuses non-empty directories, so a Dortania install stays intact\n"
        _script += "    /bin/rmdir \"$pathToTargetVolume/Library/Application Support/Dortania\" 2>/dev/null\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_clean_user_data(self) -> str:
        """
        ZSH function to remove what the app stores for each user (logs, macOS'
        per-app data under its bundle identifier) and its logs in /Users/Shared.

        Runs as root over folders the users own, so every removal inside a home
        folder runs as that home's owner: a symlink planted in ~/Library can then
        only point rm at files that user could delete anyway.
        """

        _script = ""

        _script += "function _cleanUserData() {\n"
        _script += "    # Logs written while no home folder was available (installer environment, root)\n"
        _script += f"    for logFile in \"$pathToTargetVolume/Users/Shared\"/{constants.APP_NAME}_*.log(N); do\n"
        _script += "        _removeFile \"$logFile\"\n"
        _script += "    done\n\n"

        _script += "    local home owner userFile\n"
        _script += "    for home in \"$pathToTargetVolume/Users\"/*(N/); do\n"
        _script += "        [[ ${home:t} == Shared ]] && continue\n"
        _script += "        owner=$(/usr/bin/stat -f %u \"$home\") || continue\n"
        _script += "        (( owner == 0 )) && continue\n\n"

        _script += "        for userFile in $userFilesToRemove; do\n"
        _script += "            if [[ -e \"$home/$userFile\" || -L \"$home/$userFile\" ]]; then\n"
        _script += "                echo \"Removing user file: $home/$userFile\"\n"
        _script += "                if /usr/bin/sudo -u \"#$owner\" /bin/rm -rf -- \"$home/$userFile\"; then\n"
        _script += "                    removedFiles+=(\"$home/$userFile\")\n"
        _script += "                else\n"
        _script += "                    echo \"Could not remove $home/$userFile\"\n"
        _script += "                    failedUserFiles+=(\"$home/$userFile\")\n"
        _script += "                fi\n"
        _script += "            fi\n"
        _script += "        done\n\n"

        _script += "        # Only removed once empty, so nothing else in it is touched\n"
        _script += f"        /usr/bin/sudo -u \"#$owner\" /bin/rmdir -- \"$home/{USER_LOG_PARENT_DIRECTORY}\" 2>/dev/null\n"
        _script += "    done\n\n"

        _script += "    # Install directory and its parent, once the app is gone and they're empty\n"
        _script += f"    /bin/rmdir \"$pathToTargetVolume/{_INSTALL_DIRECTORY}\" 2>/dev/null\n"
        _script += f"    /bin/rmdir \"$pathToTargetVolume/{_INSTALL_PARENT_DIRECTORY}\" 2>/dev/null\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_preinstall_main(self) -> str:
        """
        ZSH function for preinstall's main
        """

        _script = ""

        _script += "function _main() {\n"
        _script += "    _cleanLegacyHelper\n"
        _script += "    _cleanLegacyInstallLocation\n"
        _script += "    _migrateLegacyInstallDirectory\n"
        _script += "    for file in $filesToRemove; do\n"
        _script += "        _removeFile $pathToTargetVolume/$file\n"
        _script += "        _createParentDirectory $pathToTargetVolume/$file\n"
        _script += "    done\n"
        _script += "}\n"

        return _script


    def _version_and_sources(self) -> tuple:
        """
        This version, the update channels' repositories and where official builds are published
        """
        version = constants.Constants().patcher_version
        repos = [channel["repo"].rstrip("/") for channel in constants.Constants().update_channels.values()]
        sources = " or ".join(repo.replace("https://", "") for repo in repos)
        return version, repos, sources


    def generate_verify_package(self, nightly: bool = False) -> str:
        """
        ZSH function that checks the installer's SHA256 against the checksums published on
        the release of this version (SHA256SUMS) in every update channel's
        repository. If it matches none, the user has to confirm the install in a warning
        dialog; cancelling makes the preinstall script, and so the installation, fail.

        A nightly build is never published on a release, so it has no checksum to match:
        it warns that it's an untested, unverified nightly build instead.
        """
        version, repos, sources = self._version_and_sources()

        _script = ""
        _script += "function _verifyPackage() {\n"
        if nightly:
            _script += _VERIFY_NIGHTLY_BODY.replace("@VERSION@", version).replace("@SOURCES@", sources)
        else:
            _script += "    local -a checksumUrls=(\n"
            for repo in repos:
                _script += f"        \"{repo}/releases/download/{version}/SHA256SUMS\"\n"
            _script += "    )\n"
            _script += _VERIFY_BODY.replace("@VERSION@", version).replace("@SOURCES@", sources).replace("@USER_AGENT@", network_handler.USER_AGENT)
        _script += "}\n"

        return _script


    def generate_verify_uninstaller(self, nightly: bool = False) -> str:
        """
        ZSH functions that check the uninstaller's own package: its SHA256 like the
        installer (generate_verify_package()), then its build attestation. If either
        doesn't verify, the user has to confirm uninstalling in a warning dialog.

        This only helps with a genuine package that was damaged or belongs to another
        version: a forged uninstaller wouldn't contain this check.
        """
        version, _, sources = self._version_and_sources()

        _script = "\n".join([
            self.generate_sign_in_to_network(),
            self.generate_connect_to_internet(),
            self.generate_confirm_unverified_package(),
            self.generate_verify_package(nightly=nightly),
        ])
        for installer_text, uninstaller_text in _UNINSTALLER_WORDING.items():
            _script = _script.replace(installer_text.replace("@VERSION@", version), uninstaller_text.replace("@VERSION@", version))

        _script += "\n"
        _script += "function _verifyAttestation() {\n"
        _script += _VERIFY_ATTESTATION_BODY.replace("@MAIN_APP_PATH@", MAIN_APP_PATH).replace("@EXECUTABLE_PATH@", EXECUTABLE_PATH).replace("@VERSION@", version).replace("@SOURCES@", sources)
        _script += "}\n"

        return _script


    def generate_curl(self) -> str:
        """
        ZSH function _curl: curl with Safari's TLS and HTTP/2 handshake where possible (see _CURL_BODY)
        """
        _script = ""
        _script += "function _curl() {\n"
        _script += _CURL_BODY.replace("@CURL_IMPERSONATE@", curl_impersonate.BINARY_NAME).replace("@SAFARI_TLS_ARGUMENTS@", curl_impersonate.safari_tls_shell_arguments())
        _script += "}\n"
        return _script


    def generate_console_user_functions(self) -> str:
        """
        ZSH functions to find the logged-in user and run a command as them
        """
        return _CONSOLE_USER_FUNCTIONS


    def generate_sign_in_to_network(self) -> str:
        """
        ZSH function that lets the user sign in to the network when a Wi-Fi login page
        answered instead of the published checksums: it opens the login page in the
        user's browser and checks again once they're signed in, so the installation
        continues instead of failing the check.
        """
        _script = ""
        _script += "function _signInToNetwork() {\n"
        _script += _SIGN_IN_TO_NETWORK_BODY.replace("@SIGN_IN_URL@", SIGN_IN_URL)
        _script += "}\n"

        return _script


    def generate_connect_to_internet(self) -> str:
        """
        ZSH functions for a Mac without internet: _internetState tells offline, a Wi-Fi
        login page and online apart, _networkHelp says how to connect for the Mac's Wi-Fi
        and Ethernet hardware, and _connectToInternet asks the user to connect and check
        again, install anyway or cancel.
        """
        version, _, sources = self._version_and_sources()

        _script = ""
        _script += "function _internetState() {\n"
        _script += _INTERNET_STATE_BODY.replace("@USER_AGENT@", network_handler.USER_AGENT).replace("@SIGN_IN_URL@", SIGN_IN_URL)
        _script += "}\n\n"
        _script += "function _networkHelp() {\n"
        _script += _NETWORK_HELP_BODY
        _script += "}\n\n"
        _script += "function _connectToInternet() {\n"
        _script += _CONNECT_TO_INTERNET_BODY.replace("@VERSION@", version).replace("@SOURCES@", sources)
        _script += "}\n"

        return _script


    def generate_confirm_unverified_package(self) -> str:
        """
        ZSH function that asks the logged-in user whether to install a package that
        couldn't be verified. Returns 1 (cancel) unless they choose "Install Anyway".
        """
        _script = ""
        _script += "function _confirmUnverifiedPackage() {\n"
        _script += _CONFIRM_UNVERIFIED_BODY
        _script += "}\n"

        return _script


    def generate_check_newer_version(self) -> str:
        """
        ZSH functions that look for a release newer than this package in every update
        channel's repository. If there is one with a valid SHA256 and build attestation,
        the user is recommended to install it instead and can download it, install this
        version anyway or cancel.
        """
        version, repos, _ = self._version_and_sources()

        _script = ""
        _script += "function _newestVerifiedPackage() {\n"
        _script += _NEWEST_VERIFIED_PACKAGE_BODY.replace("@EXECUTABLE_PATH@", EXECUTABLE_PATH)
        _script += "}\n\n"
        _script += "function _checkNewerVersion() {\n"
        _script += "    local -a releaseRepos=(\n"
        for repo in repos:
            _script += f"        \"{repo}\"\n"
        _script += "    )\n\n"
        _script += _CHECK_NEWER_VERSION_BODY.replace("@VERSION@", version).replace("@USER_AGENT@", network_handler.USER_AGENT).replace("@PKG_NAME@", constants.INSTALLER_PKG_NAME).replace("@ATTESTATION_NAME@", attestation.bundle_name(constants.INSTALLER_PKG_NAME))
        _script += "}\n"

        return _script


    def generate_load_update_check_agent(self) -> str:
        """
        ZSH function to load or reload the background update check for the logged-in user

        LaunchAgents in /Library/LaunchAgents are only picked up at the next login,
        so without this the first background check would wait until then. When the
        agent is already loaded and idle, it is reloaded (bootout + bootstrap) so
        launchd refreshes its Background Task Management launch constraint for the
        newly installed binary's CDHash (private-CA builds use CDHash-pinned LWCRs,
        which AMFI enforces with CODESIGNING 4 when SIP is enabled). If the agent
        is currently active (for example an older build running an in-process
        background update), leave it alone so the installing process is not killed
        mid-update.
        """

        _script = ""

        _script += "function _loadUpdateCheckAgent() {\n"
        _script += f"    local label=\"{NEW_DOMAIN}.update-check\"\n"
        _script += "    local agentPath=\"$pathToTargetVolume/Library/LaunchAgents/$label.plist\"\n\n"

        _script += "    if [[ $pathToTargetVolume != \"/\" || ! -f $agentPath ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        _script += "    /usr/sbin/chown root:wheel \"$agentPath\"\n"
        _script += "    /bin/chmod 644 \"$agentPath\"\n\n"

        _script += "    local consoleUID=$(/usr/bin/stat -f %u /dev/console 2>/dev/null)\n"
        _script += "    if [[ -z $consoleUID || $consoleUID == 0 ]]; then\n"
        _script += "        echo \"No user logged in, update check starts at the next login\"\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        # Reload when loaded and idle so launchd refreshes the BTM launch constraint
        # (CDHash-pinned LWCR for private-CA builds) for the new binary. Skip bootout
        # while active so an older build's in-process background update is not killed
        # before it finishes and relaunches.
        _script += "    local statusOutput\n"
        _script += "    if ! statusOutput=$(/bin/launchctl print \"gui/$consoleUID/$label\" 2>/dev/null); then\n"
        _script += "        echo \"Loading update check for UID $consoleUID\"\n"
        _script += "        /bin/launchctl bootstrap \"gui/$consoleUID\" \"$agentPath\" 2>/dev/null || echo \"Failed to load the update check, it starts at the next login\"\n"
        _script += "    elif print -r -- \"$statusOutput\" | /usr/bin/grep -q \"state = not running\"; then\n"
        _script += "        echo \"Reloading idle update check for UID $consoleUID\"\n"
        _script += "        /bin/launchctl bootout \"gui/$consoleUID/$label\" 2>/dev/null || true\n"
        _script += "        /bin/launchctl bootstrap \"gui/$consoleUID\" \"$agentPath\" 2>/dev/null || { /bin/sleep 1; /bin/launchctl bootstrap \"gui/$consoleUID\" \"$agentPath\" 2>/dev/null; } || echo \"Failed to load the update check, it starts at the next login\"\n"
        _script += "    else\n"
        _script += "        echo \"Update check is active for UID $consoleUID; leaving it running\"\n"
        _script += "    fi\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_unload_update_check_agent(self) -> str:
        """
        ZSH function to stop the background update check before uninstalling,
        so launchd doesn't keep a job for a binary that is about to be removed
        """

        _script = ""

        _script += "function _unloadUpdateCheckAgent() {\n"
        _script += f"    local label=\"{NEW_DOMAIN}.update-check\"\n"
        _script += "    if [[ $pathToTargetVolume != \"/\" ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n"
        _script += "    local consoleUID=$(/usr/bin/stat -f %u /dev/console 2>/dev/null)\n"
        _script += "    if [[ -n $consoleUID && $consoleUID != 0 ]]; then\n"
        _script += "        /bin/launchctl bootout \"gui/$consoleUID/$label\" 2>/dev/null\n"
        _script += "    fi\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_check_system_change(self) -> str:
        """
        ZSH function that returns 1 while BridgePatcher is root patching or installing
        OpenCore: the installer and uninstaller close the app, which must not happen
        halfway through

        The process changing the system keeps the lock file open for as long as it holds
        the lock (support/system_lock.py), and nothing else does.
        """

        _script = ""

        _script += "function _checkSystemChange() {\n"
        _script += f"    local lockFile=\"{system_lock.LOCK_FILE}\"\n"
        _script += "    if [[ $pathToTargetVolume != \"/\" || ! -e $lockFile ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n"
        _script += "    if [[ -z $(/usr/sbin/lsof -t -- \"$lockFile\" 2>/dev/null) ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        _script += "    echo \"BridgePatcher is root patching or installing OpenCore right now, not uninstalling\"\n"
        _script += "    local consoleUser\n"
        _script += "    if [[ -z $COMMAND_LINE_INSTALL ]] && consoleUser=$(_consoleUser); then\n"
        _script += "        _runAsConsoleUser $consoleUser /usr/bin/osascript -e 'display alert \"BridgePatcher is busy\" message \"BridgePatcher is root patching or installing OpenCore right now. Wait until it is done, then run the uninstaller again.\" as warning giving up after 600' >/dev/null 2>&1\n"
        _script += "    fi\n"
        _script += "    return 1\n"
        _script += "}\n"

        return _script


    def generate_confirm_quit_app(self) -> str:
        """
        ZSH functions that ask the logged-in user to quit BridgePatcher if it is open.
        _confirmQuitApp returns 1 (stop uninstalling) unless they choose "Quit BridgePatcher".
        """
        _script = ""
        _script += "function _appIsOpen() {\n"
        _script += _APP_IS_OPEN_BODY.replace("@GUI_LOCK@", GUI_LOCK_FILE)
        _script += "}\n\n"
        _script += "function _confirmQuitApp() {\n"
        _script += _CONFIRM_QUIT_APP_BODY.replace("@PROCESS_NAME@", constants.APP_EXECUTABLE_NAME)
        _script += "}\n"

        return _script


    def generate_quit_app(self) -> str:
        """
        ZSH function to close BridgePatcher (the app and its background processes)
        before uninstalling, or before installing if the user agreed to quit it

        Any process still running creates the settings file again the next time it reads
        a setting (global_settings.py), after the uninstaller already removed it.
        """

        _script = ""

        _script += "function _quitApp() {\n"
        _script += f"    local processName=\"{constants.APP_EXECUTABLE_NAME}\"\n"
        _script += "    if [[ $pathToTargetVolume != \"/\" ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n"
        _script += "    /usr/bin/pkill -x \"$processName\" || return 0\n"
        _script += "    echo \"Closing $processName\"\n\n"

        _script += "    local attempt\n"
        _script += "    for attempt in {1..10}; do\n"
        _script += "        /usr/bin/pgrep -x \"$processName\" >/dev/null || return 0\n"
        _script += "        /bin/sleep 0.5\n"
        _script += "    done\n"
        _script += "    echo \"$processName did not close, stopping it\"\n"
        _script += "    /usr/bin/pkill -9 -x \"$processName\"\n"
        _script += "    /bin/sleep 1\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_close_open_app(self) -> str:
        """
        ZSH functions that keep the installer from replacing BridgePatcher while it is
        open: the user has to quit it or cancel the installation. The app's own updater
        isn't affected.
        """
        _script = "\n".join([
            self.generate_check_system_change(),
            self.generate_confirm_quit_app(),
            self.generate_quit_app(),
        ])
        for uninstaller_text, installer_text in _INSTALLER_WORDING.items():
            _script = _script.replace(uninstaller_text, installer_text)

        _script += "\n"
        _script += "function _closeOpenApp() {\n"
        _script += _CLOSE_OPEN_APP_BODY
        _script += "}\n"

        return _script


    def generate_clean_legacy_settings(self) -> str:
        """
        ZSH function to remove the settings of legacy installs (LEGACY_SETTINGS_PATH,
        LEGACY_USER_SETTINGS)

        Dortania's app uses the same files, so they are only removed when it is absent.
        The ones in home folders are handed to _cleanUserData, which removes them with
        the rights of the user they belong to.
        """

        _script = ""

        _script += "function _cleanLegacySettings() {\n"
        _script += "    local dortaniaApp\n"
        _script += "    for dortaniaApp in \"$pathToTargetVolume/Library/Application Support/Dortania/OpenCore-Patcher.app\" \"$pathToTargetVolume/Applications/OpenCore-Patcher.app\"; do\n"
        _script += "        if [[ -e $dortaniaApp ]]; then\n"
        _script += "            echo \"Keeping legacy settings, still used by $dortaniaApp\"\n"
        _script += "            return 0\n"
        _script += "        fi\n"
        _script += "    done\n\n"

        _script += f"    _removeFile \"$pathToTargetVolume/{LEGACY_SETTINGS_PATH}\"\n"
        _script += "    userFilesToRemove+=(\n"
        for _file in LEGACY_USER_SETTINGS:
            _script += f"        \"{_file}\"\n"
        _script += "    )\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_postinstall_main(self, is_autopkg: bool = False) -> str:
        """
        ZSH function for postinstall's main
        """

        _script = ""

        _script += "function _main() {\n"
        _script += "    _installHelperDaemon \"$pathToTargetVolume/$helperPath\" \"$pathToTargetVolume/$helperPlistPath\"\n"
        _script += "    _cleanupStaleUpdateStagingDirs\n"
        _script += "    _createAlias \"$pathToTargetVolume/$mainAppPath\" \"$pathToTargetVolume/$shimAppPath\"\n"
        _script += "    _linkLegacyInstallDirectory\n"
        _script += "    _migrateLaunchServices\n"
        _script += "    _prewarmGatekeeper \"$pathToTargetVolume/$mainAppPath\"\n"
        _script += "    _loadUpdateCheckAgent\n"
        if is_autopkg:
            _script += "    _startPatching \"$pathToTargetVolume/$executablePath\"\n"
            _script += "    _fixSettingsFilePermission\n"
            _script += "    _reboot\n"
        _script += "}\n"

        return _script


    def generate_report_uninstall_result(self) -> str:
        """
        ZSH function that returns 1 if there was nothing to uninstall or part of
        BridgePatcher couldn't be removed, so the Installer doesn't report a success
        """
        return "function _reportUninstallResult() {\n" + _REPORT_UNINSTALL_RESULT_BODY + "}\n"


    def generate_uninstall_main(self) -> str:
        """
        ZSH function for uninstall's main
        """

        _script = ""

        _script += "function _main() {\n"
        _script += "    _unloadHelperDaemon\n"
        _script += "    _unloadUpdateCheckAgent\n"
        _script += "    _quitApp\n"
        _script += "    _cleanLaunchService\n"
        _script += "    _cleanLegacyHelper\n"
        _script += "    _cleanLegacyInstallLocation\n"
        _script += "    for file in $filesToRemove; do\n"
        _script += "        _removeFile $pathToTargetVolume/$file\n"
        _script += "    done\n"
        _script += "    # Both passes: the first removes a real app, the second the directory\n"
        _script += "    _migrateLegacyInstallDirectory\n"
        _script += "    _migrateLegacyInstallDirectory\n"
        _script += "    _cleanLegacySettings\n"
        _script += "    _cleanUserData\n"
        _script += "}\n"

        return _script


class GenerateScripts:

    def __init__(self, nightly: bool = False):
        self.zsh_functions = ZSHFunctions()
        # Nightly build (Build-Project.command --nightly-build): see generate_verify_package()
        self.nightly = nightly

        self.files = [
            SHIM_APP_PATH,
            MAIN_APP_PATH,
            HELPER_PATH,
            HELPER_PLIST,
            f"Library/LaunchAgents/{NEW_DOMAIN}.update-check.plist",
        ]

        # Locations used before the app moved out of Dortania's directory and the
        # helper was renamed. Removed on install and uninstall, never recreated.
        self.legacy_files = [
            f"Library/LaunchAgents/{LEGACY_DOMAIN}.update-check.plist",
            "Library/Application Support/Dortania/Update.plist",
            "Library/Application Support/Dortania/OpenCore-Patcher-T2.app",
            "Library/PrivilegedHelperTools/com.albert-mueller.opencore-legacy-patcher.privileged-helper",
            # Helper path before the rename to BridgePatcher (only this fork ever wrote it)
            "Library/PrivilegedHelperTools/com.albert-mueller.opencore-patcher-t2.privileged-helper",
            "Library/PrivilegedHelperTools/io.github.bridgepatcher.privileged-helper",
            # App bundle and /Applications link before the rename to BridgePatcher
            # (also removes the compatibility link the former OpenCore-Patcher-T2.pkg left)
            LEGACY_SHIM_APP_PATH,
            LEGACY_MAIN_APP_PATH,
        ]

        self.additional_auto_pkg_files = [
            "Library/LaunchAgents/com.bridgepatcher.bridgepatcher.auto-patch.plist"
        ]

        # Only removed by the uninstaller: state of an automatic root patch update
        # (sys_patch/auto_patcher/auto_update.py). Its one-shot LaunchDaemon is
        # covered by _cleanLaunchService. An update must not remove it - the
        # update in progress reports itself at the next login.
        self.uninstall_only_files = [
            "var/db/com.bridgepatcher.bridgepatcher",
            # Log of the automatic root patch update (auto_update.py's DAEMON_LOG)
            "var/log/bridgepatcher-auto-root-patch-update.log",
            # App settings, shared by all users (global_settings.py)
            global_settings.SETTINGS_PLIST_PATH.lstrip("/"),
        ]


    def __generate_shebang(self) -> str:
        """
        Standard shebang for ZSH
        """
        return "#!/bin/zsh --no-rcs\n"


    def _generate_header_bar(self) -> str:
        """
        # ------------------------------------------------------
        """
        return "# " + "-" * 54 + "\n"


    def _generate_label_bar(self) -> str:
        """
        # ------------------------------
        """
        return "# " + "-" * 27 + "\n"


    def _generate_preinstall_script(self, is_autopkg: bool = False) -> str:
        """
        Generate preinstall script for PKG
        """

        _script = ""

        _script += self.__generate_shebang()

        _script += self._generate_header_bar()
        _script += f"# {'AutoPkg Assets' if is_autopkg else 'BrigePatcher'} Preinstall Script\n"
        _script += self._generate_header_bar()
        _script += "# Remove old files, and prepare directories.\n"
        _script += self._generate_header_bar()
        _script += "\n\n"

        _script += self.zsh_functions.generate_standard_pkg_parameters()
        _script += "\n\n"

        _script += "# MARK: Variables\n"
        _script += self._generate_label_bar()
        _script += "\n"

        # list() copy, not an alias: "_files = self.files" followed by "+=" mutates
        # self.files in place, so generating the AutoPkg preinstall script left the
        # LaunchAgent entry stuck on the instance and every later script - including
        # the uninstaller - acted on a file list it never asked for.
        _files = list(self.files)
        if is_autopkg:
            _files += self.additional_auto_pkg_files

        _script += "filesToRemove=(\n"
        for _file in _files:
            _script += f"    \"{_file}\"\n"

        _script += ")\n"

        _script += "legacyFilesToRemove=(\n"
        for _file in self.legacy_files:
            _script += f"    \"{_file}\"\n"

        _script += ")\n"

        _script += "\n\n"

        _script += "# MARK: Functions\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _script += self.zsh_functions.generate_script_remove_file()
        _script += "\n"
        _script += self.zsh_functions.generate_script_create_parent_directory()
        _script += "\n"
        _script += self.zsh_functions.generate_clean_legacy_helper()
        _script += "\n"
        _script += self.zsh_functions.generate_clean_legacy_install_location()
        _script += "\n"
        _script += self.zsh_functions.generate_migrate_legacy_install_directory()
        _script += "\n"
        _script += self.zsh_functions.generate_preinstall_main()
        if not is_autopkg:
            _script += "\n"
            _script += self.zsh_functions.generate_curl()
            _script += "\n"
            _script += self.zsh_functions.generate_console_user_functions()
            _script += "\n"
            _script += self.zsh_functions.generate_sign_in_to_network()
            _script += "\n"
            _script += self.zsh_functions.generate_connect_to_internet()
            _script += "\n"
            _script += self.zsh_functions.generate_confirm_unverified_package()
            _script += "\n"
            _script += self.zsh_functions.generate_verify_package(nightly=self.nightly)
            _script += "\n"
            _script += self.zsh_functions.generate_check_newer_version()
            _script += "\n"
            _script += self.zsh_functions.generate_close_open_app()
        _script += "\n\n"

        _script += "# MARK: Main\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _script += "echo \"Starting preinstall script...\"\n"
        if not is_autopkg:
            _script += "_verifyPackage || exit 1\n"
            # After the checksum check: by then a Wi-Fi login page has been dealt with
            _script += "_checkNewerVersion || exit 1\n"
            # Last, so the app isn't closed for an installation the user cancels above
            _script += "_closeOpenApp || exit 1\n"
        _script += "_main\n"

        return _script


    def _generate_postinstall_script(self, is_autopkg: bool = False) -> str:
        """
        """

        _script = ""

        _script += self.__generate_shebang()

        _script += self._generate_header_bar()
        _script += f"# {'AutoPkg Assets' if is_autopkg else 'BridgePatcher'} Post Install Script\n"
        _script += self._generate_header_bar()
        if is_autopkg:
            _script += "# Install helper daemon, create alias, start patching, and reboot.\n"
        else:
            _script += "# Install helper daemon and create app alias.\n"
        _script += self._generate_header_bar()
        _script += "\n\n"

        _script += self.zsh_functions.generate_standard_pkg_parameters()
        _script += "\n\n"

        _script += "# MARK: Variables\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _script += f"helperPath=\"{HELPER_PATH}\"\n"
        _script += f"helperPlistPath=\"{HELPER_PLIST}\"\n"
        _script += f"mainAppPath=\"{MAIN_APP_PATH}\"\n"
        _script += f"shimAppPath=\"{SHIM_APP_PATH}\"\n"
        if is_autopkg:
            _script += f"executablePath=\"{EXECUTABLE_PATH}\"\n"

        _script += "\n\n"

        _script += "# MARK: Functions\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _script += self.zsh_functions.generate_install_helper_daemon()
        _script += "\n"
        _script += self.zsh_functions.generate_cleanup_stale_update_staging_dirs()
        _script += "\n"
        _script += self.zsh_functions.generate_create_alias()
        _script += "\n"
        _script += self.zsh_functions.generate_prewarm_gatekeeper()
        _script += "\n"
        _script += self.zsh_functions.generate_load_update_check_agent()
        _script += "\n"
        _script += self.zsh_functions.generate_migrate_launch_services()
        _script += "\n"
        _script += self.zsh_functions.generate_link_legacy_install_directory()
        _script += "\n"
        if is_autopkg:
            _script += self.zsh_functions.generate_start_patching()
            _script += "\n"
            _script += self.zsh_functions.generate_log_file()
            _script += "\n"
            _script += self.zsh_functions.generate_fix_settings_file_permission()
            _script += "\n"
            _script += self.zsh_functions.generate_reboot()
            _script += "\n"

        _script += self.zsh_functions.generate_postinstall_main(is_autopkg)
        _script += "\n\n"

        _script += "# MARK: Main\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _script += "echo \"Starting postinstall script...\"\n"
        _script += "_main\n"

        return _script


    def _generate_uninstall_script(self) -> str:
        """
        """
        _script = ""

        _script += self.__generate_shebang()

        _script += self._generate_header_bar()
        _script += "# BridgePatcher Uninstall Script\n"
        _script += self._generate_header_bar()
        _script += "# Remove BridgePatcher files and directories.\n"
        _script += self._generate_header_bar()
        _script += "\n\n"

        _script += self.zsh_functions.generate_standard_pkg_parameters()
        _script += "\n\n"

        _script += "# MARK: Variables\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _files = self.files + self.uninstall_only_files

        _script += "filesToRemove=(\n"
        for _file in _files:
            _script += f"    \"{_file}\"\n"

        _script += ")\n"

        _script += "legacyFilesToRemove=(\n"
        for _file in self.legacy_files:
            _script += f"    \"{_file}\"\n"

        _script += ")\n"

        _script += "userFilesToRemove=(\n"
        for _file in USER_FILES:
            _script += f"    \"{_file}\"\n"

        _script += ")\n"

        _script += "# Results, see _reportUninstallResult\n"
        _script += "typeset -aU removedFiles failedFiles failedUserFiles\n"

        _script += "\n\n"

        _script += "# MARK: Functions\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _script += self.zsh_functions.generate_script_remove_file()
        _script += "\n"
        _script += self.zsh_functions.generate_clean_user_data()
        _script += "\n"
        _script += self.zsh_functions.generate_clean_launch_service()
        _script += "\n"
        _script += self.zsh_functions.generate_unload_helper_daemon()
        _script += "\n"
        _script += self.zsh_functions.generate_unload_update_check_agent()
        _script += "\n"
        _script += self.zsh_functions.generate_console_user_functions()
        _script += "\n"
        _script += self.zsh_functions.generate_curl()
        _script += "\n"
        _script += self.zsh_functions.generate_verify_uninstaller(nightly=self.nightly)
        _script += "\n"
        _script += self.zsh_functions.generate_check_system_change()
        _script += "\n"
        _script += self.zsh_functions.generate_confirm_quit_app()
        _script += "\n"
        _script += self.zsh_functions.generate_quit_app()
        _script += "\n"
        _script += self.zsh_functions.generate_clean_legacy_settings()
        _script += "\n"
        _script += self.zsh_functions.generate_clean_legacy_helper()
        _script += "\n"
        _script += self.zsh_functions.generate_clean_legacy_install_location()
        _script += "\n"
        _script += self.zsh_functions.generate_migrate_legacy_install_directory()
        _script += "\n"
        _script += self.zsh_functions.generate_report_uninstall_result()
        _script += "\n"
        _script += self.zsh_functions.generate_uninstall_main()
        _script += "\n\n"

        _script += "# MARK: Main\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _script += "echo \"Starting uninstall script...\"\n"
        _script += "_verifyPackage || exit 1\n"
        _script += "_checkSystemChange || exit 1\n"
        _script += "_confirmQuitApp || exit 1\n"
        # Again: root patching may have started while the question was open
        _script += "_checkSystemChange || exit 1\n"
        _script += "_main\n"
        _script += "_reportUninstallResult || exit 1\n"

        return _script


    def preinstall_pkg(self) -> str:
        """
        Generate preinstall script for PKG
        """
        return self._generate_preinstall_script()


    def preinstall_autopkg(self) -> str:
        """
        Generate preinstall script for AutoPkg
        """
        return self._generate_preinstall_script(is_autopkg=True)


    def postinstall_pkg(self) -> str:
        """
        Generate postinstall script for PKG
        """
        return self._generate_postinstall_script()


    def postinstall_autopkg(self) -> str:
        """
        Generate postinstall script for AutoPkg
        """
        return self._generate_postinstall_script(is_autopkg=True)


    def uninstall(self) -> str:
        """
        Generate uninstall script
        """
        return self._generate_uninstall_script()
