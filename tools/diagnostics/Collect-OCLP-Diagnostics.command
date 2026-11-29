#!/bin/zsh
# Collect-OCLP-Diagnostics.command
# Standalone read-only diagnostic and log collector for OpenCore Legacy Patcher.
# Zero Python or Xcode Command Line Tools required; runs on macOS 10.13+ and RecoveryOS.

emulate -L zsh
setopt NULL_GLOB

SCRIPT_VERSION="1.0.3"
SCRIPT_PATH="${0:A}"
SCRIPT_DIR="${SCRIPT_PATH:h}"

OUT_DIR=""
TARGET_VOL=""
typeset -a EXTRA_EFIS
typeset -a ATTACH_FILES
ISSUE_STAGE=""
ISSUE_NOTE=""
SCREENSHOT_MODE="ask"
SUDO_MODE="ask"
LOG_WINDOW="3h"
INCLUDE_UNIFIED_LOG=1
INCLUDE_SYSDIAGNOSE=0
NON_INTERACTIVE=0
REVEAL_OUTPUT=1
FORCE_TERMINAL=0
SPLIT_MB=24

IS_RECOVERY=0
HAS_GUI=0
USE_DIALOGS=0
ELEVATED=0
ELEVATION_METHOD="none"
SCREENSHOT_COUNT=0
ATTACHED_COUNT=0
EFI_COUNT=0
OC_LOG_COUNT=0
PANIC_COUNT=0
APP_LOG_COUNT=0
VAR_LOG_COUNT=0
OFFLINE_CAPTURED=0
SPLIT_MODE=0
typeset -a OUTPUT_ARCHIVES
typeset -a SECTION_STATUSES
typeset -a WARNINGS

WORK_DIR=""
STAGE_DIR=""
BUNDLE_NAME=""
LOG_FILE=""
REAL_USER="${SUDO_USER:-${USER:-$(/usr/bin/id -un 2>/dev/null || echo "")}}"
REAL_HOME="$HOME"
LOCAL_HOST="$(/usr/sbin/scutil --get LocalHostName 2>/dev/null || echo "")"
if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
    _sudo_home="$(/usr/bin/dscl . -read "/Users/$SUDO_USER" NFSHomeDirectory 2>/dev/null | /usr/bin/awk '{print $2}')"
    [[ -n "$_sudo_home" && -d "$_sudo_home" ]] && REAL_HOME="$_sudo_home"
fi

usage() {
    cat <<'EOF'
Usage: Collect-OCLP-Diagnostics.command [options]

Collects hardware specs, IORegistry dumps, OCLP state/logs, sanitized EFI configs,
kernel panics, crash reports, /var/log, macOS Unified Logs, and optional screenshots
into a privacy-redacted zip archive.

Options:
  --out DIR                 Output directory (default: ~/Desktop or current dir)
  --target PATH             Offline/unbootable macOS volume mount point
  --efi PATH                Additional mounted EFI volume to capture (repeatable)
  --attach PATH             Attach an existing screenshot or photo (repeatable)
  --stage TEXT              Issue stage label (skips interactive stage prompt)
  --note TEXT               Short description of the issue (skips note prompt)
  --screenshot-mode MODE    ask (default), full, interactive, or none
  --no-screenshots          Shorthand for --screenshot-mode none
  --sudo                    Request admin privileges without asking first
  --no-sudo                 Skip admin elevation (read-only unprivileged capture)
  --log-window WINDOW       Full unfiltered unified log window: 3h (default), 1h, 6h, or boot
  --no-unified-log          Skip unified log capture
  --sysdiagnose             Also capture Apple sysdiagnose (slow, large, unredacted)
  --split-mb N              Split output zip if larger than N MB (default: 24; 0 disables)
  --no-split                Always keep everything in a single .zip file
  --non-interactive, --yes  Disable interactive prompts and use flags/defaults
  --no-reveal               Do not reveal output archive in Finder
  --terminal                Use Terminal prompts instead of native macOS dialogs
  -h, --help                Show this help and exit
EOF
}

log_msg() {
    local ts
    ts="$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)"
    print -r -- "$1"
    if [[ -n "$LOG_FILE" ]]; then
        print -r -- "[$ts] $1" >> "$LOG_FILE"
    fi
}

log_warn() {
    WARNINGS+=("$1")
    log_msg "WARN: $1"
}

record_section() {
    local sec_name="$1"
    local sec_status="$2"
    local sec_detail="$3"
    SECTION_STATUSES+=("${sec_name}|${sec_status}|${sec_detail}")
}

json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\r'/}"
    s="${s//$'\t'/\\t}"
    print -rn -- "$s"
}

nvram_get_clean() {
    local key="$1"
    local raw val
    raw="$(/usr/sbin/nvram "$key" 2>/dev/null)" || return 1
    [[ -z "$raw" ]] && return 1
    val="${raw#*$'\t'}"
    val="${val%%\%00*}"
    val="${val//$'\r'/}"
    print -r -- "$val"
}

plist_read_key() {
    local plist_path="$1"
    local key_path="$2"
    [[ -f "$plist_path" ]] || return 1
    /usr/libexec/PlistBuddy -c "Print :${key_path}" "$plist_path" 2>/dev/null
}

# Single-pass BSD awk redactor compatible with macOS 10.13-26 (avoids {m,n} interval quantifiers).
# Preserves /Users/Shared while scrubbing real home directories and personal identifiers.
sanitize_text() {
    LC_ALL=C /usr/bin/awk -v ruser="$REAL_USER" -v lhost="$LOCAL_HOST" '
    function replace_fixed(s, needle, repl,    out, pos, nlen) {
        nlen = length(needle)
        if (nlen == 0) return s
        out = ""
        while ((pos = index(s, needle)) > 0) {
            out = out substr(s, 1, pos - 1) repl
            s = substr(s, pos + nlen)
        }
        return out s
    }
    function redact_users(s,    out, m) {
        out = ""
        while (match(s, /\/Users\/[^\/[:space:]\047"`,;<>()\\]+/)) {
            out = out substr(s, 1, RSTART - 1)
            m = substr(s, RSTART, RLENGTH)
            if (m == "/Users/Shared" || m == "/Users/[REDACTED]" || m == "/Users/Deleted") {
                out = out m
            } else {
                out = out "/Users/[REDACTED]"
            }
            s = substr(s, RSTART + RLENGTH)
        }
        return out s
    }
    function leading_spaces(s) {
        match(s, /^[ ]*/)
        return RLENGTH
    }
    BEGIN {
        in_wifi_block = 0
        wifi_indent = 0
        hex2 = "[0-9A-Fa-f][0-9A-Fa-f]"
        mac_re = hex2 ":" hex2 ":" hex2 ":" hex2 ":" hex2 ":" hex2
        mac_dash_re = hex2 "-" hex2 "-" hex2 "-" hex2 "-" hex2 "-" hex2
        email_re = "[A-Za-z0-9._%+-]+@[A-Za-z0-9][A-Za-z0-9-]*\\.[A-Za-z0-9.-]*[A-Za-z][A-Za-z]"
        scrub_host = (length(lhost) >= 4 && tolower(lhost) != "localhost" && tolower(lhost) != "macbook" && tolower(lhost) != "imac")
    }
    {
        line = $0

        # System Profiler Wi-Fi SSID blocks (Current Network Information / Other Local Wi-Fi Networks)
        if (line ~ /^[ ]*(Current Network Information|Other Local Wi-Fi Networks):[[:space:]]*$/) {
            in_wifi_block = 1
            wifi_indent = leading_spaces(line)
            print line
            next
        }
        if (in_wifi_block) {
            sp = leading_spaces(line)
            if (line ~ /^[[:space:]]*$/ || sp <= wifi_indent) {
                in_wifi_block = 0
            } else if (sp > wifi_indent && line ~ /:[[:space:]]*$/) {
                if (line !~ /^[ ]+(PHY Mode|Channel|Country Code|Network Type|Security|Signal \/ Noise|Transmit Rate|MCS Index|BSSID|Status|Supported Channels|Wake On Wireless|AirDrop|Auto Unlock|Current Network Information|Other Local Wi-Fi Networks):/) {
                    sub(/[^[:space:]].*:$/, "[REDACTED_SSID]:", line)
                }
            }
        }

        # Hardware, host, and platform identifiers (guarded with index() so huge ioreg hex lines stay O(N))
        if (index(line, "Serial") > 0 || index(line, "serial") > 0) {
            gsub(/Serial Number \(system\):.*/, "Serial Number (system): [REDACTED]", line)
            gsub(/Serial Number \(processor tray\):.*/, "Serial Number (processor tray): [REDACTED]", line)
            gsub(/Serial Number:[[:space:]]*.*/, "Serial Number: [REDACTED]", line)
            gsub(/"IOPlatformSerialNumber"[[:space:]]*=[[:space:]]*[^,;)}]+/, "\"IOPlatformSerialNumber\" = \"[REDACTED]\"", line)
            gsub(/"serial-number"[[:space:]]*=[[:space:]]*<[^>]+>/, "\"serial-number\" = <[REDACTED]>", line)
            gsub(/"kUSBSerialNumberString"[[:space:]]*=[[:space:]]*"[^"]*"/, "\"kUSBSerialNumberString\" = \"[REDACTED]\"", line)
            gsub(/"USB Serial Number"[[:space:]]*=[[:space:]]*"[^"]*"/, "\"USB Serial Number\" = \"[REDACTED]\"", line)
        }
        if (index(line, "UUID") > 0 || index(line, "UDID") > 0 || index(line, "uuid_sha1") > 0 || index(line, "system-id") > 0) {
            gsub(/Hardware UUID:.*/, "Hardware UUID: [REDACTED]", line)
            gsub(/Provisioning UDID:.*/, "Provisioning UDID: [REDACTED]", line)
            gsub(/Platform UUID:.*/, "Platform UUID: [REDACTED]", line)
            gsub(/"IOPlatformUUID"[[:space:]]*=[[:space:]]*[^,;)}]+/, "\"IOPlatformUUID\" = \"[REDACTED]\"", line)
            gsub(/"system-id"[[:space:]]*=[[:space:]]*<[^>]+>/, "\"system-id\" = <[REDACTED]>", line)
            gsub(/\047uuid_sha1\047:[[:space:]]*\047[^\047]*\047/, "\047uuid_sha1\047: \047[REDACTED]\047", line)
        }
        if (index(line, "Name:") > 0 || index(line, "Network") > 0) {
            gsub(/Computer Name:[[:space:]]*.*/, "Computer Name: [REDACTED]", line)
            gsub(/User Name:[[:space:]]*.*/, "User Name: [REDACTED]", line)
            gsub(/Network Signature:[[:space:]]*.*/, "Network Signature: [REDACTED]", line)
            gsub(/NetworkSignatureHash:[[:space:]]*.*/, "NetworkSignatureHash: [REDACTED]", line)
        }
        if (index(line, "MAC") > 0 || index(line, "Address:") > 0) {
            gsub(/"IOMACAddress"[[:space:]]*=[[:space:]]*<[^>]+>/, "\"IOMACAddress\" = <[REDACTED]>", line)
            gsub(/MAC Address:.*/, "MAC Address: [REDACTED]", line)
            gsub("Address: " mac_dash_re, "Address: [REDACTED_MAC]", line)
        }

        # NVRAM & OCLP spoofed tokens / Find My / iCloud
        if (index(line, "OCLP-Spoofed") > 0 || index(line, "fmm-") > 0 || index(line, "bluetooth") > 0 || index(line, "SerialNumber") > 0) {
            if (match(line, /(OCLP-Spoofed-SN|OCLP-Spoofed-MLB|fmm-mobileme-token-[^[:space:]:=]+|fmm-computer-name|bluetoothActiveControllerInfo|bluetoothInternalControllerInfo|SystemSerialNumber|BoardSerialNumber)/)) {
                line = substr(line, 1, RSTART + RLENGTH - 1) " [REDACTED]"
            }
        }
        if (index(line, "MLB") > 0 || index(line, "ROM") > 0 || index(line, "SystemUUID") > 0) {
            if (line ~ /(^|[[:space:]])(MLB|ROM|SystemUUID)[[:space:]]*[:=]/) {
                if (match(line, /(MLB|ROM|SystemUUID)[[:space:]]*[:=]/)) {
                    line = substr(line, 1, RSTART + RLENGTH - 1) " [REDACTED]"
                }
            }
        }

        # Wi-Fi SSID / BSSID / Passphrase key-value patterns in logs
        if (index(line, "SSID") > 0 || index(line, "Passphrase") > 0 || index(line, "passphrase") > 0 || index(line, "psk") > 0) {
            if (line ~ /(SSID|BSSID|Passphrase|passphrase|psk)[[:space:]]*[:=]/) {
                gsub(/([Bb]?SSID)[[:space:]]*[:=][[:space:]]*[^,;)\]}]+/, "[REDACTED_WIFI]", line)
                gsub(/([Pp]assphrase|psk)[[:space:]]*[:=][[:space:]]*[^,;)\]}]+/, "[REDACTED_SECRET]", line)
            }
        }
        if (index(line, "assword") > 0 || index(line, "uthKey") > 0 || index(line, "uthkey") > 0) {
            if (line ~ /([Pp]assword|[Aa]uth[Kk]ey)[[:space:]]*[:=]/) {
                gsub(/([Pp]assword|[Aa]uth[Kk]ey)[[:space:]]*[:=][[:space:]]*[^[:space:],;)\]}]+/, "[REDACTED_SECRET]", line)
            }
        }

        # 6-octet MAC addresses (does not collide with HH:MM:SS or PCI vendor:device)
        if (index(line, ":") > 0) {
            gsub(mac_re, "[REDACTED_MAC]", line)
        }

        # Email addresses (domain must contain a dot + alphabetic TLD, so ioreg @addr nodes stay intact)
        if (index(line, "@") > 0) {
            gsub(email_re, "[REDACTED_EMAIL]", line)
        }

        # Local /Users/<username> paths (preserving /Users/Shared)
        if (index(line, "/Users/") > 0) {
            line = redact_users(line)
        }

        # Machine LocalHostName in uname/system.log/install.log
        if (scrub_host && index(line, lhost) > 0) {
            line = replace_fixed(line, lhost ".local", "[REDACTED_HOST].local")
            line = replace_fixed(line, lhost, "[REDACTED_HOST]")
        }

        # Explicit user= / User: fields matching invoking non-root username
        if (length(ruser) >= 3 && ruser != "root" && ruser != "Shared" && index(line, ruser) > 0) {
            gsub("([Uu]sername|[Uu]ser|[Aa]ccount)[[:space:]]*[:=][[:space:]]*" ruser "([^A-Za-z0-9_-]|$)", "User: [REDACTED] ", line)
        }

        print line
    }'
}

sanitize_string() {
    print -r -- "$1" | sanitize_text
}

sanitize_filename() {
    local fname="$1"
    if [[ ${#LOCAL_HOST} -ge 4 && "${LOCAL_HOST:l}" != "localhost" ]]; then
        fname="${fname//$LOCAL_HOST/host}"
    fi
    if [[ ${#REAL_USER} -ge 3 && "$REAL_USER" != "root" && "$REAL_USER" != "Shared" ]]; then
        fname="${fname//$REAL_USER/user}"
    fi
    print -r -- "$fname"
}

# Stream-scrub sensitive keys in Apple XML plists (ioreg -a dumps) while preserving valid XML.
sanitize_plist_xml() {
    LC_ALL=C /usr/bin/awk '
    BEGIN {
        redact_next = 0
        in_data = 0
        hex2 = "[0-9A-Fa-f][0-9A-Fa-f]"
        mac_re = hex2 ":" hex2 ":" hex2 ":" hex2 ":" hex2 ":" hex2
        sensitive_re = "<key>(IOPlatformSerialNumber|IOPlatformUUID|serial-number|system-id|SystemSerialNumber|BoardSerialNumber|MLB|ROM|SystemUUID|IOMACAddress|IOEthernetAddress|mac-address|local-mac-address|bluetoothAddress|kUSBSerialNumberString|USB Serial Number|SerialNumber|OCLP-Spoofed-SN|OCLP-Spoofed-MLB|fmm-mobileme-token-[^<]*|fmm-computer-name|bluetoothActiveControllerInfo|bluetoothInternalControllerInfo|SSID_STR|BSSID|wifi-ssid)</key>"
    }
    in_data {
        if ($0 ~ /<\/data>/) {
            in_data = 0
        }
        next
    }
    redact_next {
        redact_next = 0
        if ($0 ~ /<string>.*<\/string>/) {
            sub(/<string>.*<\/string>/, "<string>[REDACTED]</string>")
            print
            next
        }
        if ($0 ~ /<data>.*<\/data>/) {
            sub(/<data>.*<\/data>/, "<data></data>")
            print
            next
        }
        if ($0 ~ /<data>[[:space:]]*$/) {
            sub(/<data>[[:space:]]*$/, "<data></data>")
            print
            in_data = 1
            next
        }
        print
        next
    }
    {
        if ($0 ~ sensitive_re) {
            redact_next = 1
        }
        if (index($0, ":") > 0 && index($0, "<string>") > 0) {
            gsub(mac_re, "[REDACTED_MAC]")
        }
        print
    }'
}

sanitize_config_plist() {
    local dst="$1"
    [[ -f "$dst" ]] || return 0

    local pb="/usr/libexec/PlistBuddy"
    local -a keys_to_delete=(
        ":PlatformInfo:Generic:SystemSerialNumber"
        ":PlatformInfo:Generic:MLB"
        ":PlatformInfo:Generic:SystemUUID"
        ":PlatformInfo:Generic:ROM"
        ":PlatformInfo:SMBIOS:SystemSerialNumber"
        ":PlatformInfo:SMBIOS:BoardSerialNumber"
        ":PlatformInfo:SMBIOS:SystemUUID"
        ":PlatformInfo:DataHub:SystemSerialNumber"
        ":PlatformInfo:DataHub:SystemUUID"
        ":NVRAM:Add:4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:OCLP-Spoofed-SN"
        ":NVRAM:Add:4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:OCLP-Spoofed-MLB"
    )
    local k
    for k in "${keys_to_delete[@]}"; do
        "$pb" -c "Delete ${k}" "$dst" 2>/dev/null || true
    done

    local tmp_xml="${dst}.sanitized"
    if /usr/bin/plutil -convert xml1 -o "$tmp_xml" "$dst" 2>/dev/null; then
        sanitize_plist_xml < "$tmp_xml" > "${tmp_xml}.2" && /bin/mv "${tmp_xml}.2" "$dst"
        /bin/rm -f "$tmp_xml"
    fi
}

detect_environment() {
    if [[ -d "/System/Library/BaseSystem" || -d "/System/Installation/CDIS" ]]; then
        IS_RECOVERY=1
    fi

    if [[ $IS_RECOVERY -eq 0 && -z "${SSH_CONNECTION:-}" && -z "${SSH_TTY:-}" && -x "/usr/bin/osascript" ]]; then
        if /usr/bin/pgrep -x WindowServer >/dev/null 2>&1; then
            HAS_GUI=1
        fi
    fi

    if [[ $HAS_GUI -eq 1 && $NON_INTERACTIVE -eq 0 && $FORCE_TERMINAL -eq 0 ]]; then
        USE_DIALOGS=1
    fi
}

ui_choose_from_list() {
    local title="$1"
    local prompt_text="$2"
    shift 2
    local -a items=("$@")

    if [[ $USE_DIALOGS -eq 1 ]]; then
        local chosen
        chosen="$(/usr/bin/osascript - "$title" "$prompt_text" "${items[@]}" <<'APPLESCRIPT' 2>/dev/null
on run argv
    set dlgTitle to item 1 of argv
    set dlgPrompt to item 2 of argv
    set itemList to items 3 thru -1 of argv
    activate
    set picked to choose from list itemList with title dlgTitle with prompt dlgPrompt default items {item 1 of itemList} OK button name "Continue" cancel button name "Skip"
    if picked is false then
        return ""
    else
        return item 1 of picked
    end if
end run
APPLESCRIPT
)"
        print -r -- "$chosen"
        return 0
    fi

    print -r -- "" >&2
    print -r -- "$prompt_text" >&2
    local i=1
    local item
    for item in "${items[@]}"; do
        print -r -- "  ${i}) ${item}" >&2
        ((i++))
    done
    local reply
    printf "Select [1-%d] (Enter to skip): " "${#items[@]}" >&2
    IFS= read -r reply || true
    if [[ "$reply" == <-> && $reply -ge 1 && $reply -le ${#items[@]} ]]; then
        print -r -- "${items[$reply]}"
    else
        print -r -- ""
    fi
}

ui_ask_text() {
    local title="$1"
    local prompt_text="$2"

    if [[ $USE_DIALOGS -eq 1 ]]; then
        local text_out
        text_out="$(/usr/bin/osascript - "$title" "$prompt_text" <<'APPLESCRIPT' 2>/dev/null
on run argv
    set dlgTitle to item 1 of argv
    set dlgPrompt to item 2 of argv
    activate
    try
        set res to display dialog dlgPrompt with title dlgTitle default answer "" buttons {"Skip", "Continue"} default button "Continue"
        if button returned of res is "Skip" then
            return ""
        end if
        return text returned of res
    on error
        return ""
    end try
end run
APPLESCRIPT
)"
        print -r -- "$text_out"
        return 0
    fi

    print -r -- "" >&2
    print -r -- "$prompt_text" >&2
    printf "> " >&2
    local reply
    IFS= read -r reply || true
    print -r -- "$reply"
}

ui_ask_yes_no() {
    local title="$1"
    local prompt_text="$2"
    local yes_btn="${3:-Yes}"
    local no_btn="${4:-No}"

    if [[ $USE_DIALOGS -eq 1 ]]; then
        local btn
        btn="$(/usr/bin/osascript - "$title" "$prompt_text" "$yes_btn" "$no_btn" <<'APPLESCRIPT' 2>/dev/null
on run argv
    set dlgTitle to item 1 of argv
    set dlgPrompt to item 2 of argv
    set yesLabel to item 3 of argv
    set noLabel to item 4 of argv
    activate
    try
        set res to display dialog dlgPrompt with title dlgTitle buttons {noLabel, yesLabel} default button yesLabel
        return button returned of res
    on error
        return noLabel
    end try
end run
APPLESCRIPT
)"
        [[ "$btn" == "$yes_btn" ]]
        return $?
    fi

    print -r -- "" >&2
    print -r -- "$prompt_text" >&2
    printf "[Y/n]: " >&2
    local reply
    IFS= read -r reply || true
    case "${reply:l}" in
        ""|y|yes) return 0 ;;
        *) return 1 ;;
    esac
}

ui_pick_files() {
    local prompt_text="$1"
    if [[ $USE_DIALOGS -eq 1 ]]; then
        /usr/bin/osascript - "$prompt_text" <<'APPLESCRIPT' 2>/dev/null
on run argv
    set dlgPrompt to item 1 of argv
    activate
    try
        set chosenFiles to choose file with prompt dlgPrompt of type {"public.image", "com.adobe.pdf"} with multiple selections allowed
        set outLines to ""
        repeat with f in chosenFiles
            set outLines to outLines & (POSIX path of f) & linefeed
        end repeat
        return outLines
    on error
        return ""
    end try
end run
APPLESCRIPT
        return 0
    fi

    print -r -- "" >&2
    print -r -- "$prompt_text" >&2
    print -r -- "Enter one file path per line (drag-and-drop works in Terminal); empty line to finish:" >&2
    local line
    while true; do
        printf "File path: " >&2
        IFS= read -r line || break
        line="${line# }"
        line="${line% }"
        [[ -z "$line" ]] && break
        line="${line#\'}"
        line="${line%\'}"
        line="${line#\"}"
        line="${line%\"}"
        print -r -- "$line"
    done
}

capture_efi_tree_from() {
    local efi_root="$1"
    local tag="$2"
    local out_base="$3"

    [[ -d "$efi_root" ]] || return 1

    local found_anything=0
    local dst="$out_base/$tag"
    local f base

    for f in \
        "$efi_root"/opencore-*.txt "$efi_root"/EFI/opencore-*.txt "$efi_root"/EFI/OC/opencore-*.txt \
        "$efi_root"/Lilu_*.txt "$efi_root"/EFI/Lilu_*.txt "$efi_root"/EFI/OC/Lilu_*.txt
    do
        [[ -f "$f" ]] || continue
        /bin/mkdir -p "$dst"
        base="${f:t}"
        sanitize_text < "$f" > "$dst/${base}"
        ((OC_LOG_COUNT++))
        found_anything=1
    done

    if [[ -d "$efi_root/EFI/OC" ]]; then
        /bin/mkdir -p "$dst"
        if [[ -f "$efi_root/EFI/OC/config.plist" ]]; then
            /bin/cp "$efi_root/EFI/OC/config.plist" "$dst/config.plist" 2>/dev/null || true
            sanitize_config_plist "$dst/config.plist"
        fi
        {
            print -r -- "Source: $efi_root"
            print -r -- ""
            print -r -- "=== ACPI ==="
            /bin/ls -la "$efi_root/EFI/OC/ACPI" 2>&1 || true
            print -r -- ""
            print -r -- "=== Drivers ==="
            /bin/ls -la "$efi_root/EFI/OC/Drivers" 2>&1 || true
            print -r -- ""
            print -r -- "=== Tools ==="
            /bin/ls -la "$efi_root/EFI/OC/Tools" 2>&1 || true
            print -r -- ""
            print -r -- "=== Kexts & Versions ==="
            local kext kver kbid
            for kext in "$efi_root"/EFI/OC/Kexts/*.kext; do
                [[ -d "$kext" ]] || continue
                kver="$(plist_read_key "$kext/Contents/Info.plist" "CFBundleShortVersionString" || plist_read_key "$kext/Contents/Info.plist" "CFBundleVersion" || echo "unknown")"
                kbid="$(plist_read_key "$kext/Contents/Info.plist" "CFBundleIdentifier" || echo "unknown")"
                print -r -- "  ${kext:t} | ${kver} | ${kbid}"
            done
            print -r -- ""
            print -r -- "=== EFI/OC Tree (depth 4) ==="
            /usr/bin/find "$efi_root/EFI/OC" -maxdepth 4 2>&1 | LC_ALL=C /usr/bin/sort || true
        } | sanitize_text > "$dst/inventory.txt"
        ((EFI_COUNT++))
        found_anything=1
    fi

    [[ $found_anything -eq 1 ]]
}

# Read-only root helper invoked once via osascript or sudo when user approves elevation.
run_privileged_helper() {
    local priv_dir="$1"
    local caller_uid="$2"
    local caller_gid="$3"
    local offline_target="${4:-}"

    if [[ $EUID -ne 0 ]]; then
        print -r -- "Privileged helper requires root." >&2
        exit 1
    fi

    /bin/mkdir -p "$priv_dir/efi" "$priv_dir/var_log" "$priv_dir/diagnostic_reports" "$priv_dir/offline_var_log" "$priv_dir/offline_diag"

    local -a temp_mounts=()
    local mnt_root
    mnt_root="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/oclp-diag-efi.XXXXXX")"

    cleanup_priv() {
        local mp
        for mp in "${temp_mounts[@]}"; do
            /usr/sbin/diskutil unmount "$mp" >/dev/null 2>&1 || /usr/sbin/diskutil unmount force "$mp" >/dev/null 2>&1 || true
            /bin/rmdir "$mp" 2>/dev/null || true
        done
        /bin/rmdir "$mnt_root" 2>/dev/null || true
        if [[ -n "$caller_uid" && -n "$caller_gid" && -d "$priv_dir" ]]; then
            /usr/sbin/chown -R "${caller_uid}:${caller_gid}" "$priv_dir" 2>/dev/null || true
            /bin/chmod -R u+rX "$priv_dir" 2>/dev/null || true
        fi
    }
    trap cleanup_priv EXIT

    /sbin/dmesg > "$priv_dir/dmesg.raw" 2>&1 || true

    local disc_log="$priv_dir/efi_discovery.txt"
    : > "$disc_log"
    local -a efi_devs
    efi_devs=(${(f)"$(/usr/sbin/diskutil list 2>/dev/null | /usr/bin/awk '/^[[:space:]]*[0-9]+:[[:space:]]+EFI[[:space:]]/ {print $NF}')"})

    local dev info mounted mpoint tmp_mp
    for dev in "${efi_devs[@]}"; do
        [[ "$dev" == disk* ]] || continue
        info="$(/usr/sbin/diskutil info "$dev" 2>/dev/null || true)"
        mounted="$(print -r -- "$info" | /usr/bin/awk -F': *' '/Mounted:/ {print $2; exit}')"
        mpoint="$(print -r -- "$info" | /usr/bin/awk -F': *' '/Mount Point:/ {print $2; exit}')"

        if [[ "$mounted" == "Yes" && -n "$mpoint" && -d "$mpoint" ]]; then
            print -r -- "$dev: already mounted at $mpoint" >> "$disc_log"
            if capture_efi_tree_from "$mpoint" "esp_${dev}" "$priv_dir/efi"; then
                print -r -- "  -> captured EFI/OpenCore data" >> "$disc_log"
            else
                print -r -- "  -> no EFI/OC or OpenCore logs present" >> "$disc_log"
            fi
        else
            tmp_mp="$mnt_root/$dev"
            /bin/mkdir -p "$tmp_mp"
            if /usr/sbin/diskutil mount readOnly nobrowse -mountPoint "$tmp_mp" "$dev" >/dev/null 2>&1; then
                temp_mounts+=("$tmp_mp")
                print -r -- "$dev: temporarily mounted read-only (nobrowse)" >> "$disc_log"
                if capture_efi_tree_from "$tmp_mp" "esp_${dev}" "$priv_dir/efi"; then
                    print -r -- "  -> captured EFI/OpenCore data" >> "$disc_log"
                else
                    print -r -- "  -> no EFI/OC or OpenCore logs present" >> "$disc_log"
                fi
                /usr/sbin/diskutil unmount "$tmp_mp" >/dev/null 2>&1 || /usr/sbin/diskutil unmount force "$tmp_mp" >/dev/null 2>&1 || true
                /bin/rmdir "$tmp_mp" 2>/dev/null || true
            else
                print -r -- "$dev: failed to mount read-only" >> "$disc_log"
                /bin/rmdir "$tmp_mp" 2>/dev/null || true
            fi
        fi
    done

    local lf
    for lf in /private/var/log/install.log /private/var/log/system.log /private/var/log/wifi.log /private/var/log/fsck_apfs.log /private/var/log/fsck_hfs.log /private/var/log/kernel.log; do
        [[ -f "$lf" && -r "$lf" ]] || continue
        /usr/bin/tail -n 25000 "$lf" > "$priv_dir/var_log/${lf:t}" 2>/dev/null || true
    done

    local df
    typeset -a diag_files=(
        /Library/Logs/DiagnosticReports/*.panic(N.om[1,25])
        /Library/Logs/DiagnosticReports/*.gpuRestart(N.om[1,15])
        /Library/Logs/DiagnosticReports/*Bridge*(N.om[1,20])
        /Library/Logs/DiagnosticReports/*SEP*(N.om[1,20])
        /Library/Logs/DiagnosticReports/*.ips(N.om[1,40])
        /Library/Logs/DiagnosticReports/*.crash(N.om[1,25])
        /Library/Logs/DiagnosticReports/*.diag(N.om[1,15])
        /Library/Logs/DiagnosticReports/Retired/*.panic(N.om[1,10])
    )
    for df in "${diag_files[@]}"; do
        [[ -f "$df" && -r "$df" ]] || continue
        /bin/cp "$df" "$priv_dir/diagnostic_reports/${df:t}" 2>/dev/null || true
    done

    if [[ -n "$offline_target" && -d "$offline_target" ]]; then
        local data_root="$offline_target"
        if [[ -d "${offline_target} - Data" ]]; then
            data_root="${offline_target} - Data"
        fi
        for lf in "$data_root"/private/var/log/install.log "$data_root"/private/var/log/system.log "$data_root"/private/var/log/wifi.log "$data_root"/private/var/log/fsck_apfs.log; do
            [[ -f "$lf" && -r "$lf" ]] || continue
            /usr/bin/tail -n 25000 "$lf" > "$priv_dir/offline_var_log/${lf:t}" 2>/dev/null || true
        done
        typeset -a off_diags=(
            "$data_root"/Library/Logs/DiagnosticReports/*.panic(N.om[1,25])
            "$data_root"/Library/Logs/DiagnosticReports/*.gpuRestart(N.om[1,15])
            "$data_root"/Library/Logs/DiagnosticReports/*Bridge*(N.om[1,20])
            "$data_root"/Library/Logs/DiagnosticReports/*SEP*(N.om[1,20])
            "$data_root"/Library/Logs/DiagnosticReports/*.ips(N.om[1,30])
            "$data_root"/Library/Logs/DiagnosticReports/*.crash(N.om[1,20])
        )
        for df in "${off_diags[@]}"; do
            [[ -f "$df" && -r "$df" ]] || continue
            /bin/cp "$df" "$priv_dir/offline_diag/${df:t}" 2>/dev/null || true
        done
    fi

    exit 0
}

prompt_issue_context() {
    [[ $NON_INTERACTIVE -eq 1 ]] && return 0

    if [[ -z "$ISSUE_STAGE" ]]; then
        local -a stages=(
            "Building or installing OpenCore EFI"
            "macOS installer download or USB creation"
            "Booting macOS (pre-login / kernel panic)"
            "Post-install root patching"
            "Graphics / Metal / OpenCL / Video acceleration"
            "Wi-Fi / Bluetooth / Audio / USB / Hardware"
            "GUI / Settings / Updater"
            "Other"
        )
        ISSUE_STAGE="$(ui_choose_from_list "OCLP Diagnostics" "Where does the issue happen? (Optional — click Skip to leave blank)" "${stages[@]}")"
    fi

    if [[ -z "$ISSUE_NOTE" ]]; then
        ISSUE_NOTE="$(ui_ask_text "OCLP Diagnostics" "Briefly describe what went wrong (optional — included in SUMMARY.md):")"
    fi
}

prompt_offline_target_if_recovery() {
    [[ -n "$TARGET_VOL" ]] && return 0
    [[ $IS_RECOVERY -eq 0 ]] && return 0
    [[ $NON_INTERACTIVE -eq 1 ]] && return 0

    local -a candidates=()
    local vol
    for vol in /Volumes/*; do
        [[ -d "$vol" ]] || continue
        [[ "$vol" == "/Volumes/macOS Base System" ]] && continue
        if [[ -f "$vol/System/Library/CoreServices/SystemVersion.plist" || -d "$vol/Library/Logs/DiagnosticReports" || -d "$vol/Users" ]]; then
            candidates+=("$vol")
        fi
    done

    if [[ ${#candidates[@]} -gt 0 ]]; then
        candidates+=("Skip offline target volume")
        local picked
        picked="$(ui_choose_from_list "OCLP Diagnostics (Recovery)" "Select an installed macOS volume to pull offline logs from:" "${candidates[@]}")"
        if [[ -n "$picked" && "$picked" != "Skip offline target volume" ]]; then
            TARGET_VOL="$picked"
        fi
    fi
}

run_optional_elevation() {
    local priv_dir="$WORK_DIR/privileged"
    /bin/mkdir -p "$priv_dir"

    local uid gid
    uid="$(/usr/bin/id -u)"
    gid="$(/usr/bin/id -g)"

    if [[ $EUID -eq 0 ]]; then
        ELEVATED=1
        ELEVATION_METHOD="already_root"
        log_msg "Running as root; collecting EFI partitions, dmesg, and protected system logs."
        /bin/zsh "$SCRIPT_PATH" --privileged-helper "$priv_dir" "$uid" "$gid" "$TARGET_VOL" || log_warn "Privileged helper exited with errors"
        record_section "elevation" "ok" "already_root"
        return 0
    fi

    if [[ "$SUDO_MODE" == "no" ]]; then
        log_msg "Admin elevation disabled (--no-sudo); using unprivileged read-only collection."
        record_section "elevation" "skipped" "disabled via --no-sudo"
        return 0
    fi

    local do_elevate=0
    if [[ "$SUDO_MODE" == "yes" ]]; then
        do_elevate=1
    elif [[ $NON_INTERACTIVE -eq 1 ]]; then
        do_elevate=0
        log_msg "Non-interactive mode without --sudo; skipping admin elevation."
        record_section "elevation" "skipped" "non-interactive without --sudo"
        return 0
    else
        local msg="Grant one-time administrator access for deeper diagnostics?

With admin access, the collector will:
- Mount unmounted EFI partitions read-only to copy sanitized config.plist & OpenCore logs (then unmount them back)
- Capture kernel dmesg and protected /var/log entries

If you click Skip, all standard hardware, OCLP, crash, and unified logs are still collected."
        if ui_ask_yes_no "OCLP Diagnostics - Optional Admin Access" "$msg" "Grant Admin Access" "Skip"; then
            do_elevate=1
        else
            log_msg "User skipped admin elevation; continuing with unprivileged read-only capture."
            record_section "elevation" "skipped" "declined by user"
            return 0
        fi
    fi

    if [[ $do_elevate -eq 1 ]]; then
        log_msg "Requesting one-time admin authorization for read-only EFI/dmesg capture..."
        if [[ $USE_DIALOGS -eq 1 ]]; then
            if /usr/bin/osascript - "$SCRIPT_PATH" "$priv_dir" "$uid" "$gid" "$TARGET_VOL" <<'APPLESCRIPT' >/dev/null 2>&1
on run argv
    set scriptPath to item 1 of argv
    set privDir to item 2 of argv
    set uidStr to item 3 of argv
    set gidStr to item 4 of argv
    set targetVol to item 5 of argv
    set cmd to "/bin/zsh " & quoted form of scriptPath & " --privileged-helper " & quoted form of privDir & " " & quoted form of uidStr & " " & quoted form of gidStr & " " & quoted form of targetVol
    do shell script cmd with administrator privileges
end run
APPLESCRIPT
            then
                ELEVATED=1
                ELEVATION_METHOD="osascript"
                record_section "elevation" "ok" "osascript administrator privileges"
            else
                log_warn "Admin authorization was canceled or failed; falling back to unprivileged collection."
                record_section "elevation" "fallback" "authorization canceled or failed"
            fi
        else
            if /usr/bin/sudo /bin/zsh "$SCRIPT_PATH" --privileged-helper "$priv_dir" "$uid" "$gid" "$TARGET_VOL"; then
                ELEVATED=1
                ELEVATION_METHOD="sudo"
                record_section "elevation" "ok" "sudo"
            else
                log_warn "sudo authorization failed; falling back to unprivileged collection."
                record_section "elevation" "fallback" "sudo failed"
            fi
            /usr/bin/sudo -k 2>/dev/null || true
        fi
    fi
}

count_displays() {
    local count
    count="$(/usr/sbin/system_profiler SPDisplaysDataType 2>/dev/null | /usr/bin/grep -c "Resolution:" || true)"
    if [[ "$count" != <-> || $count -lt 1 ]]; then
        count=1
    fi
    print -r -- "$count"
}

attach_image_file() {
    local src="$1"
    local dst_dir="$STAGE_DIR/screenshots"
    [[ -f "$src" ]] || { log_warn "Attached file not found: $src"; return 1; }
    /bin/mkdir -p "$dst_dir"
    ((ATTACHED_COUNT++))
    local ext="${src:e:l}"
    [[ -z "$ext" ]] && ext="img"
    local clean_base
    clean_base="$(print -r -- "${src:t:r}" | /usr/bin/tr -cd 'A-Za-z0-9._-' | /usr/bin/cut -c1-48)"
    [[ -z "$clean_base" ]] && clean_base="image"
    local dst="$dst_dir/attached_${ATTACHED_COUNT}_${clean_base}.${ext}"
    if /bin/cp "$src" "$dst" 2>/dev/null; then
        log_msg "Attached image: ${dst:t}"
        return 0
    fi
    log_warn "Failed to copy attached file: $src"
    return 1
}

capture_fullscreen_displays() {
    local dst_dir="$STAGE_DIR/screenshots"
    /bin/mkdir -p "$dst_dir"

    local n_disp i
    n_disp="$(count_displays)"
    local -a targets=()
    for ((i = 1; i <= n_disp; i++)); do
        targets+=("$dst_dir/screen_display_${i}.png")
    done

    /bin/sleep 1
    if /usr/sbin/screencapture -x -t png "${targets[@]}" 2>/dev/null; then
        local f
        for f in "${targets[@]}"; do
            if [[ -s "$f" ]]; then
                ((SCREENSHOT_COUNT++))
                log_msg "Captured screenshot: ${f:t}"
            else
                /bin/rm -f "$f"
            fi
        done
    else
        log_warn "screencapture full-screen capture returned non-zero status"
    fi
}

capture_interactive_screenshots() {
    local dst_dir="$STAGE_DIR/screenshots"
    /bin/mkdir -p "$dst_dir"

    local idx=1
    while true; do
        local out_png="$dst_dir/screen_selection_${idx}.png"
        log_msg "Select a window or screen region (press Space to toggle window mode, Esc to cancel)..."
        if /usr/sbin/screencapture -i -t png "$out_png" 2>/dev/null && [[ -s "$out_png" ]]; then
            ((SCREENSHOT_COUNT++))
            log_msg "Captured interactive screenshot: ${out_png:t}"
            ((idx++))
        else
            /bin/rm -f "$out_png"
            break
        fi

        if [[ $NON_INTERACTIVE -eq 1 ]]; then
            break
        fi
        if ! ui_ask_yes_no "OCLP Diagnostics - Screenshots" "Take another window or region screenshot?" "Take Another" "Done"; then
            break
        fi
    done
}

collect_screenshots() {
    local dst_dir="$STAGE_DIR/screenshots"
    local -a info_lines=()

    local f
    for f in "${ATTACH_FILES[@]}"; do
        attach_image_file "$f" || true
    done

    if [[ "$SCREENSHOT_MODE" == "none" ]]; then
        info_lines+=("Capture mode: none (--no-screenshots)")
        if [[ $ATTACHED_COUNT -gt 0 ]]; then
            /bin/mkdir -p "$dst_dir"
            {
                printf '%s\n' "${info_lines[@]}"
                print -r -- "Captured live screenshots: 0"
                print -r -- "Attached image files: $ATTACHED_COUNT"
            } > "$dst_dir/screenshots_info.txt"
            record_section "screenshots" "ok" "0 captured, $ATTACHED_COUNT attached"
        else
            record_section "screenshots" "skipped" "disabled via --no-screenshots"
        fi
        return 0
    fi

    if [[ $HAS_GUI -eq 0 ]]; then
        log_msg "No active GUI session (RecoveryOS or SSH); skipping live screenshot capture."
        info_lines+=("Capture mode: skipped (headless/RecoveryOS/SSH)")
        if [[ $ATTACHED_COUNT -gt 0 ]]; then
            /bin/mkdir -p "$dst_dir"
            {
                printf '%s\n' "${info_lines[@]}"
                print -r -- "Captured live screenshots: 0"
                print -r -- "Attached image files: $ATTACHED_COUNT"
            } > "$dst_dir/screenshots_info.txt"
            record_section "screenshots" "ok" "headless; $ATTACHED_COUNT attached"
        else
            record_section "screenshots" "skipped" "no GUI session"
        fi
        return 0
    fi

    local effective_mode="$SCREENSHOT_MODE"
    if [[ "$effective_mode" == "ask" ]]; then
        if [[ $NON_INTERACTIVE -eq 1 ]]; then
            effective_mode="none"
        else
            local -a choices=(
                "Capture full screen (all displays)"
                "Select specific window or region"
                "Attach existing photo or screenshot file(s)"
                "Skip screenshots"
            )
            local prompt_text="Include screenshots or photos of the issue?

Note: On macOS 10.15+, macOS may ask for Screen Recording permission for Terminal so other app windows appear. If only your wallpaper is captured, grant Terminal access in System Settings > Privacy & Security, or choose Attach existing photo."
            local picked
            picked="$(ui_choose_from_list "OCLP Diagnostics - Screenshots" "$prompt_text" "${choices[@]}")"
            case "$picked" in
                "Capture full screen (all displays)") effective_mode="full" ;;
                "Select specific window or region") effective_mode="interactive" ;;
                "Attach existing photo or screenshot file(s)") effective_mode="attach" ;;
                *) effective_mode="none" ;;
            esac
        fi
    fi

    case "$effective_mode" in
        full)
            info_lines+=("Capture mode: full screen (all displays)")
            capture_fullscreen_displays
            if [[ $NON_INTERACTIVE -eq 0 ]]; then
                if ui_ask_yes_no "OCLP Diagnostics - Attach Photos" "Also attach an existing screenshot or phone photo (e.g. boot/panic screen)?" "Attach File(s)" "No"; then
                    local extra_paths p
                    extra_paths="$(ui_pick_files "Select screenshots or photos to include:")"
                    while IFS= read -r p; do
                        [[ -n "$p" ]] && attach_image_file "$p"
                    done <<< "$extra_paths"
                fi
            fi
            ;;
        interactive)
            info_lines+=("Capture mode: interactive selection/window")
            capture_interactive_screenshots
            if [[ $NON_INTERACTIVE -eq 0 ]]; then
                if ui_ask_yes_no "OCLP Diagnostics - Attach Photos" "Also attach an existing screenshot or phone photo (e.g. boot/panic screen)?" "Attach File(s)" "No"; then
                    local extra_paths p
                    extra_paths="$(ui_pick_files "Select screenshots or photos to include:")"
                    while IFS= read -r p; do
                        [[ -n "$p" ]] && attach_image_file "$p"
                    done <<< "$extra_paths"
                fi
            fi
            ;;
        attach)
            info_lines+=("Capture mode: attached existing image(s)")
            local extra_paths p
            extra_paths="$(ui_pick_files "Select screenshots or photos to include:")"
            while IFS= read -r p; do
                [[ -n "$p" ]] && attach_image_file "$p"
            done <<< "$extra_paths"
            ;;
        none)
            info_lines+=("Capture mode: skipped")
            ;;
    esac

    if [[ $SCREENSHOT_COUNT -gt 0 || $ATTACHED_COUNT -gt 0 ]]; then
        /bin/mkdir -p "$dst_dir"
        {
            printf '%s\n' "${info_lines[@]}"
            print -r -- "Captured live screenshots: $SCREENSHOT_COUNT"
            print -r -- "Attached image files: $ATTACHED_COUNT"
            print -r -- "Permission note: On macOS 10.15+, live screenshots require Screen Recording permission for Terminal to include non-Terminal windows."
            print -r -- ""
            print -r -- "Files:"
            /bin/ls -lh "$dst_dir" 2>/dev/null | sanitize_text || true
        } > "$dst_dir/screenshots_info.txt"
        record_section "screenshots" "ok" "$SCREENSHOT_COUNT captured, $ATTACHED_COUNT attached"
    else
        record_section "screenshots" "skipped" "none captured or attached"
    fi
}

collect_hardware() {
    log_msg "Collecting hardware specifications and IORegistry dumps..."
    /bin/mkdir -p "$STAGE_DIR/hardware"

    local reported_model real_model build_model reported_board real_board
    reported_model="$(/usr/sbin/sysctl -n hw.model 2>/dev/null || echo "Unknown")"
    real_model="$(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:oem-product" || echo "")"
    [[ -z "$real_model" ]] && real_model="$reported_model"
    build_model="$(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:OCLP-Model" || echo "Not set")"
    reported_board="$(/usr/sbin/ioreg -l -p IODeviceTree -d 2 2>/dev/null | /usr/bin/awk -F'"' '/"board-id"/ {print $4; exit}')"
    real_board="$(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:oem-board" || echo "")"
    [[ -z "$real_board" ]] && real_board="${reported_board:-Unknown}"

    local cpu_brand cpu_cores mem_bytes mem_gb os_ver os_build xnu_rel
    cpu_brand="$(/usr/sbin/sysctl -n machdep.cpu.brand_string 2>/dev/null || echo "Unknown")"
    cpu_cores="$(/usr/sbin/sysctl -n hw.ncpu 2>/dev/null || echo "Unknown")"
    mem_bytes="$(/usr/sbin/sysctl -n hw.memsize 2>/dev/null || echo "0")"
    mem_gb="Unknown"
    if [[ "$mem_bytes" == <-> && $mem_bytes -gt 0 ]]; then
        mem_gb="$(( mem_bytes / 1073741824 )) GB"
    fi
    os_ver="$(/usr/bin/sw_vers -productVersion 2>/dev/null || echo "Unknown")"
    os_build="$(/usr/bin/sw_vers -buildVersion 2>/dev/null || echo "Unknown")"
    xnu_rel="$(/usr/bin/uname -r 2>/dev/null || echo "Unknown")"

    local avail_types
    avail_types="$(/usr/sbin/system_profiler -listDataTypes 2>/dev/null || true)"
    local -a desired_types=(
        SPHardwareDataType
        SPSoftwareDataType
        SPDisplaysDataType
        SPPCIDataType
        SPMemoryDataType
        SPNVMeDataType
        SPSerialATADataType
        SPStorageDataType
        SPAudioDataType
        SPEthernetDataType
        SPAirPortDataType
        SPBluetoothDataType
        SPNetworkDataType
        SPThunderboltDataType
        SPiBridgeDataType
        SPUSBHostDataType
        SPUSBDataType
        SPPowerDataType
        SPExtensionsDataType
    )
    local -a active_types=()
    local dt
    for dt in "${desired_types[@]}"; do
        if print -r -- "$avail_types" | /usr/bin/grep -qx "$dt"; then
            active_types+=("$dt")
        fi
    done

    if [[ ${#active_types[@]} -gt 0 ]]; then
        /usr/sbin/system_profiler -timeout 20 "${active_types[@]}" 2>&1 | sanitize_text > "$STAGE_DIR/hardware/system_profiler.txt"
    else
        print -r -- "system_profiler datatypes unavailable" > "$STAGE_DIR/hardware/system_profiler.txt"
    fi

    {
        print -r -- "=== Identity & OS ==="
        print -r -- "Real Mac Model:      $real_model"
        print -r -- "Reported SMBIOS:     $reported_model"
        print -r -- "OCLP Build Model:    $build_model"
        print -r -- "Real Board ID:       $real_board"
        print -r -- "Reported Board ID:   ${reported_board:-Unknown}"
        print -r -- "macOS Version:       $os_ver ($os_build)"
        print -r -- "XNU Kernel:          $xnu_rel"
        print -r -- "Environment:         $([[ $IS_RECOVERY -eq 1 ]] && echo "RecoveryOS/Installer" || echo "macOS Desktop/Shell")"
        print -r -- ""
        print -r -- "=== CPU & Memory ==="
        print -r -- "CPU:                 $cpu_brand ($cpu_cores logical cores)"
        print -r -- "Memory:              $mem_gb"
        print -r -- "CPU Features:        $(/usr/sbin/sysctl -n machdep.cpu.features 2>/dev/null || echo "N/A")"
        print -r -- "CPU Leaf7 Features:  $(/usr/sbin/sysctl -n machdep.cpu.leaf7_features 2>/dev/null || echo "N/A")"
        print -r -- ""
        print -r -- "=== Graphics / Displays (from system_profiler) ==="
        /usr/bin/awk '/^Graphics\/Displays:/ {in_sec=1; print; next} in_sec && /^[A-Za-z]/ {in_sec=0} in_sec {print}' "$STAGE_DIR/hardware/system_profiler.txt" 2>/dev/null || true
        print -r -- ""
        print -r -- "=== PCI Devices (Vendor:Device & Class) ==="
        /usr/sbin/ioreg -l -w0 -c IOPCIDevice 2>/dev/null | /usr/bin/awk '
            /\+-o / {
                if (name != "" && vid != "") {
                    printf "  %-28s vendor=%-8s device=%-8s class=%-10s ioname=%s\n", name, vid, did, cls, ioname
                }
                name = $0; sub(/.*\+-o /, "", name); sub(/  <.*/, "", name)
                vid = ""; did = ""; cls = ""; ioname = ""
            }
            /"vendor-id" = </ { vid = $0; sub(/.*</, "", vid); sub(/>.*/, "", vid) }
            /"device-id" = </ { did = $0; sub(/.*</, "", did); sub(/>.*/, "", did) }
            /"class-code" = </ { cls = $0; sub(/.*</, "", cls); sub(/>.*/, "", cls) }
            /"IOName" = "/ { ioname = $0; sub(/.*"IOName" = "/, "", ioname); sub(/".*/, "", ioname) }
            END {
                if (name != "" && vid != "") {
                    printf "  %-28s vendor=%-8s device=%-8s class=%-10s ioname=%s\n", name, vid, did, cls, ioname
                }
            }'
        print -r -- ""
        print -r -- "=== IODeviceTree Top-Level Model & Board ==="
        /usr/sbin/ioreg -l -p IODeviceTree -d 2 2>/dev/null | /usr/bin/grep -E '"(model|board-id|compatible)"' | sanitize_text || true
    } | sanitize_text > "$STAGE_DIR/hardware/hardware_summary.txt"

    {
        /usr/sbin/sysctl hw machdep.cpu kern.osversion kern.osrelease kern.version kern.boottime kern.bootargs 2>&1 || true
    } | sanitize_text > "$STAGE_DIR/hardware/sysctl.txt"

    /usr/sbin/ioreg -a -l -c IOPCIDevice -r 2>/dev/null | sanitize_plist_xml > "$STAGE_DIR/hardware/ioreg_pci.plist" || true
    /usr/sbin/ioreg -a -l -p IODeviceTree 2>/dev/null | sanitize_plist_xml > "$STAGE_DIR/hardware/ioreg_devicetree.plist" || true
    /usr/sbin/ioreg -a -l -c AppleUSBXHCIPCI -r 2>/dev/null | sanitize_plist_xml > "$STAGE_DIR/hardware/ioreg_usb_xhci.plist" || true
    /usr/sbin/ioreg -a -l -c AppleUSBXHCI -r 2>/dev/null | sanitize_plist_xml > "$STAGE_DIR/hardware/ioreg_usb_xhci_all.plist" || true
    /usr/sbin/ioreg -a -l -c AppleUSBHostController -r 2>/dev/null | sanitize_plist_xml > "$STAGE_DIR/hardware/ioreg_usb_hosts.plist" || true
    /usr/sbin/ioreg -a -l -c IOUSBHostDevice -r 2>/dev/null | sanitize_plist_xml > "$STAGE_DIR/hardware/ioreg_usb_devices.plist" || true

    local cls
    {
        for cls in IOAccelerator IODisplayConnect AppleGraphicsDeviceControl AMDFramebuffer AMDRadeonX4000 AMDRadeonX5000 AMDRadeonX6000 IntelFramebuffer NVDA; do
            print -r -- "=== ioreg class: $cls ==="
            /usr/sbin/ioreg -l -w0 -c "$cls" -r 2>&1 || true
            print -r -- ""
        done
    } | sanitize_text > "$STAGE_DIR/hardware/ioreg_graphics.txt"

    {
        for cls in AppleHDAController IO80211Controller AirPort_BrcmNIC IOBluetoothHostController; do
            print -r -- "=== ioreg class: $cls ==="
            /usr/sbin/ioreg -l -w0 -c "$cls" -r 2>&1 || true
            print -r -- ""
        done
    } | sanitize_text > "$STAGE_DIR/hardware/ioreg_audio_net.txt"

    {
        for cls in AppleSEPManager AppleUSBiBridge IOBufferCopyController AppleKeyStore BridgeAudioController BridgeAudioCommunication; do
            print -r -- "=== ioreg class: $cls ==="
            /usr/sbin/ioreg -l -w0 -c "$cls" -r 2>&1 || true
            print -r -- ""
        done
    } | sanitize_text > "$STAGE_DIR/hardware/ioreg_t2_bridge.txt"

    record_section "hardware" "ok" "real_model=$real_model reported=$reported_model"
}

collect_system_state() {
    log_msg "Collecting OS, security, disk, kext, and NVRAM state..."
    /bin/mkdir -p "$STAGE_DIR/system"

    {
        print -r -- "=== Timestamp (UTC) ==="
        /bin/date -u
        print -r -- ""
        print -r -- "=== sw_vers & uname ==="
        /usr/bin/sw_vers 2>&1 || true
        /usr/bin/uname -a 2>&1 || true
        /usr/bin/uptime 2>&1 || true
        print -r -- ""
        print -r -- "=== SIP, Authenticated Root, FileVault, Gatekeeper ==="
        /usr/bin/csrutil status 2>&1 || true
        /usr/bin/csrutil authenticated-root status 2>&1 || true
        /usr/bin/fdesetup status 2>&1 || true
        /usr/sbin/spctl --status 2>&1 || true
        print -r -- ""
        print -r -- "=== Boot Args & Security NVRAM ==="
        print -r -- "boot-args:         $(nvram_get_clean "7C436110-AB2A-4BBB-A880-FE41995C9F82:boot-args" || echo "(not set)")"
        print -r -- "csr-active-config: $(nvram_get_clean "7C436110-AB2A-4BBB-A880-FE41995C9F82:csr-active-config" || echo "(not set)")"
        print -r -- "OCLP-Settings:     $(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:OCLP-Settings" || echo "(not set)")"
        print -r -- ""
        print -r -- "=== Power Management (pmset -g) ==="
        /usr/bin/pmset -g 2>&1 || true
        print -r -- ""
        print -r -- "=== Power Assertions ==="
        /usr/bin/pmset -g assertions 2>&1 || true
    } | sanitize_text > "$STAGE_DIR/system/os_and_security.txt"

    /usr/sbin/nvram -p 2>&1 | sanitize_text > "$STAGE_DIR/system/nvram.txt" || true

    {
        print -r -- "=== diskutil list ==="
        /usr/sbin/diskutil list 2>&1 || true
        print -r -- ""
        print -r -- "=== diskutil apfs list ==="
        /usr/sbin/diskutil apfs list 2>&1 || true
        print -r -- ""
        print -r -- "=== APFS Snapshots on / ==="
        /usr/sbin/diskutil apfs listSnapshots / 2>&1 || true
        print -r -- ""
        print -r -- "=== mount ==="
        /sbin/mount 2>&1 || true
        print -r -- ""
        print -r -- "=== df -h ==="
        /bin/df -h 2>&1 || true
    } | sanitize_text > "$STAGE_DIR/system/disks_and_apfs.txt"

    {
        print -r -- "=== Loaded Kexts ==="
        if /usr/bin/kmutil showloaded --no-kernel-components >/dev/null 2>&1; then
            /usr/bin/kmutil showloaded --no-kernel-components 2>&1 || true
        elif [[ -x "/usr/sbin/kextstat" ]]; then
            /usr/sbin/kextstat -l 2>&1 || true
        else
            print -r -- "Neither kmutil nor kextstat available"
        fi
        print -r -- ""
        print -r -- "=== /Library/Extensions ==="
        /bin/ls -la /Library/Extensions 2>&1 || true
        print -r -- ""
        print -r -- "=== /Library/StagedExtensions ==="
        /bin/ls -la /Library/StagedExtensions 2>&1 || true
    } | sanitize_text > "$STAGE_DIR/system/kexts_and_extensions.txt"

    {
        print -r -- "=== /Library/LaunchDaemons ==="
        /bin/ls -la /Library/LaunchDaemons 2>&1 || true
        print -r -- ""
        print -r -- "=== /Library/LaunchAgents ==="
        /bin/ls -la /Library/LaunchAgents 2>&1 || true
        print -r -- ""
        print -r -- "=== ~/Library/LaunchAgents ==="
        /bin/ls -la "$REAL_HOME/Library/LaunchAgents" 2>&1 || true
        print -r -- ""
        print -r -- "=== /Library/PrivilegedHelperTools ==="
        /bin/ls -la /Library/PrivilegedHelperTools 2>&1 || true
    } | sanitize_text > "$STAGE_DIR/system/launch_items.txt"

    if [[ -s "$WORK_DIR/privileged/dmesg.raw" ]]; then
        sanitize_text < "$WORK_DIR/privileged/dmesg.raw" > "$STAGE_DIR/system/dmesg.txt"
    else
        print -r -- "dmesg skipped (requires admin elevation)" > "$STAGE_DIR/system/dmesg.txt"
    fi

    record_section "system" "ok" "elevated=$ELEVATED"
}

collect_oclp_state() {
    log_msg "Collecting OCLP state, root patch manifest, KDKs, and patcher logs..."
    /bin/mkdir -p "$STAGE_DIR/oclp/logs"

    {
        print -r -- "=== Booted OpenCore / OCLP NVRAM ==="
        print -r -- "OCLP-Version:      $(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:OCLP-Version" || echo "(not set)")"
        print -r -- "OCLP-Model:        $(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:OCLP-Model" || echo "(not set)")"
        print -r -- "OCLP-Settings:     $(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:OCLP-Settings" || echo "(not set)")"
        print -r -- "opencore-version:  $(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:opencore-version" || echo "(not set)")"
        print -r -- "oem-product:       $(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:oem-product" || echo "(not set)")"
        print -r -- "oem-board:         $(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:oem-board" || echo "(not set)")"
        print -r -- "boot-path:         $(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:boot-path" || echo "(not set)")"
        print -r -- ""
        print -r -- "=== Installed OCLP App Bundles ==="
        local app_path aver abuild
        for app_path in \
            "/Applications/OpenCore-Patcher.app" \
            "/Library/Application Support/Dortania/OpenCore-Patcher.app" \
            "$REAL_HOME/Applications/OpenCore-Patcher.app"
        do
            if [[ -d "$app_path" ]]; then
                aver="$(plist_read_key "$app_path/Contents/Info.plist" "CFBundleShortVersionString" || echo "unknown")"
                abuild="$(plist_read_key "$app_path/Contents/Info.plist" "CFBundleVersion" || echo "unknown")"
                print -r -- "  $app_path -> $aver ($abuild)"
            fi
        done
        print -r -- ""
        print -r -- "=== /System/Library/CoreServices/OpenCore-Legacy-Patcher.plist ==="
        if [[ -f "/System/Library/CoreServices/OpenCore-Legacy-Patcher.plist" ]]; then
            /usr/bin/plutil -p "/System/Library/CoreServices/OpenCore-Legacy-Patcher.plist" 2>&1 || true
        else
            print -r -- "Not present (root patches not applied or volume sealed)"
        fi
        print -r -- ""
        print -r -- "=== /Library/Developer/KDKs ==="
        /bin/ls -la /Library/Developer/KDKs 2>&1 || true
        print -r -- ""
        print -r -- "=== /Library/Application Support/Dortania ==="
        /bin/ls -la "/Library/Application Support/Dortania" 2>&1 || true
        print -r -- ""
        print -r -- "=== /Library/Application Support/Dortania/MetallibSupportPkg ==="
        /bin/ls -la "/Library/Application Support/Dortania/MetallibSupportPkg" 2>&1 || true
    } | sanitize_text > "$STAGE_DIR/oclp/oclp_state.txt"

    if [[ -f "/System/Library/CoreServices/OpenCore-Legacy-Patcher.plist" ]]; then
        /usr/bin/plutil -convert xml1 -o "$STAGE_DIR/oclp/root_patch_manifest.plist" "/System/Library/CoreServices/OpenCore-Legacy-Patcher.plist" 2>/dev/null || true
    fi

    if [[ -f "/Users/Shared/.com.dortania.opencore-legacy-patcher.plist" ]]; then
        /usr/bin/plutil -convert xml1 -o "$WORK_DIR/global_settings.xml" "/Users/Shared/.com.dortania.opencore-legacy-patcher.plist" 2>/dev/null || true
        if [[ -f "$WORK_DIR/global_settings.xml" ]]; then
            sanitize_plist_xml < "$WORK_DIR/global_settings.xml" | sanitize_text > "$STAGE_DIR/oclp/global_settings.plist"
        fi
    fi

    typeset -U app_logs
    app_logs=(
        "$REAL_HOME/Library/Logs/Dortania"/OpenCore-Patcher*.log(N.om[1,10])
        "$REAL_HOME/Library/Logs"/OpenCore-Patcher*.log(N.om[1,5])
        /Users/Shared/OpenCore-Patcher*.log(N.om[1,5])
        /tmp/OpenCore-Patcher*.log(N.om[1,5])
        "$REAL_HOME/Library/Logs"/Dortania/*ocpbp*.log(N.om[1,5])
        "$REAL_HOME/Library/Logs"/*Bridge*/*.log(N.om[1,4])
    )
    local lf
    for lf in "${app_logs[@]}"; do
        [[ -f "$lf" && -r "$lf" ]] || continue
        sanitize_text < "$lf" > "$STAGE_DIR/oclp/logs/${lf:t}"
        ((APP_LOG_COUNT++))
    done

    record_section "oclp" "ok" "$APP_LOG_COUNT patcher logs"
}

collect_efi() {
    log_msg "Collecting sanitized EFI configurations and OpenCore boot logs..."
    /bin/mkdir -p "$STAGE_DIR/efi"

    typeset -A captured_devs
    if [[ -d "$WORK_DIR/privileged/efi" ]]; then
        local subdir ocl dev_name
        for subdir in "$WORK_DIR/privileged/efi"/*(/N); do
            /bin/cp -R "$subdir" "$STAGE_DIR/efi/${subdir:t}" 2>/dev/null || true
            dev_name="${subdir:t}"
            dev_name="${dev_name#esp_}"
            captured_devs[$dev_name]=1
            [[ -f "$subdir/inventory.txt" ]] && ((EFI_COUNT++))
            for ocl in "$subdir"/opencore-*.txt "$subdir"/Lilu_*.txt; do
                [[ -f "$ocl" ]] && ((OC_LOG_COUNT++))
            done
        done
    fi
    if [[ -f "$WORK_DIR/privileged/efi_discovery.txt" ]]; then
        sanitize_text < "$WORK_DIR/privileged/efi_discovery.txt" > "$STAGE_DIR/efi/efi_discovery.txt"
    else
        {
            print -r -- "Admin elevation not active; scanning already-mounted volumes and --efi paths only."
            /usr/sbin/diskutil list 2>/dev/null | /usr/bin/grep -E "EFI" || true
        } > "$STAGE_DIR/efi/efi_discovery.txt"
    fi

    local idx=0 efi_p
    for efi_p in "${EXTRA_EFIS[@]}"; do
        ((idx++))
        if [[ -d "$efi_p" ]]; then
            local clean_efi_tag
            clean_efi_tag="$(print -r -- "${efi_p:t}" | /usr/bin/tr -cd 'A-Za-z0-9._-')"
            capture_efi_tree_from "$efi_p" "explicit_${idx}_${clean_efi_tag:-efi}" "$STAGE_DIR/efi" || true
            print -r -- "Explicit --efi path inspected: $(sanitize_string "$efi_p")" >> "$STAGE_DIR/efi/efi_discovery.txt"
        else
            log_warn "Specified --efi path not found: $efi_p"
        fi
    done

    # Scan mounted volumes not already captured via privileged GPT EFI pass (e.g. MBR USBs or unprivileged runs)
    local vol v_idx=0 vol_dev tag
    for vol in /Volumes/*; do
        [[ -d "$vol" ]] || continue
        if [[ -d "$vol/EFI/OC" || -n "$(print -r -- "$vol"/opencore-*.txt(N) "$vol"/EFI/OC/opencore-*.txt(N))" ]]; then
            vol_dev="$(/usr/sbin/diskutil info "$vol" 2>/dev/null | /usr/bin/awk -F': *' '/Device Identifier:/ {print $2; exit}')"
            if [[ -n "$vol_dev" && -n "${captured_devs[$vol_dev]:-}" ]]; then
                continue
            fi
            ((v_idx++))
            tag="vol_${v_idx}_$(print -r -- "${vol:t}" | /usr/bin/tr -cd 'A-Za-z0-9._-')"
            capture_efi_tree_from "$vol" "$tag" "$STAGE_DIR/efi" || true
        fi
    done

    if [[ -d "/EFI/OC" ]]; then
        capture_efi_tree_from "/" "root_efi" "$STAGE_DIR/efi" || true
    fi

    record_section "efi" "ok" "$EFI_COUNT EFI trees, $OC_LOG_COUNT OpenCore/Lilu logs"
}

collect_crash_and_var_logs() {
    log_msg "Collecting kernel panics, crash reports, and /var/log files..."
    /bin/mkdir -p "$STAGE_DIR/logs/diagnostic_reports" "$STAGE_DIR/logs/var_log"

    typeset -A seen_diag
    local df base safe_base

    if [[ -d "$WORK_DIR/privileged/diagnostic_reports" ]]; then
        for df in "$WORK_DIR/privileged/diagnostic_reports"/*(N.); do
            base="${df:t}"
            seen_diag[$base]=1
            safe_base="$(sanitize_filename "$base")"
            sanitize_text < "$df" > "$STAGE_DIR/logs/diagnostic_reports/$safe_base"
            ((PANIC_COUNT++))
        done
    fi

    typeset -a diag_sources=(
        /Library/Logs/DiagnosticReports/*.panic(N.om[1,25])
        /Library/Logs/DiagnosticReports/*.gpuRestart(N.om[1,15])
        /Library/Logs/DiagnosticReports/*Bridge*(N.om[1,20])
        /Library/Logs/DiagnosticReports/*SEP*(N.om[1,20])
        /Library/Logs/DiagnosticReports/*.ips(N.om[1,40])
        /Library/Logs/DiagnosticReports/*.crash(N.om[1,25])
        /Library/Logs/DiagnosticReports/*.diag(N.om[1,15])
        "$REAL_HOME/Library/Logs/DiagnosticReports"/*OpenCore*(N.om[1,15])
        "$REAL_HOME/Library/Logs/DiagnosticReports"/*WindowServer*(N.om[1,10])
        "$REAL_HOME/Library/Logs/DiagnosticReports"/*.ips(N.om[1,20])
        "$REAL_HOME/Library/Logs/DiagnosticReports"/*.crash(N.om[1,15])
    )
    for df in "${diag_sources[@]}"; do
        [[ -f "$df" && -r "$df" ]] || continue
        base="${df:t}"
        [[ -n "${seen_diag[$base]:-}" ]] && continue
        seen_diag[$base]=1
        safe_base="$(sanitize_filename "$base")"
        sanitize_text < "$df" > "$STAGE_DIR/logs/diagnostic_reports/$safe_base"
        ((PANIC_COUNT++))
    done

    typeset -A seen_var
    if [[ -d "$WORK_DIR/privileged/var_log" ]]; then
        for df in "$WORK_DIR/privileged/var_log"/*(N.); do
            base="${df:t}"
            seen_var[$base]=1
            sanitize_text < "$df" > "$STAGE_DIR/logs/var_log/$base"
            ((VAR_LOG_COUNT++))
        done
    fi

    local lf
    for lf in /private/var/log/install.log /private/var/log/system.log /private/var/log/wifi.log /private/var/log/fsck_apfs.log /private/var/log/fsck_hfs.log; do
        [[ -f "$lf" && -r "$lf" ]] || continue
        base="${lf:t}"
        [[ -n "${seen_var[$base]:-}" ]] && continue
        seen_var[$base]=1
        /usr/bin/tail -n 25000 "$lf" 2>/dev/null | sanitize_text > "$STAGE_DIR/logs/var_log/$base"
        ((VAR_LOG_COUNT++))
    done

    record_section "diagnostic_and_var_logs" "ok" "$PANIC_COUNT diagnostic reports, $VAR_LOG_COUNT var_log files"
}

collect_unified_logs() {
    if [[ $INCLUDE_UNIFIED_LOG -eq 0 ]]; then
        log_msg "Unified log capture skipped (--no-unified-log)."
        record_section "unified_logs" "skipped" "disabled via --no-unified-log"
        return 0
    fi

    if [[ ! -x "/usr/bin/log" ]]; then
        log_warn "/usr/bin/log not available in this environment; skipping unified logs."
        record_section "unified_logs" "skipped" "/usr/bin/log unavailable"
        return 0
    fi

    /bin/mkdir -p "$STAGE_DIR/logs/unified_filtered" "$STAGE_DIR/logs/unified_full"

    # Cap boot-level kernel window at 24h on long-uptime Macs
    local -a boot_win_args=(--last boot)
    local boot_sec now_sec age_sec
    boot_sec="$(/usr/sbin/sysctl -n kern.boottime 2>/dev/null | /usr/bin/awk -F'sec = |,' '{print $2}')"
    now_sec="$(/bin/date +%s)"
    if [[ "$boot_sec" == <-> && "$now_sec" == <-> ]]; then
        age_sec=$(( now_sec - boot_sec ))
        if [[ $age_sec -gt 86400 ]]; then
            boot_win_args=(--last 24h)
        fi
    fi

    local -a full_win_args=()
    if [[ "$LOG_WINDOW" == "boot" ]]; then
        full_win_args=("${boot_win_args[@]}")
    else
        full_win_args=(--last "$LOG_WINDOW")
    fi

    # Pass 1: Full-boot kernel log (indexed by process == "kernel", captures early boot + drivers)
    log_msg "Collecting macOS Unified Logs [1/3]: full-boot kernel log (${boot_win_args[*]})..."
    local kernel_boot_log="$STAGE_DIR/logs/unified_filtered/kernel_full_boot.log"
    /usr/bin/log show "${boot_win_args[@]}" --style compact --color none \
        --predicate 'process == "kernel"' \
        2>&1 | sanitize_text > "$kernel_boot_log" || true

    # Pass 2: Full unfiltered unified log for the selected window (default 3h)
    log_msg "Collecting macOS Unified Logs [2/3]: full unfiltered log (${full_win_args[*]})..."
    local full_log="$STAGE_DIR/logs/unified_full/unified_boot_full.log"
    /usr/bin/log show "${full_win_args[@]}" --style compact --color none \
        2>&1 | sanitize_text > "$full_log" || true

    # Pass 3: Single local awk pass splitting subsystem slices out of captured logs (zero extra datastore scans)
    log_msg "Collecting macOS Unified Logs [3/3]: generating subsystem slices..."
    local f_kern="$STAGE_DIR/logs/unified_filtered/kernel_and_kexts.log"
    local f_gfx="$STAGE_DIR/logs/unified_filtered/graphics_and_metal.log"
    local f_io="$STAGE_DIR/logs/unified_filtered/hardware_io.log"
    local f_oclp="$STAGE_DIR/logs/unified_filtered/oclp_and_installer.log"
    : > "$f_kern"
    : > "$f_gfx"
    : > "$f_io"
    : > "$f_oclp"

    LC_ALL=C /usr/bin/awk \
        -v fk="$f_kern" -v fg="$f_gfx" -v fi="$f_io" -v fo="$f_oclp" '
    {
        low = tolower($0)
        if (index(low, "kernel[") > 0 || index(low, "kextd[") > 0 || index(low, "kmutil[") > 0 ||
            index(low, "amfid[") > 0 || index(low, "com.apple.kext") > 0 || index(low, "amfi") > 0 ||
            index(low, "sandbox") > 0 || index(low, "lilu") > 0 || index(low, "whatevergreen") > 0 ||
            index(low, "opencore") > 0) {
            print $0 >> fk
        }
        if (index(low, "windowserver[") > 0 || index(low, "skylight") > 0 || index(low, "metal") > 0 ||
            index(low, "coredisplay") > 0 || index(low, "gpu") > 0 || index(low, "radeon") > 0 ||
            index(low, "nvda") > 0 || index(low, "intelframebuffer") > 0 || index(low, "agdc") > 0) {
            print $0 >> fg
        }
        if (index(low, "wifi") > 0 || index(low, "airport") > 0 || index(low, "bluetooth") > 0 ||
            index(low, "coreaudio") > 0 || index(low, "io80211") > 0 || index(low, "applesep") > 0 ||
            index(low, "bridge") > 0 || index(low, "nvme") > 0 || index(low, "thunderbolt") > 0 ||
            index(low, "usb") > 0 || index(low, "hda") > 0) {
            print $0 >> fi
        }
        if (index(low, "opencore") > 0 || index(low, "dortania") > 0 || index(low, "installer[") > 0 ||
            index(low, "softwareupdated[") > 0 || index(low, "osinstallersetupd[") > 0 ||
            index(low, "installd[") > 0 || index(low, "kdk") > 0 || index(low, "metallib") > 0) {
            print $0 >> fo
        }
    }' "$kernel_boot_log" "$full_log" 2>/dev/null || true

    local full_bytes kern_bytes
    full_bytes="$(/usr/bin/stat -f%z "$full_log" 2>/dev/null || echo 0)"
    kern_bytes="$(/usr/bin/stat -f%z "$kernel_boot_log" 2>/dev/null || echo 0)"
    record_section "unified_logs" "ok" "kernel=${boot_win_args[*]} (${kern_bytes}B) full=${full_win_args[*]} (${full_bytes}B)"
}

collect_offline_target() {
    [[ -n "$TARGET_VOL" ]] || return 0

    if [[ ! -d "$TARGET_VOL" ]]; then
        log_warn "Offline target path does not exist: $TARGET_VOL"
        record_section "offline_target" "failed" "path not found"
        return 0
    fi

    log_msg "Collecting diagnostics from offline target volume: $TARGET_VOL"
    /bin/mkdir -p "$STAGE_DIR/offline_target/oclp_logs" "$STAGE_DIR/offline_target/diagnostic_reports" "$STAGE_DIR/offline_target/var_log"

    local sys_root="$TARGET_VOL"
    local data_root="$TARGET_VOL"
    if [[ -d "${TARGET_VOL} - Data" ]]; then
        data_root="${TARGET_VOL} - Data"
    elif [[ "$TARGET_VOL" == *" - Data" && -d "${TARGET_VOL% - Data}" ]]; then
        sys_root="${TARGET_VOL% - Data}"
    fi

    {
        print -r -- "Target System Root: $sys_root"
        print -r -- "Target Data Root:   $data_root"
        print -r -- ""
        print -r -- "=== Target SystemVersion.plist ==="
        if [[ -f "$sys_root/System/Library/CoreServices/SystemVersion.plist" ]]; then
            /usr/bin/plutil -p "$sys_root/System/Library/CoreServices/SystemVersion.plist" 2>&1 || true
        else
            print -r -- "Not found"
        fi
        print -r -- ""
        print -r -- "=== Target OpenCore-Legacy-Patcher.plist ==="
        if [[ -f "$sys_root/System/Library/CoreServices/OpenCore-Legacy-Patcher.plist" ]]; then
            /usr/bin/plutil -p "$sys_root/System/Library/CoreServices/OpenCore-Legacy-Patcher.plist" 2>&1 || true
        else
            print -r -- "Not found"
        fi
        print -r -- ""
        print -r -- "=== Target /Library/Extensions ==="
        /bin/ls -la "$data_root/Library/Extensions" 2>&1 || true
        print -r -- ""
        print -r -- "=== Target /Library/Developer/KDKs ==="
        /bin/ls -la "$data_root/Library/Developer/KDKs" 2>&1 || true
    } | sanitize_text > "$STAGE_DIR/offline_target/target_info.txt"

    if [[ -f "$sys_root/System/Library/CoreServices/OpenCore-Legacy-Patcher.plist" ]]; then
        /usr/bin/plutil -convert xml1 -o "$STAGE_DIR/offline_target/root_patch_manifest.plist" "$sys_root/System/Library/CoreServices/OpenCore-Legacy-Patcher.plist" 2>/dev/null || true
    fi

    if [[ -f "$data_root/Users/Shared/.com.dortania.opencore-legacy-patcher.plist" ]]; then
        /usr/bin/plutil -convert xml1 -o "$WORK_DIR/off_settings.xml" "$data_root/Users/Shared/.com.dortania.opencore-legacy-patcher.plist" 2>/dev/null || true
        if [[ -f "$WORK_DIR/off_settings.xml" ]]; then
            sanitize_plist_xml < "$WORK_DIR/off_settings.xml" | sanitize_text > "$STAGE_DIR/offline_target/global_settings.plist"
        fi
    fi

    local off_logs=0 off_diags=0 off_vars=0 f
    typeset -a target_oclp_logs=(
        "$data_root"/Users/*/Library/Logs/Dortania/OpenCore-Patcher*.log(N.om[1,10])
        "$data_root"/Users/*/Library/Logs/Dortania/*ocpbp*.log(N.om[1,5])
        "$data_root"/Users/*/Library/Logs/*Bridge*/*.log(N.om[1,4])
        "$data_root"/Users/Shared/OpenCore-Patcher*.log(N.om[1,5])
    )
    for f in "${target_oclp_logs[@]}"; do
        [[ -f "$f" && -r "$f" ]] || continue
        sanitize_text < "$f" > "$STAGE_DIR/offline_target/oclp_logs/${f:t}"
        ((off_logs++))
    done

    if [[ -d "$WORK_DIR/privileged/offline_diag" ]]; then
        for f in "$WORK_DIR/privileged/offline_diag"/*(N.); do
            sanitize_text < "$f" > "$STAGE_DIR/offline_target/diagnostic_reports/$(sanitize_filename "${f:t}")"
            ((off_diags++))
        done
    fi
    if [[ $off_diags -eq 0 ]]; then
        typeset -a target_diags=(
            "$data_root"/Library/Logs/DiagnosticReports/*.panic(N.om[1,25])
            "$data_root"/Library/Logs/DiagnosticReports/*.gpuRestart(N.om[1,15])
            "$data_root"/Library/Logs/DiagnosticReports/*Bridge*(N.om[1,20])
            "$data_root"/Library/Logs/DiagnosticReports/*SEP*(N.om[1,20])
            "$data_root"/Library/Logs/DiagnosticReports/*.ips(N.om[1,30])
            "$data_root"/Library/Logs/DiagnosticReports/*.crash(N.om[1,20])
        )
        for f in "${target_diags[@]}"; do
            [[ -f "$f" && -r "$f" ]] || continue
            sanitize_text < "$f" > "$STAGE_DIR/offline_target/diagnostic_reports/$(sanitize_filename "${f:t}")"
            ((off_diags++))
        done
    fi

    if [[ -d "$WORK_DIR/privileged/offline_var_log" ]]; then
        for f in "$WORK_DIR/privileged/offline_var_log"/*(N.); do
            sanitize_text < "$f" > "$STAGE_DIR/offline_target/var_log/${f:t}"
            ((off_vars++))
        done
    fi
    if [[ $off_vars -eq 0 ]]; then
        for f in "$data_root"/private/var/log/install.log "$data_root"/private/var/log/system.log "$data_root"/private/var/log/wifi.log "$data_root"/private/var/log/fsck_apfs.log; do
            [[ -f "$f" && -r "$f" ]] || continue
            /usr/bin/tail -n 25000 "$f" 2>/dev/null | sanitize_text > "$STAGE_DIR/offline_target/var_log/${f:t}"
            ((off_vars++))
        done
    fi

    OFFLINE_CAPTURED=1
    record_section "offline_target" "ok" "oclp_logs=$off_logs diag=$off_diags var_log=$off_vars"
}

collect_optional_sysdiagnose() {
    [[ $INCLUDE_SYSDIAGNOSE -eq 1 ]] || return 0
    if [[ ! -x "/usr/bin/sysdiagnose" ]]; then
        log_warn "sysdiagnose binary unavailable."
        record_section "sysdiagnose" "skipped" "binary unavailable"
        return 0
    fi
    log_msg "Running Apple sysdiagnose (--sysdiagnose requested; output is large and unredacted)..."
    /bin/mkdir -p "$STAGE_DIR/sysdiagnose"
    if /usr/bin/sysdiagnose -b -u -f "$STAGE_DIR/sysdiagnose" >/dev/null 2>&1; then
        record_section "sysdiagnose" "ok" "captured (unredacted binary archive)"
    else
        log_warn "sysdiagnose failed or requires root."
        record_section "sysdiagnose" "failed" "sysdiagnose returned non-zero"
    fi
}

generate_summary_and_manifest() {
    local real_model reported_model build_model os_ver os_build xnu_rel oclp_nvram oc_nvram
    reported_model="$(/usr/sbin/sysctl -n hw.model 2>/dev/null || echo "Unknown")"
    real_model="$(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:oem-product" || echo "")"
    [[ -z "$real_model" ]] && real_model="$reported_model"
    build_model="$(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:OCLP-Model" || echo "Not set")"
    os_ver="$(/usr/bin/sw_vers -productVersion 2>/dev/null || echo "Unknown")"
    os_build="$(/usr/bin/sw_vers -buildVersion 2>/dev/null || echo "Unknown")"
    xnu_rel="$(/usr/bin/uname -r 2>/dev/null || echo "Unknown")"
    oclp_nvram="$(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:OCLP-Version" || echo "Not set")"
    oc_nvram="$(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:opencore-version" || echo "Not set")"

    local root_patch_ver="Not patched / unknown"
    if [[ -f "/System/Library/CoreServices/OpenCore-Legacy-Patcher.plist" ]]; then
        local rpv rpd
        rpv="$(plist_read_key "/System/Library/CoreServices/OpenCore-Legacy-Patcher.plist" "OpenCore Legacy Patcher" || echo "unknown")"
        rpd="$(plist_read_key "/System/Library/CoreServices/OpenCore-Legacy-Patcher.plist" "Time Patched" || echo "")"
        root_patch_ver="${rpv}${rpd:+ ($rpd)}"
    fi

    local sip_line auth_root_line
    sip_line="$(/usr/bin/csrutil status 2>&1 | /usr/bin/head -n 1 || echo "Unknown")"
    auth_root_line="$(/usr/bin/csrutil authenticated-root status 2>&1 | /usr/bin/head -n 1 || echo "Unknown")"

    local safe_stage safe_note safe_target
    safe_stage="$(sanitize_string "$ISSUE_STAGE")"
    safe_note="$(sanitize_string "$ISSUE_NOTE")"
    safe_target="$(sanitize_string "$TARGET_VOL")"

    local ts_utc
    ts_utc="$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)"

    {
        print -r -- "# OCLP Diagnostic Bundle Summary"
        print -r -- ""
        print -r -- "- Captured (UTC): $ts_utc"
        print -r -- "- Collector Version: $SCRIPT_VERSION"
        print -r -- "- Environment: $([[ $IS_RECOVERY -eq 1 ]] && echo "RecoveryOS/Installer" || echo "macOS") (elevated: $ELEVATION_METHOD)"
        [[ -n "$safe_stage" ]] && print -r -- "- Reported Stage: $safe_stage"
        [[ -n "$safe_note" ]] && print -r -- "- User Note: $safe_note"
        print -r -- ""
        print -r -- "## System Snapshot"
        print -r -- ""
        print -r -- "- Real Mac Model: \`$real_model\` (Reported SMBIOS: \`$reported_model\`, OCLP Build Model: \`$build_model\`)"
        print -r -- "- macOS: \`$os_ver ($os_build)\` / XNU \`$xnu_rel\`"
        print -r -- "- Booted OpenCore: \`$oc_nvram\` | Booted OCLP: \`$oclp_nvram\`"
        print -r -- "- Root Patch Status: \`$root_patch_ver\`"
        print -r -- "- SIP: $sip_line"
        print -r -- "- Authenticated Root: $auth_root_line"
        [[ $OFFLINE_CAPTURED -eq 1 ]] && print -r -- "- Offline Target Volume: \`$safe_target\`"
        print -r -- ""
        print -r -- "## Collected Contents"
        print -r -- ""
        print -r -- "- Hardware specs & sanitized IORegistry XML: \`hardware/\`"
        print -r -- "- OS, security, NVRAM, disks, kexts, dmesg: \`system/\`"
        print -r -- "- OCLP state, root patch manifest, settings, logs ($APP_LOG_COUNT): \`oclp/\`"
        print -r -- "- Sanitized EFI configs ($EFI_COUNT) & OpenCore/Lilu logs ($OC_LOG_COUNT): \`efi/\`"
        print -r -- "- Kernel panics & crash reports ($PANIC_COUNT), /var/log ($VAR_LOG_COUNT): \`logs/\`"
        print -r -- "- Unified logs (filtered + full plain text): \`logs/unified_filtered/\`, \`logs/unified_full/\`"
        print -r -- "- Screenshots ($SCREENSHOT_COUNT captured, $ATTACHED_COUNT attached): \`screenshots/\`"
        print -r -- ""
        print -r -- "## Automatic Privacy Redaction"
        print -r -- ""
        print -r -- "Before packaging, the collector automatically scrubbed:"
        print -r -- "- SystemSerialNumber, MLB, SystemUUID, ROM, Hardware UUID, Provisioning UDID, IOPlatformSerialNumber, IOPlatformUUID"
        print -r -- "- MAC addresses, USB serial numbers, FindMy/iCloud/Bluetooth NVRAM tokens, OCLP-Spoofed-SN/MLB"
        print -r -- "- Wi-Fi SSIDs/BSSIDs/passphrases, email addresses, and local \`/Users/<username>\` paths (preserving \`/Users/Shared\`)"
        print -r -- ""
        if [[ ${#WARNINGS[@]} -gt 0 ]]; then
            print -r -- "## Warnings"
            print -r -- ""
            local w
            for w in "${WARNINGS[@]}"; do
                print -r -- "- $(sanitize_string "$w")"
            done
            print -r -- ""
        fi
        print -r -- "## Paste-Ready GitHub Issue Snippet"
        print -r -- ""
        print -r -- "\`\`\`"
        print -r -- "Model: $real_model (SMBIOS: $reported_model, OCLP Build: $build_model)"
        print -r -- "macOS: $os_ver ($os_build) | XNU $xnu_rel"
        print -r -- "Booted OC / OCLP: $oc_nvram / $oclp_nvram"
        print -r -- "Root Patches: $root_patch_ver"
        print -r -- "SIP: $sip_line | AuthRoot: $auth_root_line"
        [[ -n "$safe_stage" ]] && print -r -- "Stage: $safe_stage"
        [[ -n "$safe_note" ]] && print -r -- "Note: $safe_note"
        print -r -- "\`\`\`"
    } | sanitize_text > "$STAGE_DIR/SUMMARY.md"

    {
        print -r -- "{"
        print -r -- "  \"schema_version\": 1,"
        print -r -- "  \"collector_version\": \"$(json_escape "$SCRIPT_VERSION")\","
        print -r -- "  \"captured_utc\": \"$(json_escape "$ts_utc")\","
        print -r -- "  \"bundle_name\": \"$(json_escape "$BUNDLE_NAME")\","
        print -r -- "  \"environment\": {"
        print -r -- "    \"is_recovery\": $([[ $IS_RECOVERY -eq 1 ]] && echo true || echo false),"
        print -r -- "    \"has_gui\": $([[ $HAS_GUI -eq 1 ]] && echo true || echo false),"
        print -r -- "    \"elevated\": $([[ $ELEVATED -eq 1 ]] && echo true || echo false),"
        print -r -- "    \"elevation_method\": \"$(json_escape "$ELEVATION_METHOD")\""
        print -r -- "  },"
        print -r -- "  \"host\": {"
        print -r -- "    \"real_model\": \"$(json_escape "$real_model")\","
        print -r -- "    \"reported_model\": \"$(json_escape "$reported_model")\","
        print -r -- "    \"build_model\": \"$(json_escape "$build_model")\","
        print -r -- "    \"macos_version\": \"$(json_escape "$os_ver")\","
        print -r -- "    \"macos_build\": \"$(json_escape "$os_build")\","
        print -r -- "    \"xnu_release\": \"$(json_escape "$xnu_rel")\","
        print -r -- "    \"oclp_nvram_version\": \"$(json_escape "$oclp_nvram")\","
        print -r -- "    \"opencore_nvram_version\": \"$(json_escape "$oc_nvram")\","
        print -r -- "    \"root_patch_status\": \"$(json_escape "$root_patch_ver")\""
        print -r -- "  },"
        print -r -- "  \"issue\": {"
        print -r -- "    \"stage\": \"$(json_escape "$safe_stage")\","
        print -r -- "    \"note\": \"$(json_escape "$safe_note")\""
        print -r -- "  },"
        print -r -- "  \"counts\": {"
        print -r -- "    \"efi_trees\": $EFI_COUNT,"
        print -r -- "    \"opencore_logs\": $OC_LOG_COUNT,"
        print -r -- "    \"patcher_logs\": $APP_LOG_COUNT,"
        print -r -- "    \"diagnostic_reports\": $PANIC_COUNT,"
        print -r -- "    \"var_logs\": $VAR_LOG_COUNT,"
        print -r -- "    \"screenshots_captured\": $SCREENSHOT_COUNT,"
        print -r -- "    \"images_attached\": $ATTACHED_COUNT"
        print -r -- "  },"
        print -r -- "  \"redaction\": {"
        print -r -- "    \"enabled\": true,"
        print -r -- "    \"scope\": [\"text_logs\", \"config_plist\", \"ioreg_xml\"],"
        print -r -- "    \"scrubbed_categories\": [\"serial_numbers\", \"mlb_rom_uuid\", \"mac_addresses\", \"findmy_icloud_tokens\", \"wifi_ssid_bssid\", \"emails\", \"local_usernames\"]"
        print -r -- "  },"
        print -r -- "  \"sections\": ["
        local idx=0 total=${#SECTION_STATUSES[@]} entry s_name s_stat s_det comma
        for entry in "${SECTION_STATUSES[@]}"; do
            ((idx++))
            s_name="${entry%%|*}"
            s_stat="${${entry#*|}%%|*}"
            s_det="$(sanitize_string "${entry#*|"${s_stat}"|}")"
            comma=","
            [[ $idx -eq $total ]] && comma=""
            print -r -- "    {\"name\": \"$(json_escape "$s_name")\", \"status\": \"$(json_escape "$s_stat")\", \"detail\": \"$(json_escape "$s_det")\"}${comma}"
        done
        print -r -- "  ],"
        print -r -- "  \"warnings\": ["
        idx=0
        total=${#WARNINGS[@]}
        local w safe_w
        for w in "${WARNINGS[@]}"; do
            ((idx++))
            safe_w="$(sanitize_string "$w")"
            comma=","
            [[ $idx -eq $total ]] && comma=""
            print -r -- "    \"$(json_escape "$safe_w")\"${comma}"
        done
        print -r -- "  ]"
        print -r -- "}"
    } > "$STAGE_DIR/manifest.json"
}

package_archives() {
    log_msg "Packaging diagnostic archive..."
    local single_zip="$OUT_DIR/${BUNDLE_NAME}.zip"

    /bin/rm -f "$single_zip"
    (cd "$WORK_DIR" && /usr/bin/zip -rq "$single_zip" "$BUNDLE_NAME")

    if [[ $SPLIT_MB -le 0 ]]; then
        OUTPUT_ARCHIVES+=("$single_zip")
        return 0
    fi

    local max_bytes=$(( SPLIT_MB * 1024 * 1024 ))
    local zip_size
    zip_size="$(/usr/bin/stat -f%z "$single_zip" 2>/dev/null || echo 0)"

    if [[ $zip_size -le $max_bytes ]]; then
        OUTPUT_ARCHIVES+=("$single_zip")
        return 0
    fi

    log_msg "Archive size ($(( zip_size / 1048576 )) MB) exceeds ${SPLIT_MB} MB split threshold; creating split .zip archives..."
    SPLIT_MODE=1
    /bin/rm -f "$single_zip"

    local core_zip="$OUT_DIR/${BUNDLE_NAME}-part1-core.zip"
    /bin/rm -f "$core_zip"
    (cd "$WORK_DIR" && /usr/bin/zip -rq "$core_zip" "$BUNDLE_NAME" -x "${BUNDLE_NAME}/logs/unified_full/*")

    local core_size
    core_size="$(/usr/bin/stat -f%z "$core_zip" 2>/dev/null || echo 0)"
    if [[ $core_size -gt $max_bytes && -d "$STAGE_DIR/screenshots" ]]; then
        /bin/rm -f "$core_zip"
        (cd "$WORK_DIR" && /usr/bin/zip -rq "$core_zip" "$BUNDLE_NAME" -x "${BUNDLE_NAME}/logs/unified_full/*" -x "${BUNDLE_NAME}/screenshots/*")
        OUTPUT_ARCHIVES+=("$core_zip")
        local shot_zip="$OUT_DIR/${BUNDLE_NAME}-part3-screenshots.zip"
        /bin/rm -f "$shot_zip"
        (cd "$WORK_DIR" && /usr/bin/zip -rq "$shot_zip" "${BUNDLE_NAME}/SUMMARY.md" "${BUNDLE_NAME}/manifest.json" "${BUNDLE_NAME}/screenshots")
        OUTPUT_ARCHIVES+=("$shot_zip")
    else
        OUTPUT_ARCHIVES+=("$core_zip")
    fi

    local full_log="$STAGE_DIR/logs/unified_full/unified_boot_full.log"
    if [[ -s "$full_log" ]]; then
        local log_zip="$OUT_DIR/${BUNDLE_NAME}-part2-unified-log.zip"
        /bin/rm -f "$log_zip"
        (cd "$WORK_DIR" && /usr/bin/zip -rq "$log_zip" "${BUNDLE_NAME}/SUMMARY.md" "${BUNDLE_NAME}/manifest.json" "${BUNDLE_NAME}/logs/unified_full")
        local log_zip_size
        log_zip_size="$(/usr/bin/stat -f%z "$log_zip" 2>/dev/null || echo 0)"

        if [[ $log_zip_size -le $max_bytes ]]; then
            OUTPUT_ARCHIVES+=("$log_zip")
        else
            /bin/rm -f "$log_zip"
            local chunk_dir="$WORK_DIR/log_chunks"
            /bin/mkdir -p "$chunk_dir"
            local raw_size target_mb chunk_mb
            raw_size="$(/usr/bin/stat -f%z "$full_log" 2>/dev/null || echo 1)"
            target_mb=$(( SPLIT_MB * 80 / 100 ))
            [[ $target_mb -lt 1 ]] && target_mb=1
            chunk_mb=$(( (raw_size * target_mb) / (log_zip_size + 1) ))
            [[ $chunk_mb -lt 1 ]] && chunk_mb=1
            /usr/bin/split -b "${chunk_mb}m" "$full_log" "$chunk_dir/unified_boot_part_"

            local part_idx=0 cf part_stage part_zip
            for cf in "$chunk_dir"/unified_boot_part_*; do
                [[ -f "$cf" ]] || continue
                ((part_idx++))
                part_stage="$WORK_DIR/chunk_stage_${part_idx}/${BUNDLE_NAME}"
                /bin/mkdir -p "$part_stage/logs/unified_full"
                /bin/cp "$STAGE_DIR/SUMMARY.md" "$STAGE_DIR/manifest.json" "$part_stage/"
                /bin/mv "$cf" "$part_stage/logs/unified_full/unified_boot_full_part${part_idx}.log"
                part_zip="$OUT_DIR/${BUNDLE_NAME}-part2-${part_idx}-unified-log.zip"
                /bin/rm -f "$part_zip"
                (cd "$WORK_DIR/chunk_stage_${part_idx}" && /usr/bin/zip -rq "$part_zip" "$BUNDLE_NAME")
                OUTPUT_ARCHIVES+=("$part_zip")
            done
        fi
    fi
}

main() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --privileged-helper)
                run_privileged_helper "${2:-}" "${3:-}" "${4:-}" "${5:-}"
                exit 0
                ;;
            --out)
                OUT_DIR="${2:-}"
                shift 2
                ;;
            --target)
                TARGET_VOL="${2:-}"
                shift 2
                ;;
            --efi)
                EXTRA_EFIS+=("${2:-}")
                shift 2
                ;;
            --attach)
                ATTACH_FILES+=("${2:-}")
                shift 2
                ;;
            --stage)
                ISSUE_STAGE="${2:-}"
                shift 2
                ;;
            --note)
                ISSUE_NOTE="${2:-}"
                shift 2
                ;;
            --screenshot-mode)
                SCREENSHOT_MODE="${2:-ask}"
                shift 2
                ;;
            --no-screenshots)
                SCREENSHOT_MODE="none"
                shift
                ;;
            --sudo)
                SUDO_MODE="yes"
                shift
                ;;
            --no-sudo)
                SUDO_MODE="no"
                shift
                ;;
            --log-window)
                LOG_WINDOW="${2:-boot}"
                shift 2
                ;;
            --no-unified-log)
                INCLUDE_UNIFIED_LOG=0
                shift
                ;;
            --sysdiagnose)
                INCLUDE_SYSDIAGNOSE=1
                shift
                ;;
            --split-mb|--max-zip-mb)
                SPLIT_MB="${2:-24}"
                if [[ "$SPLIT_MB" != <-> ]]; then
                    print -r -- "Invalid $1 value: $SPLIT_MB (must be a non-negative integer)" >&2
                    exit 1
                fi
                shift 2
                ;;
            --no-split)
                SPLIT_MB=0
                shift
                ;;
            --non-interactive|--yes)
                NON_INTERACTIVE=1
                shift
                ;;
            --no-reveal)
                REVEAL_OUTPUT=0
                shift
                ;;
            --terminal)
                FORCE_TERMINAL=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                print -r -- "Unknown argument: $1" >&2
                usage >&2
                exit 1
                ;;
        esac
    done

    detect_environment

    local model_id model_safe stamp
    model_id="$(nvram_get_clean "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:oem-product" || /usr/sbin/sysctl -n hw.model 2>/dev/null || echo "unknown-model")"
    model_safe="$(print -r -- "$model_id" | /usr/bin/tr -cd 'A-Za-z0-9._,-')"
    [[ -z "$model_safe" ]] && model_safe="unknown-model"
    stamp="$(/bin/date +%Y%m%d-%H%M%S)"
    BUNDLE_NAME="oclp-diag-${model_safe}-${stamp}"

    if [[ -z "$OUT_DIR" ]]; then
        if [[ $IS_RECOVERY -eq 0 && -d "$REAL_HOME/Desktop" && -w "$REAL_HOME/Desktop" ]]; then
            OUT_DIR="$REAL_HOME/Desktop"
        elif [[ -w "$SCRIPT_DIR" ]]; then
            OUT_DIR="$SCRIPT_DIR"
        elif [[ -w "$REAL_HOME" ]]; then
            OUT_DIR="$REAL_HOME"
        else
            OUT_DIR="/tmp"
        fi
    fi
    /bin/mkdir -p "$OUT_DIR"

    WORK_DIR="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/oclp-diag-work.XXXXXX")"
    STAGE_DIR="$WORK_DIR/$BUNDLE_NAME"
    /bin/mkdir -p "$STAGE_DIR"
    LOG_FILE="$STAGE_DIR/collection.log"
    : > "$LOG_FILE"

    cleanup_main() {
        [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]] && /bin/rm -rf "$WORK_DIR"
    }
    trap cleanup_main EXIT

    log_msg "OpenCore Legacy Patcher Diagnostic Collector v${SCRIPT_VERSION}"
    log_msg "Host model: $model_id | Output directory: $OUT_DIR"

    prompt_issue_context
    prompt_offline_target_if_recovery
    run_optional_elevation
    collect_screenshots
    collect_hardware
    collect_system_state
    collect_oclp_state
    collect_efi
    collect_crash_and_var_logs
    collect_unified_logs
    collect_offline_target
    collect_optional_sysdiagnose

    if [[ -f "$LOG_FILE" ]]; then
        sanitize_text < "$LOG_FILE" > "${LOG_FILE}.clean" && /bin/mv "${LOG_FILE}.clean" "$LOG_FILE"
    fi

    generate_summary_and_manifest
    package_archives

    print -r -- ""
    print -r -- "Diagnostic bundle ready:"
    local arch sz_human
    for arch in "${OUTPUT_ARCHIVES[@]}"; do
        sz_human="$(/bin/ls -lh "$arch" 2>/dev/null | /usr/bin/awk '{print $5}')"
        print -r -- "  $arch ($sz_human)"
    done
    print -r -- ""
    print -r -- "Captured:"
    print -r -- "  - Hardware specs + sanitized IORegistry XML"
    print -r -- "  - OS, SIP/AMFI, NVRAM, disks/APFS, kexts, launch items"
    print -r -- "  - OCLP logs: $APP_LOG_COUNT | EFI trees: $EFI_COUNT | OpenCore/Lilu logs: $OC_LOG_COUNT"
    print -r -- "  - Diagnostic/panic reports: $PANIC_COUNT | /var/log files: $VAR_LOG_COUNT"
    print -r -- "  - Screenshots: $SCREENSHOT_COUNT captured, $ATTACHED_COUNT attached"
    if [[ $SPLIT_MODE -eq 1 ]]; then
        print -r -- ""
        print -r -- "Bundle exceeded ${SPLIT_MB} MB, so it was split into ${#OUTPUT_ARCHIVES[@]} GitHub-uploadable .zip files."
        print -r -- "Attach ALL generated .zip files to your GitHub issue."
    else
        local final_sz
        final_sz="$(/usr/bin/stat -f%z "${OUTPUT_ARCHIVES[1]}" 2>/dev/null || echo 0)"
        if [[ $final_sz -gt 26214400 ]]; then
            print -r -- ""
            print -r -- "Note: Archive exceeds GitHub's 25 MB direct attachment limit."
            print -r -- "Upload via a file-sharing link, or re-run without --no-split to split into <=24 MB parts."
        fi
    fi
    print -r -- ""
    print -r -- "Privacy: Serial numbers, MLB/ROM/UUIDs, MAC addresses, Wi-Fi SSIDs, emails,"
    print -r -- "and /Users/<username> paths were automatically redacted."
    print -r -- "You can unzip and inspect the bundle before uploading."

    if [[ $REVEAL_OUTPUT -eq 1 && $HAS_GUI -eq 1 && ${#OUTPUT_ARCHIVES[@]} -gt 0 ]]; then
        /usr/bin/open --reveal "${OUTPUT_ARCHIVES[1]}" 2>/dev/null || true
        if [[ $USE_DIALOGS -eq 1 ]]; then
            local done_msg="Diagnostic collection complete.

Saved to:
${OUTPUT_ARCHIVES[1]}

Personal identifiers (serial numbers, UUIDs, MAC addresses, Wi-Fi SSIDs, emails, usernames) were automatically redacted. Attach the generated .zip file(s) to your GitHub issue."
            /usr/bin/osascript - "$done_msg" <<'APPLESCRIPT' >/dev/null 2>&1 || true
on run argv
    activate
    display dialog (item 1 of argv) with title "OCLP Diagnostics Complete" buttons {"OK"} default button "OK"
end run
APPLESCRIPT
        fi
    fi
}

main "$@"
