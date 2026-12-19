#!/bin/zsh --no-rcs
# ------------------------------------------------------
# Privileged Helper Tool Installer
# ------------------------------------------------------
# Installs the helper daemon binary (0755) and its
# LaunchDaemon plist (0644), then bootstraps the XPC
# Mach service with launchd.
# ------------------------------------------------------
# Developed for internal testing, end users should be
# using the PKG installer when released.
# ------------------------------------------------------


# MARK: Variables
# ---------------------------
helperName="com.bridgepatcher.privileged-helper"
helperPath="/Library/PrivilegedHelperTools/$helperName"
plistPath="/Library/LaunchDaemons/$helperName.plist"
sourcePath="./$helperName"
sourcePlist="./$helperName.plist"


# MARK: Main
# ---------------------------

if [[ $EUID -ne 0 ]]; then
    echo "Run with sudo"
    exit 1
fi

if [[ ! -f "$sourcePath" || -L "$sourcePath" ]]; then
    echo "Helper not found (or a symlink): $sourcePath"
    exit 1
fi

if [[ ! -f "$sourcePlist" || -L "$sourcePlist" ]]; then
    echo "LaunchDaemon plist not found (or a symlink): $sourcePlist"
    exit 1
fi

if ! /usr/bin/plutil -lint "$sourcePlist" >/dev/null 2>&1; then
    echo "LaunchDaemon plist is invalid: $sourcePlist"
    exit 1
fi

# A release build only trusts callers signed with its own leaf certificate,
# so an unsigned or ad-hoc signed helper would refuse every command anyway.
if ! /usr/bin/codesign --verify --strict "$sourcePath" 2>/dev/null; then
    echo "Helper is not validly signed - sign it first (see README.md)"
    exit 1
fi
if ! /usr/bin/codesign -dvv "$sourcePath" 2>&1 | /usr/bin/grep -q "^Authority="; then
    echo "Helper is ad-hoc signed (no certificate) - sign it with your certificate first"
    exit 1
fi

/bin/launchctl bootout "system/$helperName" 2>/dev/null || true

/bin/mkdir -p /Library/PrivilegedHelperTools /Library/LaunchDaemons
/bin/rm -rf "$helperPath" "$plistPath"
/bin/cp "$sourcePath" "$helperPath"
/usr/sbin/chown root:wheel "$helperPath"
/bin/chmod 0755 "$helperPath"

/bin/cp "$sourcePlist" "$plistPath"
/usr/sbin/chown root:wheel "$plistPath"
/bin/chmod 0644 "$plistPath"

/bin/launchctl bootstrap system "$plistPath" || {
    echo "Failed to bootstrap LaunchDaemon: $plistPath"
    exit 1
}

echo "Installed: $(/usr/bin/stat -f '%Su:%Sg %Lp' "$helperPath") $helperPath"
echo "Installed: $(/usr/bin/stat -f '%Su:%Sg %Lp' "$plistPath") $plistPath"
