"""
mdm.py: Warn before a spoofed serial number is used on a Mac managed by an organization
"""

import logging
import os
import re
import subprocess
import time

from .. import constants

from ..datasets import model_array, sip_data

from . import global_settings, utilities

# Set by the organization with a configuration profile, see docs/MDM.md
SERIAL_POLICY_KEY = "AllowSerialNumberSpoofing"

# SIP settings the organization can decide about, see apply_sip_policy()
SIP_CHANGES_POLICY_KEY = "AllowChangingSIP"
SIP_VALUE_POLICY_KEY   = "SIPValue"
SIP_NEEDED_BITS: int   = 0x803  # For root patches, and for macOS Tahoe updates on T2 Macs
SIP_ALL_BITS: int      = sum(bit["value"] for bit in sip_data.system_integrity_protection.csr_values_extended.values())

# Update settings the organization can decide about, see managed_update_setting().
# "AllowChanging<key>" leaves the choice to the user.
AUTO_APP_UPDATES_POLICY_KEY:        str = "AutoAppUpdates"
AUTO_OPENCORE_UPDATES_POLICY_KEY:   str = "AutoOpenCoreUpdates"
AUTO_WIFI_FIRMWARE_POLICY_KEY:      str = "AutoT2WiFiFirmwareUpdates"
AUTO_ROOT_PATCH_UPDATES_POLICY_KEY: str = "AutoRootPatchUpdates"
AUTO_REPATCH_POLICY_KEY:            str = "AutoRootPatchAfterMacOSUpdate"
PRERELEASES_POLICY_KEY:             str = "IncludePrereleases"

# Policy key: (name for policy_summary(), value on a managed Mac if the organization decided nothing, see is_managed())
UPDATE_POLICIES: dict = {
    AUTO_APP_UPDATES_POLICY_KEY:        ("Automatic app updates", True),
    AUTO_OPENCORE_UPDATES_POLICY_KEY:   ("Automatic OpenCore updates", True),
    AUTO_WIFI_FIRMWARE_POLICY_KEY:      ("Automatic Wi-Fi firmware updates", True),
    AUTO_ROOT_PATCH_UPDATES_POLICY_KEY: ("Automatic root patch updates", True),
    AUTO_REPATCH_POLICY_KEY:            ("Automatic root patching after macOS updates", True),
    PRERELEASES_POLICY_KEY:             ("Pre-releases", False),
}

# Markers macOS creates if this Mac is assigned to an organization in Apple School Manager or
# Apple Business, also before it's enrolled. Not documented by Apple.
ACTIVATION_RECORD_PATH:    str = "/var/db/ConfigurationProfiles/Settings/.cloudConfigHasActivationRecord"
NO_ACTIVATION_RECORD_PATH: str = "/var/db/ConfigurationProfiles/Settings/.cloudConfigRecordNotFound"

# Enrolls Chrome in the organization's Google Admin console, set by a configuration profile or
# this file: https://support.google.com/chrome/a/answer/9301891
CHROME_DOMAIN:     str = "com.google.Chrome"
CHROME_TOKEN_KEY:  str = "CloudManagementEnrollmentToken"
CHROME_TOKEN_PATH: str = "/Library/Google/Chrome/CloudManagementEnrollmentToken"

# Replaces the description of a greyed out setting in Settings > Software updates
MANAGED_DESCRIPTION = [
    "Can't be changed on this managed Mac. Ask",
    "your administrator if you need this.",
]
PRERELEASES_MANAGED_TEXT = "Whether pre-releases are included is decided by the organization that manages this Mac."

SIP_BLOCKED_TEXT     = "The organization that manages this Mac doesn't allow changing SIP, so the recommended value is used."
SIP_REQUIRED_TEXT    = "The organization that manages this Mac requires SIP to be set to {value}."
SIP_ALL_OFF_TEXT     = "This turns off all of its protections. If you didn't expect this, ask your administrator before you build OpenCore."
SIP_TOO_STRICT_TEXT  = (
    "The organization that manages this Mac set SIP to {value}. This is ignored and 0x803 is used, "
    "because this Mac needs it for root patches or macOS updates."
)
SIP_REBUILD_TEXT     = "If the booted value below is different, build and install OpenCore, and then restart."

WARNING_TITLE = "This Mac is managed by an organization"
WARNING_TEXT  = (
    "Changing the serial number can break its management and app activations. "
    "It doesn't release the Mac from the organization.\n\n"
    "Only continue if you manage this Mac or have the organization's permission. "
    "Using this to get around its management is not allowed and can be illegal."
)

BLOCKED_TITLE = "Not allowed by your organization"
BLOCKED_TEXT  = (
    "The organization that manages this Mac doesn't allow BridgePatcher to change its serial number.\n\n"
    "Please ask your administrator if you need this."
)

RESET_TITLE = "SMBIOS Spoof Level was set to \"None\""
RESET_TEXT  = (
    "The organization that manages this Mac doesn't allow BridgePatcher to change its serial number.\n\n"
    "Once the new OpenCore is installed and the Mac has restarted, it uses its original serial number again. "
    "Your administrator may have to enroll it in MDM again."
)

SYNC_RESET_TEXT = (
    "The organization that manages this Mac doesn't allow BridgePatcher to change its serial number. "
    "Build and install OpenCore, and then restart to use the original one again. "
    "Your administrator may have to enroll the Mac in MDM again."
)

SYNC_FAILED_TITLE = "Policies not synced"
SYNC_FAILED_TEXT  = "BridgePatcher couldn't read your organization's policies again. Please try again later."


def is_enrolled() -> bool:
    """
    Check if this Mac is currently enrolled in MDM

    'profiles status -type enrollment' (macOS 10.13+, no root needed) prints:
        Enrolled via DEP: No
        MDM enrollment: Yes (User Approved)

    A Mac whose MDM was already removed or bypassed isn't recognized.

    Returns:
        bool: True if enrolled, False if not or if it can't be determined
    """
    try:
        result = subprocess.run(
            ["/usr/bin/profiles", "status", "-type", "enrollment"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        logging.warning(f"Could not check if this Mac is enrolled in MDM: {error}")
        return False

    status = {}
    for line in result.stdout.decode(errors="replace").splitlines():
        key, separator, value = line.partition(":")
        if separator:
            status[key.strip().lower()] = value.strip().lower()

    if "mdm enrollment" not in status and "enrolled via dep" not in status:
        logging.info("Could not check if this Mac is enrolled in MDM: unknown output from profiles")
        return False

    return any(status.get(key, "").startswith("yes") for key in ("mdm enrollment", "enrolled via dep"))


def _file_size(path: str) -> int | None:
    """
    Returns:
        int | None: None if the file doesn't exist or can't be checked
    """
    try:
        return os.stat(path).st_size
    except FileNotFoundError:
        return None
    except OSError as error:
        logging.info(f"Could not check {path}: {error}")
        return None


def is_assigned() -> bool:
    """
    Check if this Mac is assigned to an organization in Apple School Manager or Apple Business

    Also finds Macs that aren't enrolled yet. Once they are, is_enrolled() finds them too.
    'profiles show -type enrollment' isn't used, it needs root and asks Apple's servers.
    """
    return _file_size(ACTIVATION_RECORD_PATH) is not None and _file_size(NO_ACTIVATION_RECORD_PATH) is None


def is_chrome_managed() -> bool:
    """
    Check if an organization manages Google Chrome on this Mac (Chrome Enterprise Core)

    Only if the whole Mac is enrolled. Someone who just signed in to Chrome with a work
    or school account may use their own Mac. The token itself is never logged.
    """
    token = _forced_value(CHROME_TOKEN_KEY, CHROME_DOMAIN)
    return (isinstance(token, str) and token.strip() != "") or bool(_file_size(CHROME_TOKEN_PATH))


def is_managed() -> bool:
    """
    Check if an organization manages this Mac: with MDM, Apple School Manager, Apple Business or Chrome
    """
    for name, check in (
        ("MDM", is_enrolled),
        ("Apple School Manager or Apple Business", is_assigned),
        ("Google Chrome", is_chrome_managed),
    ):
        if check():
            logging.info(f"This Mac is managed by an organization ({name})")
            return True
    return False


def _forced_value(key: str, domain: str) -> object:
    """
    Read a setting from the organization's configuration profile

    Only a value forced by a configuration profile counts, not one the user
    set with 'defaults write'.

    Returns:
        object: None if it's not configured
    """
    try:
        from CoreFoundation import CFPreferencesAppValueIsForced, CFPreferencesCopyAppValue  # type: ignore # pylint: disable=no-name-in-module
    except ImportError as error:
        logging.warning(f"Could not check for settings from the organization: {error}")
        return None

    if not CFPreferencesAppValueIsForced(key, domain):
        return None
    return CFPreferencesCopyAppValue(key, domain)


def _policy(global_constants: constants.Constants, key: str) -> bool | None:
    """
    Read a setting that is either true or false from the organization's configuration profile

    Returns:
        bool | None: None if it's not configured
    """
    value = _forced_value(key, global_constants.bundle_identifier)
    if value is None:
        return None
    if not isinstance(value, bool):
        logging.warning(f"Ignoring {key} from a configuration profile, it has to be true or false")
        return None
    return value


def serial_policy(global_constants: constants.Constants) -> bool | None:
    """
    What the organization decided about spoofed serial numbers

    Returns:
        bool | None: True if allowed, False if blocked, None if it's not configured
    """
    return _policy(global_constants, SERIAL_POLICY_KEY)


def managed_update_setting(global_constants: constants.Constants, key: str) -> bool | None:
    """
    Value of an update setting the user can't change, see UPDATE_POLICIES

    In this order:
    - the organization set the value itself
    - the organization lets the user decide ("AllowChanging<key>")
    - the default for managed Macs, if this is one, see is_managed()

    Returns:
        bool | None: None if the user decides
    """
    value = _policy(global_constants, key)
    if value is not None:
        return value

    allowed = _policy(global_constants, f"AllowChanging{key}")
    if allowed is True:
        return None
    if allowed is None:
        # None: not checked yet, see sync_policies()
        if global_constants.mdm_enrolled is None:
            global_constants.mdm_enrolled = is_managed()
        if not global_constants.mdm_enrolled:
            return None
    return UPDATE_POLICIES[key][1]


def update_setting(global_constants: constants.Constants, key: str, user_value: bool) -> bool:
    """
    Value to use for an update setting. The user's own choice stays stored, and is used
    again once the setting isn't managed anymore.
    """
    managed = managed_update_setting(global_constants, key)
    return user_value if managed is None else managed


def required_sip_value(global_constants: constants.Constants) -> int | None:
    """
    SIP value the organization set, as text such as "0x803"

    Not a number: 803 instead of 0x803 would silently turn on other bits.

    Returns:
        int | None: None if it's not configured or not valid
    """
    value = _forced_value(SIP_VALUE_POLICY_KEY, global_constants.bundle_identifier)
    if value is None:
        return None

    if isinstance(value, str) and re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", value.strip()):
        sip_value = int(value.strip(), 16)
        if sip_value & ~SIP_ALL_BITS == 0:
            return sip_value

    logging.warning(f"Ignoring {SIP_VALUE_POLICY_KEY} from a configuration profile, it has to be text from 0x0 to {hex(SIP_ALL_BITS)}")
    return None


def _needs_lowered_sip(global_constants: constants.Constants) -> bool:
    """
    Whether this Mac needs 0x803: T2 Macs for macOS Tahoe updates, other Macs for root patches

    Installed root patches are checked too. Without 0x803 a Mac may not start with
    them, also if its settings don't ask for root patches anymore.
    """
    return (
        global_constants.recommended_sip_status is False
        or global_constants.computer.real_model in model_array.T2Macs
        or utilities.find_any_patcher_manifest() is not None
    )


def _sip_value_too_strict(global_constants: constants.Constants, value: int) -> bool:
    """
    Whether a SIP value lacks something this Mac needs, see _needs_lowered_sip()
    """
    return value & SIP_NEEDED_BITS != SIP_NEEDED_BITS and _needs_lowered_sip(global_constants)


def managed_sip_value(global_constants: constants.Constants) -> int | None:
    """
    SIP value for this Mac if the organization decided about it. A value it set comes
    first, then blocking changes, which leaves the value this Mac needs. A value that is
    too strict for this Mac is ignored, the user still can't change SIP then.

    Returns:
        int | None: None if the user decides
    """
    value = required_sip_value(global_constants)
    if value is None:
        if _policy(global_constants, SIP_CHANGES_POLICY_KEY) is not False:
            return None
        value = 0x0
    return SIP_NEEDED_BITS if _sip_value_too_strict(global_constants, value) else value


def sip_policy_text(global_constants: constants.Constants) -> str:
    """
    What the organization decided about SIP, for the SIP settings
    """
    required = required_sip_value(global_constants)
    if required is None:
        text = SIP_BLOCKED_TEXT
    elif managed_sip_value(global_constants) != required:
        text = SIP_TOO_STRICT_TEXT.format(value=hex(required))
    else:
        text = SIP_REQUIRED_TEXT.format(value=hex(required))
        if required == SIP_ALL_BITS:
            text += f" {SIP_ALL_OFF_TEXT}"
    return f"{text} {SIP_REBUILD_TEXT}"


def apply_sip_policy(global_constants: constants.Constants) -> bool:
    """
    Use the organization's SIP value instead of the user's. The user's own choice stays
    stored, and is used again once SIP isn't managed anymore.

    Returns:
        bool: True if the organization decides
    """
    if global_constants.validate is True:
        return False

    value = managed_sip_value(global_constants) if is_build_for_this_mac(global_constants) else None
    if value is None:
        if global_constants.mdm_user_sip is not None:
            logging.info("SIP isn't managed by the organization anymore, using the user's setting again")
            global_constants.sip_status, global_constants.custom_sip_value = global_constants.mdm_user_sip
            global_constants.mdm_user_sip = None
        return False

    if global_constants.mdm_user_sip is None:
        global_constants.mdm_user_sip = (global_constants.sip_status, global_constants.custom_sip_value)

    # Same as OCSettingsFrame._store_sip_value(): 0x0 and 0x803 are no custom values
    global_constants.sip_status = {0x0: True, 0x803: False}.get(value, global_constants.recommended_sip_status)
    global_constants.custom_sip_value = None if value in (0x0, 0x803) else hex(value)

    logging.info(f"SIP is set to {hex(value)}, decided by the organization")
    if value == SIP_ALL_BITS:
        logging.warning("This turns off all of its protections")

    required = required_sip_value(global_constants)
    if required not in (None, value):
        logging.warning(SIP_TOO_STRICT_TEXT.format(value=hex(required)))
    return True


def auto_app_updates_enabled(global_constants: constants.Constants) -> bool:
    """
    Whether app updates are installed without asking (Settings > Software updates)
    """
    return update_setting(global_constants, AUTO_APP_UPDATES_POLICY_KEY, global_constants.auto_update is not False)


def prereleases_included(global_constants: constants.Constants) -> bool:
    """
    Whether update checks also look for pre-releases (Settings > Software updates)
    """
    return update_setting(
        global_constants, PRERELEASES_POLICY_KEY,
        global_settings.GlobalEnviromentSettings().read_property("IncludePrereleases") is True
    )


def sync_policies(global_constants: constants.Constants) -> bool:
    """
    Check if this Mac is managed, and read the organization's settings again

    macOS gets configuration profiles from the MDM on its own, an app can't request
    them. This picks up what macOS has received so far. Nothing is changed here,
    see enforce_serial_policy().

    Returns:
        bool: False if the settings couldn't be read again
    """
    global_constants.mdm_enrolled = is_managed()

    try:
        from CoreFoundation import CFPreferencesAppSynchronize  # type: ignore # pylint: disable=no-name-in-module
    except ImportError as error:
        logging.warning(f"Could not sync the settings from the organization: {error}")
        return False

    if not CFPreferencesAppSynchronize(global_constants.bundle_identifier):
        logging.warning("Could not sync the settings from the organization: macOS didn't read them again")
        return False

    global_constants.mdm_last_sync = time.time()
    if global_constants.mdm_enrolled:
        logging.info(f"Synced the settings from the organization, {SERIAL_POLICY_KEY}: {serial_policy(global_constants)}")
    return True


def policy_summary(global_constants: constants.Constants) -> str:
    """
    The organization's settings and the last sync, for Settings > Company policies
    """
    policy = {
        True:  "Allowed",
        False: "Blocked",
        None:  "Not set, needs an administrator password",
    }[serial_policy(global_constants)]

    last_sync = "Not yet"
    if global_constants.mdm_last_sync:
        last_sync = time.strftime("%Y-%m-%d %H:%M", time.localtime(global_constants.mdm_last_sync))

    sip = "You decide"
    required_sip = required_sip_value(global_constants)
    managed_sip = managed_sip_value(global_constants)
    if required_sip is not None:
        sip = f"Set to {hex(managed_sip)}"
        if managed_sip != required_sip:
            sip += f" ({hex(required_sip)} is ignored, this Mac needs {hex(managed_sip)})"
    elif managed_sip is not None:
        sip = "Can't be changed"

    lines = [f"Changing the serial number: {policy}", f"System Integrity Protection (SIP): {sip}"]
    for key, (name, _) in UPDATE_POLICIES.items():
        managed = {True: "On", False: "Off", None: "You decide"}[managed_update_setting(global_constants, key)]
        lines.append(f"{name}: {managed}")

    return "\n".join([*lines, f"Last sync: {last_sync}"])


def is_build_for_this_mac(global_constants: constants.Constants) -> bool:
    """
    False when building for another model or validating, this Mac's MDM says nothing about those
    """
    if global_constants.validate is True:
        return False
    return global_constants.custom_model in (None, "", global_constants.computer.real_model)


def build_changes_serial(global_constants: constants.Constants) -> bool:
    """
    Check if an OpenCore build with the current settings overrides this Mac's serial number,
    see BuildSMBIOS.set_smbios()
    """
    from ..efi_builder import support

    if not is_build_for_this_mac(global_constants):
        return False

    model = global_constants.computer.real_model
    if global_constants.serial_settings == "Advanced":
        return support.smbios_spoof_active(model, global_constants)

    # Custom serial numbers without spoofing, ignored on T2 Macs
    return (
        global_constants.serial_settings == "None"
        and model not in model_array.T2Macs
        and "" not in (global_constants.custom_serial_number, global_constants.custom_board_serial_number)
    )


def enforce_serial_policy(global_constants: constants.Constants) -> bool:
    """
    Turn SMBIOS spoofing off before a build that would override the serial number, if
    the organization blocks that. Only on the organization's explicit decision: a Mac that
    is just managed may be enrolled with the spoofed serial number.

    Returns:
        bool: True if the settings were changed
    """
    if not build_changes_serial(global_constants) or serial_policy(global_constants) is not False:
        return False

    logging.warning("- The organization doesn't allow changing the serial number, setting SMBIOS Spoof Level to 'None'")
    global_constants.serial_settings = "None"
    global_constants.custom_serial_number = ""
    global_constants.custom_board_serial_number = ""

    settings = global_settings.GlobalEnviromentSettings()
    if settings.write_property("GUI:serial_settings", "None") is not True:
        logging.warning("- Unable to save it, it's only used for this build")
    settings.delete_property("GUI:custom_serial_number")
    settings.delete_property("GUI:custom_board_serial_number")
    return True


def log_build_warning(global_constants: constants.Constants) -> bool:
    """
    Only log the warning, for builds where nobody can be asked (automatic updates, command line)

    Returns:
        bool: False if the organization blocks the serial number this build would use
    """
    if not build_changes_serial(global_constants):
        return True

    policy = serial_policy(global_constants)
    if policy is True:
        logging.info("- Changing the serial number is allowed by the organization")
        return True

    if policy is False:
        title, text = BLOCKED_TITLE, BLOCKED_TEXT
    elif is_managed():
        title, text = WARNING_TITLE, WARNING_TEXT
    else:
        return True

    logging.warning(f"- {title}")
    for line in text.split("\n\n"):
        logging.warning(f"  {line}")
    return policy is not False
