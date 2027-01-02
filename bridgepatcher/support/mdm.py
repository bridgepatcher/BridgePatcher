"""
mdm.py: Warn before a spoofed serial number is used on a Mac managed by an organization
"""

import logging
import subprocess
import time

from .. import constants

from ..datasets import model_array

from . import global_settings

# Set by the organization with a configuration profile, see docs/MDM.md
SERIAL_POLICY_KEY = "AllowSerialNumberSpoofing"

# Update settings the organization can decide about, see managed_update_setting().
# "AllowChanging<key>" leaves the choice to the user.
AUTO_APP_UPDATES_POLICY_KEY:        str = "AutoAppUpdates"
AUTO_OPENCORE_UPDATES_POLICY_KEY:   str = "AutoOpenCoreUpdates"
AUTO_WIFI_FIRMWARE_POLICY_KEY:      str = "AutoT2WiFiFirmwareUpdates"
AUTO_ROOT_PATCH_UPDATES_POLICY_KEY: str = "AutoRootPatchUpdates"
AUTO_REPATCH_POLICY_KEY:            str = "AutoRootPatchAfterMacOSUpdate"
PRERELEASES_POLICY_KEY:             str = "IncludePrereleases"

# Policy key: (name for policy_summary(), value on a Mac enrolled in MDM if the organization decided nothing)
UPDATE_POLICIES: dict = {
    AUTO_APP_UPDATES_POLICY_KEY:        ("Automatic app updates", True),
    AUTO_OPENCORE_UPDATES_POLICY_KEY:   ("Automatic OpenCore updates", True),
    AUTO_WIFI_FIRMWARE_POLICY_KEY:      ("Automatic Wi-Fi firmware updates", True),
    AUTO_ROOT_PATCH_UPDATES_POLICY_KEY: ("Automatic root patch updates", True),
    AUTO_REPATCH_POLICY_KEY:            ("Automatic root patching after macOS updates", True),
    PRERELEASES_POLICY_KEY:             ("Pre-releases", False),
}

# Replaces the description of a greyed out setting in Settings > Software updates
MANAGED_DESCRIPTION = [
    "Can't be changed on this managed Mac. Ask",
    "your administrator if you need this.",
]
PRERELEASES_MANAGED_TEXT = "Whether pre-releases are included is decided by the organization that manages this Mac."

WARNING_TITLE = "This Mac is managed by an organization (MDM)"
WARNING_TEXT  = (
    "Changing the serial number can break its management and app activations. "
    "It doesn't release the Mac from the organization.\n\n"
    "Only continue if you manage this Mac or have the organization's permission. "
    "Using this to get around MDM is not allowed and can be illegal."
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


def _policy(global_constants: constants.Constants, key: str) -> bool | None:
    """
    Read a setting from the organization's configuration profile

    Only a value forced by a configuration profile counts, not one the user
    set with 'defaults write'.

    Returns:
        bool | None: None if it's not configured
    """
    try:
        from CoreFoundation import CFPreferencesAppValueIsForced, CFPreferencesCopyAppValue  # type: ignore # pylint: disable=no-name-in-module
    except ImportError as error:
        logging.warning(f"Could not check for settings from the organization: {error}")
        return None

    domain = global_constants.bundle_identifier
    if not CFPreferencesAppValueIsForced(key, domain):
        return None

    value = CFPreferencesCopyAppValue(key, domain)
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
    - the default for managed Macs, if this Mac is enrolled in MDM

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
            global_constants.mdm_enrolled = is_enrolled()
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
    Read the enrollment and the organization's settings again

    macOS gets configuration profiles from the MDM on its own, an app can't request
    them. This picks up what macOS has received so far. Nothing is changed here,
    see enforce_serial_policy().

    Returns:
        bool: False if the settings couldn't be read again
    """
    global_constants.mdm_enrolled = is_enrolled()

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

    lines = [f"Changing the serial number: {policy}"]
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
    is just enrolled may be enrolled with the spoofed serial number.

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
    elif is_enrolled():
        title, text = WARNING_TITLE, WARNING_TEXT
    else:
        return True

    logging.warning(f"- {title}")
    for line in text.split("\n\n"):
        logging.warning(f"  {line}")
    return policy is not False
