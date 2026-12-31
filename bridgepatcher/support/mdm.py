"""
mdm.py: Warn before a spoofed serial number is used on a Mac managed by an organization
"""

import logging
import subprocess

from .. import constants

from ..datasets import model_array

from . import global_settings

# Set by the organization with a configuration profile, see docs/MDM.md
SERIAL_POLICY_KEY = "AllowSerialNumberSpoofing"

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


def serial_policy(global_constants: constants.Constants) -> bool | None:
    """
    What the organization decided about spoofed serial numbers

    Only a value forced by a configuration profile counts, not one the user
    set with 'defaults write'.

    Returns:
        bool | None: True if allowed, False if blocked, None if it's not configured
    """
    try:
        from CoreFoundation import CFPreferencesAppValueIsForced, CFPreferencesCopyAppValue  # type: ignore # pylint: disable=no-name-in-module
    except ImportError as error:
        logging.warning(f"Could not check for settings from the organization: {error}")
        return None

    domain = global_constants.bundle_identifier
    if not CFPreferencesAppValueIsForced(SERIAL_POLICY_KEY, domain):
        return None

    value = CFPreferencesCopyAppValue(SERIAL_POLICY_KEY, domain)
    if not isinstance(value, bool):
        logging.warning(f"Ignoring {SERIAL_POLICY_KEY} from a configuration profile, it has to be true or false")
        return None
    return value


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
