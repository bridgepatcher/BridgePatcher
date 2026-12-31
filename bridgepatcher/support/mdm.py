"""
mdm.py: Warn before a spoofed serial number is used on a Mac managed by an organization
"""

import logging
import subprocess

from .. import constants

from ..datasets import model_array

WARNING_TITLE = "This Mac is managed by an organization (MDM)"
WARNING_TEXT  = (
    "Changing the serial number can break its management and app activations. "
    "It doesn't release the Mac from the organization.\n\n"
    "Only continue if you manage this Mac or have the organization's permission. "
    "Using this to get around MDM is not allowed and can be illegal."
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


def log_build_warning(global_constants: constants.Constants) -> None:
    """
    Only log the warning, for builds where nobody can be asked (automatic updates, command line)
    """
    if build_changes_serial(global_constants) and is_enrolled():
        logging.warning(f"- {WARNING_TITLE}")
        for line in WARNING_TEXT.split("\n\n"):
            logging.warning(f"  {line}")
