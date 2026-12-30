"""
setting_availability.py: Which OpenCore settings can be changed for the build target

Used by the settings window (wx_gui/gui_oc_settings.py) to grey out settings, and by
GenerateDefaults to ignore what's stored for them: a choice nobody can see or undo
must not end up in the OpenCore build.
"""

from .. import constants
from ..datasets import cpu_data, model_array
from . import generate_smbios

SOCKETED_IMAC_MODELS: list = ["iMac9,1", "iMac10,1", "iMac11,1", "iMac11,2", "iMac11,3", "iMac12,1", "iMac12,2"]
SOCKETED_GPU_MODELS:  list = SOCKETED_IMAC_MODELS + ["MacPro3,1", "MacPro4,1", "MacPro5,1", "Xserve2,1", "Xserve3,1"]


def available_oc_settings(global_constants: constants.Constants) -> dict:
    """
    Returns {variable: True if it can be changed, False if it's greyed out}

    Settings that are never greyed out are missing.
    """
    # Lazy import: wx_gui imports this package
    from ..wx_gui import gui_support

    properties = gui_support.CheckProperties(global_constants)
    computer   = global_constants.computer

    # Whether the machine actually being *built for* has a T2 chip. This
    # intentionally prefers custom_model (the selected build target) over
    # the host's own real_model, matching the check already used in
    # _populate_sip_settings: a T2 Mac used as a host to flash a build for
    # a different, non-T2 target should see full Security customization,
    # not the host's own T2 restrictions.
    target           = global_constants.custom_model or computer.real_model
    target_is_t2_mac = target in model_array.T2Macs

    # Sandy Bridge and older do not natively support XHCI and NVMe booting
    needs_boot_drivers = not properties.host_has_cpu_gen(cpu_data.CPUGen.ivy_bridge)

    # The Graphics Override and FeatureUnlock menus store more than one variable each
    graphics_override = target in SOCKETED_IMAC_MODELS

    return {
        "firewire_boot":               generate_smbios.check_firewire(target) is not False,
        "xhci_boot":                   needs_boot_drivers,
        "nvme_boot":                   needs_boot_drivers,
        "disable_internal_ssd":        target_is_t2_mac,
        "enable_wake_on_wlan":         properties.host_supports_wake_on_wlan(),
        "disable_tb":                  any(model in ["MacBookPro11,1", "MacBookPro11,2", "MacBookPro11,3"] for model in (global_constants.custom_model, computer.real_model)),
        "dGPU_switch":                 properties.host_has_gmux(),
        "disable_mediaanalysisd":      properties.host_has_3802_gpu(),
        "set_alc_usage":               not target_is_t2_mac or target == "MacPro7,1",
        "allow_nvme_fixing":           properties.host_has_3rd_party_nvme(),
        "allow_3rd_party_drives":      bool(global_constants.custom_model) or computer.third_party_sata_ssd is not False,
        "software_demux":              target in ["MacBookPro8,2", "MacBookPro8,3"],
        "fu_status":                   not target_is_t2_mac,
        "fu_arguments":                not target_is_t2_mac,
        "amd_gop_injection":           target in SOCKETED_GPU_MODELS,
        "nvidia_kepler_gop_injection": target in SOCKETED_GPU_MODELS,
        "imac_vendor":                 graphics_override,
        "imac_model":                  graphics_override,
        "metal_build":                 graphics_override,
        "disable_cs_lv":               not target_is_t2_mac,
        "disable_amfi":                not target_is_t2_mac,
        "secure_status":               not target_is_t2_mac,
    }
