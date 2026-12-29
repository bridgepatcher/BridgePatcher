"""
angle_metal_compat.py: ANGLE Metal compatibility library for MTLGPUFamilyMac1 GPUs
"""

from .base import BaseSharedPatchSet

from ..base import PatchType

from ....datasets.os_data import os_data


class AngleMetalCompat(BaseSharedPatchSet):

    def __init__(self, xnu_major: int, xnu_minor: int, marketing_version: str) -> None:
        super().__init__(xnu_major, xnu_minor, marketing_version)


    def _os_requires_patches(self) -> bool:
        """
        Install on macOS 12 Monterey and newer where MTLGPUFamilyMac1 drivers are
        pre-linked weakly to /System/Library/PrivateFrameworks/libAngleMetalCompat.dylib.
        """
        return self._xnu_major >= os_data.monterey.value


    def patches(self) -> dict:
        if self._os_requires_patches() is False:
            return {}

        return {
            "ANGLE Metal Compat": {
                PatchType.OVERWRITE_SYSTEM_VOLUME: {
                    "/System/Library/PrivateFrameworks": {
                        "libAngleMetalCompat.dylib": "AngleMetalCompat",
                    },
                },
            },
        }
