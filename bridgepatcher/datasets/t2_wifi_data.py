"""
t2_wifi_data.py: Dropped T2 Broadcom Wi-Fi model table and verified SHA-256-only manifests.

Contains only cryptographic SHA-256 digests and byte sizes (no Apple firmware binaries).
Source manifest: https://github.com/cook0001/T2TahoeFixup (wifi/manifests/c-4355-s-c1.json).
Tracking issue: https://github.com/bridgepatcher/BridgePatcher/issues/1020
"""

# Hardware-verified on macOS Tahoe 26.7.3 (Wi-Fi, Bluetooth coexistence, sleep/wake, SSV intact).
# Maps model -> (chip_name, firmware_subdir)
T2_DROPPED_WIFI_VERIFIED_MODELS: dict[str, tuple[str, str]] = {
    "MacBookAir8,1": ("BCM4355", "C-4355__s-C1"),
    "MacBookAir8,2": ("BCM4355", "C-4355__s-C1"),
}

# Second dropped Wi-Fi chip (BCM4377b, pci14e4,4488): not yet hardware-tested and does not
# yet have donor SHA-256 digests populated in T2WLANHashstore.kext (see #1020).
T2_DROPPED_WIFI_PENDING_MODELS: dict[str, tuple[str, str]] = {
    "MacBookPro15,4": ("BCM4377b", "C-4377__"),
    "MacBookPro16,3": ("BCM4377b", "C-4377__"),
    "MacBookAir9,1":  ("BCM4377b", "C-4377__"),
}

# Maps chip_name -> Broadcom (vendor 0x14E4) PCI device ID of the Wi-Fi card.
# Used to confirm the running Mac really has the dropped chip before staging firmware
# or injecting the T2WLAN kexts (see pci_data.broadcom_ids.AppleBCMWLANBusInterfacePCIe).
T2_DROPPED_WIFI_CHIP_DEVICE_IDS: dict[str, int] = {
    "BCM4355":  0x43DC,
    "BCM4377b": 0x4488,
}

# Maps firmware_subdir -> {filename: (sha256_hex, size_bytes)}
T2_WIFI_VERIFIED_MANIFESTS: dict[str, dict[str, tuple[str, int]]] = {
    "C-4355__s-C1": {
        "P-hawaii-ID_M-YSBC_V-m__m-2.3.txt": ("de541e00d270f9281aae26e69b725726377a0a723ae6a2ad6f5fd5695ecf2bd9", 5151),
        "P-hawaii-ID_M-YSBC_V-m__m-2.5.txt": ("3534748e3002b261d9a762e6193151d6d6a96afe3a15e828740af609b5be250e", 5155),
        "P-hawaii-ID_M-YSBC_V-u__m-4.1.txt": ("58b46c15ff838c090ad368f7efd8c05b9987f512bed1593eae691fa115fe3d30", 5120),
        "P-hawaii-ID_M-YSBC_V-u__m-4.3.txt": ("45f9bc9979e3a56161a536a0bd93794ab7c145aef979669703f6a82f913923ae", 5120),
        "P-hawaii-X0_M-YSBC_V-m__m-2.3.txt": ("de541e00d270f9281aae26e69b725726377a0a723ae6a2ad6f5fd5695ecf2bd9", 5151),
        "P-hawaii-X0_M-YSBC_V-m__m-2.5.txt": ("3534748e3002b261d9a762e6193151d6d6a96afe3a15e828740af609b5be250e", 5155),
        "P-hawaii-X0_M-YSBC_V-u__m-4.1.txt": ("58b46c15ff838c090ad368f7efd8c05b9987f512bed1593eae691fa115fe3d30", 5120),
        "P-hawaii-X0_M-YSBC_V-u__m-4.3.txt": ("45f9bc9979e3a56161a536a0bd93794ab7c145aef979669703f6a82f913923ae", 5120),
        "P-hawaii-X2_M-YSBC_V-m__m-2.3.txt": ("de541e00d270f9281aae26e69b725726377a0a723ae6a2ad6f5fd5695ecf2bd9", 5151),
        "P-hawaii-X2_M-YSBC_V-m__m-2.5.txt": ("3534748e3002b261d9a762e6193151d6d6a96afe3a15e828740af609b5be250e", 5155),
        "P-hawaii-X2_M-YSBC_V-u__m-4.1.txt": ("58b46c15ff838c090ad368f7efd8c05b9987f512bed1593eae691fa115fe3d30", 5120),
        "P-hawaii-X2_M-YSBC_V-u__m-4.3.txt": ("45f9bc9979e3a56161a536a0bd93794ab7c145aef979669703f6a82f913923ae", 5120),
        "P-hawaii-X3_M-YSBC_V-m__m-2.3.txt": ("de541e00d270f9281aae26e69b725726377a0a723ae6a2ad6f5fd5695ecf2bd9", 5151),
        "P-hawaii-X3_M-YSBC_V-m__m-2.5.txt": ("3534748e3002b261d9a762e6193151d6d6a96afe3a15e828740af609b5be250e", 5155),
        "P-hawaii-X3_M-YSBC_V-u__m-4.1.txt": ("58b46c15ff838c090ad368f7efd8c05b9987f512bed1593eae691fa115fe3d30", 5120),
        "P-hawaii-X3_M-YSBC_V-u__m-4.3.txt": ("45f9bc9979e3a56161a536a0bd93794ab7c145aef979669703f6a82f913923ae", 5120),
        "P-hawaii_M-YSBC_V-m__m-2.3.txt": ("de541e00d270f9281aae26e69b725726377a0a723ae6a2ad6f5fd5695ecf2bd9", 5151),
        "P-hawaii_M-YSBC_V-m__m-2.5.txt": ("3534748e3002b261d9a762e6193151d6d6a96afe3a15e828740af609b5be250e", 5155),
        "P-hawaii_M-YSBC_V-u__m-4.1.txt": ("58b46c15ff838c090ad368f7efd8c05b9987f512bed1593eae691fa115fe3d30", 5120),
        "P-hawaii_M-YSBC_V-u__m-4.3.txt": ("45f9bc9979e3a56161a536a0bd93794ab7c145aef979669703f6a82f913923ae", 5120),
        "hawaii-ID.clmb": ("a0c2064e73343e0ce163899fd830a93675882ed7b6aad1685dfd522fae47b33c", 14241),
        "hawaii-ID.trx": ("da0c4591cbbd9a3c2b5b442eb8411d127a0f12272e334e30e57e9555ddd62606", 727952),
        "hawaii-ID.txcb": ("017fafaf3d046aff93dda1108e3e5f15901e8d9175bf9e429827d4d45acffc3c", 607),
        "hawaii-X0.clmb": ("a0c2064e73343e0ce163899fd830a93675882ed7b6aad1685dfd522fae47b33c", 14241),
        "hawaii-X0.trx": ("da0c4591cbbd9a3c2b5b442eb8411d127a0f12272e334e30e57e9555ddd62606", 727952),
        "hawaii-X0.txcb": ("017fafaf3d046aff93dda1108e3e5f15901e8d9175bf9e429827d4d45acffc3c", 607),
        "hawaii-X2.clmb": ("a0c2064e73343e0ce163899fd830a93675882ed7b6aad1685dfd522fae47b33c", 14241),
        "hawaii-X2.trx": ("da0c4591cbbd9a3c2b5b442eb8411d127a0f12272e334e30e57e9555ddd62606", 727952),
        "hawaii-X2.txcb": ("017fafaf3d046aff93dda1108e3e5f15901e8d9175bf9e429827d4d45acffc3c", 607),
        "hawaii-X3.clmb": ("a0c2064e73343e0ce163899fd830a93675882ed7b6aad1685dfd522fae47b33c", 14241),
        "hawaii-X3.trx": ("da0c4591cbbd9a3c2b5b442eb8411d127a0f12272e334e30e57e9555ddd62606", 727952),
        "hawaii-X3.txcb": ("017fafaf3d046aff93dda1108e3e5f15901e8d9175bf9e429827d4d45acffc3c", 607),
        "hawaii.clmb": ("a0c2064e73343e0ce163899fd830a93675882ed7b6aad1685dfd522fae47b33c", 14241),
        "hawaii.trx": ("da0c4591cbbd9a3c2b5b442eb8411d127a0f12272e334e30e57e9555ddd62606", 727952),
        "hawaii.txcb": ("017fafaf3d046aff93dda1108e3e5f15901e8d9175bf9e429827d4d45acffc3c", 607),
    },
}
