# AR9380 Tahoe reconnect review

These byte ranges cover the new roaming changes in [PR #1237](https://github.com/bridgepatcher/BridgePatcher/pull/1237#issuecomment-8042986497). The revised `IO80211ElCap` adds WPA2-PSK-SHA256 to the existing `willRoam` and `shouldRoam` checks so callers can use normal link-down cleanup. The EAPOL replay checks use the stock code.

## `IO80211ElCap` byte list

Compare `IO80211ElCap.kext/Contents/MacOS/IO80211ElCap` from `IO80211ElCap-v2.0.1.zip` with the executable of the same name from `IO80211ElCap-v2.0.2.zip`. The stock executable SHA-256 is `8ecd8f8a027d93205a493518c50a772f520ee774d2fa4d24b564dc67722c54b0`. Offsets refer to the extracted Mach-O file.

### `shouldRoam` authentication type check

File offsets `0x5b50f` through `0x5b555` inclusive.

```text
stock   ba 02 00 00 00 48 89 d9 e8 8a 82 ff ff 85 c0 74 04 31 c0 eb 28 b0 01 8b 4d e8 83 f9 08 77 1e ba 16 01 00 00 0f a3 ca 73 14 48 8b bb 30 02 00 00 48 85 ff 74 08 4c 89 f6 e8 84 3a 01 00 48 83 c4 10 5b 41 5e 5d c3 90
revised 6a 02 5a 48 89 d9 e8 8c 82 ff ff 85 c0 74 04 31 c0 eb 2c b0 01 8b 4d e8 f7 c1 f0 fb ff ff 75 1f 89 ca 83 ea 01 72 18 85 ca 75 14 48 8b bb 30 02 00 00 48 85 ff 74 08 4c 89 f6 e8 82 3a 01 00 59 59 5b 41 5e 5d c3 90
```

### `willRoam` mode dispatch displacement

File offsets `0x5b5e2` through `0x5b5e5` inclusive (`0x5b5e0: jb 0x5b6e5` inside `IO80211Interface::willRoam`).

```text
stock   f8 00 00 00
revised ff 00 00 00
```

### `willRoam` authentication type check

File offsets `0x5b6d5` through `0x5b70f` inclusive.

```text
stock   83 f8 08 0f 85 42 01 00 00 49 8b bc 24 30 02 00 00 83 bf 08 01 00 00 01 0f 85 07 01 00 00 48 8b 87 00 01 00 00 48 85 c0 0f 84 f7 00 00 00 83 b8 e4 00 00 00 00 0f 84 ea 00 00 00
revised 83 f8 08 74 0b 3d 00 04 00 00 0f 85 3b 01 00 00 49 8b bc 24 30 02 00 00 83 bf 08 01 00 00 01 75 14 48 8b 8f 00 01 00 00 e3 0b 83 b9 e4 00 00 00 00 74 02 eb 05 e9 eb 00 00 00 90
```

The existing compatibility edits at `0x4d256`–`0x4d27a` and `0x6e893`–`0x6e8b5` are also carried forward. The rest of the executable's `__text` section matches stock.

## `AirPortAtheros40` at `0x5291e`

The former change was dropped. Bytes `0x52910`–`0x5293f` match the executable from `AirPortAtheros40-Tahoe-v1.0.2.zip`.

## Final whole-executable SHA-256

| Archive | Mach-O executable | SHA-256 |
| --- | --- | --- |
| `AirPortAtheros40-Tahoe-v1.0.3.zip` | `AirPortAtheros40-Tahoe.kext/Contents/MacOS/AirPortAtheros40` | `0fd5de819230fd242b926efdd4bf62454a54e2f174fa25f1b491c5c82b846640` |
| `IO80211ElCap-v2.0.2.zip` | `IO80211ElCap.kext/Contents/MacOS/IO80211ElCap` | `17809f25c2d177a7341ec7bce82cbc0b9291fde5407f2b0b3b8683b02546d3b5` |
