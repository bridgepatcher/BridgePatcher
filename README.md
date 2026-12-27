<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="payloads/Resources/AppIcons/OC-Patcher-Dark.png">
    <img src="payloads/Resources/AppIcons/OC-Patcher.png" alt="BridgePatcher logo" width="160">
  </picture>
  <h1>BridgePatcher</h1>
  <p><b>Developed & Maintained by <a href="https://github.com/albert-steinhof">albert-steinhof (Albert Steinhof)</a> in the <a href="https://github.com/bridgepatcher">bridgepatcher</a> organization, with community contributions</b></p>
  <p><i>Restoring full graphics acceleration, Broadcom Wi-Fi, audio routing, and also T1/T2 security chip on macOS 26 Tahoe & macOS 15 Sequoia</i></p>
</div>

---

> [!CAUTION]
> **BridgePatcher is an independent community project based on Dortania's OpenCore Legacy
> Patcher and is not affiliated with, maintained by, or endorsed by Dortania. Authentic releases are
> exclusively published on GitHub:
> [github.com/bridgepatcher/BridgePatcher/releases](https://github.com/bridgepatcher/BridgePatcher/releases).**
> Websites that present BridgePatcher as an official Dortania product, or offer it for
> download anywhere else, are not ours — don't download from them. BridgePatcher was
> formerly called OpenCore Legacy Patcher T2 (OCLP-T2): repositories and websites that
> still use that name are not ours either and may contain malware.
>
> Install BridgePatcher only from `BridgePatcher.pkg` on that releases page, and check it
> against [CHECKSUMS.md](CHECKSUMS.md). Third-party downloaders, wrappers and installer apps
> that fetch BridgePatcher for you are not ours. Installing or repairing BridgePatcher never
> needs a Terminal command or a "fix" script: if an app, website, issue comment or chat message
> tells you to run one to fix BridgePatcher, don't run it and report it to us.

> [!CAUTION]
> **Warnung!**
> **BridgePatcher ist ein unabhängiges Community-Projekt auf Basis von Dortanias OpenCore Legacy
> Patcher und steht in keiner
> Verbindung zu Dortania, wird nicht von Dortania betreut oder unterstützt. Echte
> Releases gibt es ausschließlich auf GitHub.** Seiten, die BridgePatcher als offizielles
> Dortania-Produkt ausgeben oder woanders zum Herunterladen anbieten, gehören nicht zu
> diesem Projekt - bitte von solchen Seiten nichts herunterladen. BridgePatcher hieß
> früher OpenCore Legacy Patcher T2 (OCLP-T2): Repositorys und Seiten, die noch diesen
> Namen verwenden, gehören ebenfalls nicht zu uns und können Malware enthalten.
>
> BridgePatcher bitte nur über `BridgePatcher.pkg` von der Release-Seite installieren und
> mit [CHECKSUMS.md](CHECKSUMS.md) abgleichen. Downloader, Wrapper und Installer-Apps von
> Dritten, die BridgePatcher für dich herunterladen, gehören nicht zu uns. Zum Installieren
> oder Reparieren von BridgePatcher braucht es nie einen Terminal-Befehl oder ein
> „Fix“-Skript: Wenn eine App, Webseite, ein Issue-Kommentar oder eine Chat-Nachricht dazu
> auffordert, so etwas auszuführen, bitte nicht ausführen und uns melden.

> **Not an official Dortania project.** Please don't report BridgePatcher issues to Dortania.
>
> This product includes software developed by Dortania and OpenCore Legacy
> Patcher contributors. See [LICENSE.txt](LICENSE.txt).
>
> **Root patches:** BridgePatcher's root patch sets are based on those of Dortania's OpenCore Legacy
> Patcher. The files they install come from [PatchCraft's PatcherSupportPkg fork](https://github.com/cook0001/PatcherSupportPkg),
> based on [Dortania's PatcherSupportPkg](https://github.com/dortania/PatcherSupportPkg) with
> modified and re-signed files (signed under PatchCraft Root CA). PatcherSupportPkg isn't
> BridgePatcher's work: the rights to its files stay with their respective authors. Its
> [copyright notice](licenses/PatcherSupportPkg.txt) ships with the app
> (Settings -> Third-Party Notices), and the people behind the patches are listed under [Credits](#credits).

### 👑 Authorship & Contributions
BridgePatcher is led by **albert-steinhof (Albert Steinhof)**. It is built on [Dortania's OpenCore Legacy Patcher](https://github.com/dortania/OpenCore-Legacy-Patcher) and on [Acidanthera's](https://github.com/acidanthera) OpenCorePkg, Lilu and kexts. On top of that, BridgePatcher and its contributors engineered the solutions that make macOS 26 Tahoe usable on legacy and T1/T2 hardware. Who did what is listed under [Credits](#credits):

---

A Python-based project revolving around [Acidanthera's OpenCorePkg](https://github.com/acidanthera/OpenCorePkg) and [Lilu](https://github.com/acidanthera/Lilu) for both running and unlocking features in macOS on supported and unsupported Macs.
Security researchers can report vulnerabilities in the app via GitHub Security advisories.

> **SIP on T2 Macs defaults to `0x803` and is adjustable in Settings -> Security.** What is SIP? SIP (System Integrity Protection) protects core system files from tampering. On T2 Macs running macOS Tahoe, `ALLOW_UNAUTHENTICATED_ROOT` (`0x803`) is required to install and update macOS Tahoe (full SIP `0x0` fails Software Update with Error -81). You can enable full SIP (`0x0`) in **Settings -> Security** after installation, and switch back to `0x803` before installing future Tahoe updates.
>
> > **⚠️ Sequoia on the MacBook Air 2018 and 2019 is currently not supported** On the 2018 and 2019 MacBook Airs, only Tahoe is supported.

> **⚠️ EXPERIMENTAL** — Adds **macOS 15 Sequoia and macOS 26 Tahoe support for all unsupported Macs**. T2 Macs as of now are unsupported by the official OpenCore Legacy Patcher from Dortania. Use it at your own risk. It's still in beta stage, so I highly recommend to backup all your data. This is experimental beta software.

## T2 Mac Support

> **💡 Recommended Download**: Always download pre-compiled releases directly from [Releases](https://github.com/bridgepatcher/BridgePatcher/releases) for maximum stability, bundled payloads, and proper packaging.

> **Installing macOS Tahoe on T2 Macs:** Start the Tahoe installer from bootable install media (such as a USB installer built with **Create macOS Installer**) via OpenCore (`EFI Boot`), rather than launching `Install macOS Tahoe.app` directly from inside Sequoia or Sonoma. `T2TahoeFixup` intentionally loads only on macOS 26 Tahoe (`MinKernel 25.0.0`) so native Sequoia/Sonoma dual-boots keep authentic hardware identity untouched; running `Install macOS Tahoe.app` under Darwin 24 or earlier reports `"not compatible with this Mac"` by design.

> **Dual-booting Windows on a shared EFI partition:** When Windows Boot Manager (`EFI/Microsoft/Boot/bootmgfw.efi`) shares the same FAT32 EFI System Partition as OpenCore, Apple's Option-key Startup Manager displays its built-in `Windows` label instead of `BridgePatcher` (even though the BridgePatcher icon is shown and `.disk_label` is present). Selecting that entry still boots OpenCore, where you can choose macOS or Windows. To see the `BridgePatcher` label in Startup Manager instead, install OpenCore onto a separate FAT32 partition without Windows.

> **Automatic EFI backups and T2 USB recovery EFIs:** Before overwriting an existing OpenCore installation on an EFI partition, BridgePatcher automatically archives the previous working `EFI/OC`, `System`, `boot.efi`, and `BridgeVersion.bin` to `~/Library/Application Support/albert-mueller/BridgePatcher/EFI-Backups/` (keeping the latest 5 backups) for every Mac (T2 and non-T2). For the 10 Tahoe-dropped Intel T2 models, GitHub Releases also attach CI-built, `ocvalidate`-verified, Sigstore-attested USB recovery archives (`BridgePatcher-T2-Recovery-EFI-<Model>.zip`, using dots in filenames such as `MacBookPro15.1` or `iMacPro1.1`) configured with `WriteFlash=false`, `LauncherOption=Disabled`, and authentic SMBIOS pass-through (zero serials). Use those pre-built ZIPs only to recover an **existing** macOS Tahoe installation from a FAT32 USB flash drive — never for a first-time Tahoe install, which must go through BridgePatcher's T2 pre-flight gate (`bridgeOS >= 22P` and Startup Security Utility set to `No Security`). Non-T2 Macs depend on live hardware probing and root-patch state, so they do not use pre-built EFIs and rely on the automatic local EFI backup instead.

> **Progress:**
- [X] In-place upgrades and clean installs (separate APFS volume recommended on T2)
- [X] Installer boots & internal T2 storage mounts properly
- [X] Desktop, native Metal GPU acceleration (including Radeon Pro Vega 56 on `iMacPro1,1`), audio, Bluetooth, and Touch ID (T1 and T2) — confirmed on 9 of 10 Tahoe-dropped T2 Macs
- [X] SSV-safe Wi-Fi across all 10 Tahoe-dropped T2 Macs (`BCM4364` native; `BCM4355` and `BCM4377b` via ~60 MB Apple firmware staging)
- [ ] Remaining T2 stabilization: first hardware report on `MacBookPro15,3` (Vega 16/20), reliable in-place upgrades over Sequoia, and deep-sleep / post-unclean-shutdown edge cases

Our goal of this project is to add support for T2 Macs so unsupported T2 Macs can boot into Tahoe. This project does run also on non-T2 Macs and we're committing to improve macOS 26 Tahoe compatability even on non-T2 Macs.

Noteworthy features of BridgePatcher:

* Support for macOS Monterey, Ventura, Sonoma, Sequoia and Tahoe.
* Native Over the Air (OTA) System Updates
* Supports Penryn and newer Macs
* Full support for WPA Wi-Fi and Personal Hotspot on BCM943224 and newer wireless chipsets
* System Integrity Protection, FileVault 2, .im4m Secure Boot and Vaulting
* Support for T2 Macs
* Recovery OS, Safe Mode and Single-user Mode booting on non-native OSes
* Unlocks features such as Sidecar and AirPlay to Mac on older Macs (FeatureUnlock is not compatible with T2 Macs)
* Enables enhanced SATA and NVMe power management on non-Apple storage devices
* Zero firmware patching required (ie. APFS ROM patching)
* Graphics acceleration for both Metal and non-Metal GPUs

----------

Note: Only clean-installs and upgrades are supported. Except if you're already using patchers like OCLP-Mod, [OCLP-Plus](https://github.com/YBronst/OCLP-Plus) or the official [OpenCore Legacy Patcher](https://github.com/dortania/OpenCore-Legacy-Patcher) by Dortania, you can revert the root patches and upgrade to this patcher.

* You can, however, reinstall macOS with this patcher and retain your original data

Note 2: Currently, BridgePatcher officially supports patching to run macOS Monterey through Tahoe installs. For older OSes, OpenCore may function; however, support is currently not provided from Albert Steinhof.

* For Big Sur support, use [Dortania's OpenCore Legacy Patcher](https://github.com/dortania/OpenCore-Legacy-Patcher)
* For macOS Sierra, High Sierra, Mojave and Catalina support, we recommend the use of [dosdude1's patchers](http://dosdude1.com)

## Getting Started

To start using the project, please see our in-depth guide:

* [BridgePatcher Guide](https://bridgepatcher.github.io/)

## Support

This project is offered on an AS-IS basis, and we do not guarantee support for any issues that may arise. Community support for this independent project is provided through [GitHub Discussions](https://github.com/bridgepatcher/BridgePatcher/discussions) and [r/BridgePatcher on Reddit](https://www.reddit.com/r/BridgePatcher/).

## Running from source

To run the project from source, see here: [Build and run from source](./SOURCE.md)

## Credits

BridgePatcher is based on Dortania's OpenCore Legacy Patcher, so its credits come in two parts: the
people who built BridgePatcher on top of it, and everyone credited by Dortania for the original
project, whose work BridgePatcher still contains. Entries marked "work on ..." are added and kept up
to date automatically from the commit history on main (see `.github/scripts/credit_autofix.py`);
reword them freely.

### BridgePatcher

* [nxvid](https://github.com/nxvid/OpenCore-Legacy-Patcher-T2/)
    * for documenting and fixing an issue where sbvmm might not have been injected on T2 Macs
* [Matteo](https://github.com/Medelcartelinc) and [Matteo](https://github.com/matteoiacca)
    * Adding support for T1 Macs on Tahoe
    * writing patches for T1 and non-T1 Macs for macOS 26 Tahoe
    * fixing some bugs, testing and documenting issues
    * work on the GUI: fix Developer Mode toggles and restore missing UI components in experimental mode; implement Dual Mode Launcher & Restore GUI Settings; UI: Add kwargs to BuildFrame to fix install and save bypasses
    * work on kexts: T2TahoeFixup, RestrictEvents, libT2Stage2Bypass, SpoofVMM, BroadcomVTD-Tahoe, WhateverName
    * work on the build pipeline and packaging
    * work on payload tools: T1BiometricShim: fix performCommand outSize signature and prevent SIGSEGV in bzero; sys_patch: Add T1BiometricShim for Touch ID support on macOS 26 Tahoe; T2: add patch_t2_manifest.py to payloads/Tools for Stage 2 BuildManifest identity injection
* [zkennedy137](https://github.com/zkennedy137)
    * testing, documenting, and fixing issues with unsupported T2 Macs
* [gandolf243](https://github.com/gandolf243)
    * UI redesign
    * fixing some bugs, testing and documenting issues
    * work on the build pipeline and packaging
    * work on documentation
    * work on CI workflows and repository automation
    * work on the OpenCore EFI builder and config
    * work on the Privileged Helper Tool: fix issue with PHT 2.0.0; fix bundle ID issue
    * work on kexts: RestrictEvents, WhateverGreen
* [DrDonk](https://github.com/DrDonk)
    * for helping to write a valid patch for AppleKeyStore
    * testing and troubleshooting
* [TheRaddish1313](https://github.com/TheRaddish1313)
    * for fixing framebuffer issues and boot args
    * testing and troubleshooting
* [Albert Steinhof](https://github.com/albert-steinhof/) and [Albert Robert Schumann](https://github.com/albert-robert-schumann)
    * Main author of BridgePatcher
    * Adding support for unsupported T2 Macs
    * Help troubleshooting, determining fixes, fixing security vulnerabilities and writing patches
    * work on the GUI: fix undefined names, CI shell check for python/zsh .command files, whitespace; fix hang/crash on Cmd+Q after installing OpenCore to disk; fix wxAssertionError in save dialogs, name build folder after target model
    * work on CI workflows and repository automation
    * work on the build pipeline and packaging
    * work on documentation
    * work on kexts: SpoofVMM, RestrictEvents, T2TahoeFixup, AppleALC, AirportBrcmFixup, Lilu
    * work on model detection and hardware data: fix MacPro6,1 missing from AGDPSupport, causing broken graphics (yellow screen) on Tahoe; fix incomplete T2Macs list missing several real T2 Mac models; add sys and logging imports to os_probe.py
    * work on the Privileged Helper Tool: fix PKCS#12 import failure on OpenSSL 3; add files via upload; restore executable bit on install-OpenCore-T1.command and create-signing-certificate.sh
    * work on macOS installer handling: add Tiger definitions back; fix logging error in URL fetching; fix logger initialization and update error logging
    * work on payload tools: restore executable bit on RSRRepair and vaulting tools; translate remaining hardcoded Italian user-facing strings to English; restore executable bit on shell tools
* [pyquick](https://github.com/pyquick) and [hackdoc](https://github.com/hackdoc)
    * [improving support for Metallibs on macOS 26 Tahoe on unsupported non-T2 Macs](https://github.com/hackdoc/OCLP-R)
* [stephandeutsch](https://github.com/stephandeutsch)
    * for fixing USB1.1 compatibility with Sequoia and Tahoe
* [vytska69](https://github.com/vytska69)
    * [some boot arguments for the T2 chip](https://github.com/vytska69/OpenCore-Legacy-Patcher)
    * [some Secure Enclave Processor (SEP) timeout fixes](https://github.com/vytska69/OpenCore-Legacy-Patcher)
    * [workflow files](https://github.com/vytska69/OpenCore-Legacy-Patcher)
* [kodeaqua](https://github.com/kodeaqua)
    * for research on MacBook Air 2018-2019 hardware to fix boot issues
* [GUTY345](https://github.com/GUTY345)
    * for fixing a bug in BridgePatcher where USB-Map.plist's syntax was invalid and SMBIOS spoofing bug that prevented SMBIOS spoofing from working properly on T2 Macs
    * fix graphics accelaration on Intel UHD Graphics 630 on unsupported T2 Macs
    * fix your Mac is not supported by macOS 26 Tahoe
    * fix Unsupported Mantissa speed kernel panics on T2 MacBooks
* [laobamac](https://github.com/laobamac)
    * [SimpleHDA](https://github.com/laobamac/SimpleHDA), which restores audio on macOS 26 Tahoe for the iMac19,1 and iMac19,2 without root patching (downloaded from laobamac's releases while building OpenCore, not bundled)
* [cook0001](https://github.com/cook0001)
    * work on the GUI: clarify T1 Touch ID status and OpenCore Extras path on macOS Tahoe; T2: add GUI workflow for SSV-safe Wi-Fi firmware staging; fix avoid redrawing Dock progress bitmap on unchanged download ticks
    * work on root patching: fix Legacy Audio AppleALC detection and Tahoe Modern Audio conflict; fix WhateverGreen kext check in patchset detection; fix install nsattributedstringagent.sb on Sequoia+
    * work on bug fixes and improvements to the patcher: fix make HTTP Range download resume progress-aware and validate ranges; fix defer staging cleanup after app replacement to avoid password prompts; fix preserve settings before login, defer payload mounts, and harden dialogs
    * work on the OpenCore EFI builder and config: fix T2 PlatformInfo defaults and CustomSMBIOSGuid sync; fix ARV root mount panic (81) on dropped T2 Macs booting Tahoe; work around broken AppleImage4 hooks in T2TahoeFixup 1.0.26
    * work on CI workflows and repository automation
    * work on kexts: AppleALC, T2TahoeFixup, T2WLANInjector, T2WLANHashstore, AirPortAtheros40-Tahoe, AppleKeyStore-Tahoe
    * work on model detection and hardware data: T2: add verified BCM4377b (C-4377__s-B3) Wi-Fi manifest and enable models; T2: support multi-revision BCM4355 Wi-Fi firmware manifests (Sonoma + Monterey)
    * work on macOS installer handling: sucatalog: restore CatalogVersion.BIG_SUR_LEGACY (10.16); fix createinstallmedia TCC denial and installer flash error UI
    * work on the build pipeline and packaging
    * work on the Privileged Helper Tool
    * work on documentation
* [borderxngel](https://github.com/borderxngel)
    * work on the OpenCore EFI builder and config
    * work on the GUI: fix prevent infinite loading when AppleDB catalog parsing fails
    * work on bug fixes and improvements to the patcher: CLI: prevent --build from overwriting probed SIP and SecureBootModel defaults; subprocess_wrapper: fix XPC block use-after-free and refusal semantics
    * work on root patching
    * real-hardware UEFI diagnostic captures and testing on `MacBookPro15,1` (T2) for macOS 26 Tahoe cold-boot, forced power-off, and SMC-reset `BridgeVersion.bin` fixes
* [herb2k](https://github.com/herb2k)
    * [Class C handle/selector research and fix analysis](https://github.com/herb2k/DASDBypass) for `AppleKeyStore-Tahoe` on macOS 26 Tahoe
* [SrDarkWarrior](https://github.com/SrDarkWarrior)
    * real-hardware testing and log captures on `MacBookPro14,3` (T1) for macOS 26 Tahoe Touch ID, Keychain, iCloud sync, and Apple Watch Auto Unlock
    * root-cause diagnosis and real-hardware verification for the `amfi=0x80` / `Hypervisor.framework` `EXC_GUARD` (`DEALLOC_GAP`) VM crash (#1154) and `AMFIPass` transition (#1157)
* [Richard-Hanus](https://github.com/Richard-Hanus)
    * real-hardware UEFI diagnostic captures and testing on `MacBookPro15,1` (T2) for macOS 26 Tahoe cold-boot SEP keystore (`SKS`) investigation
* [cphick-bridge](https://github.com/cphick-bridge) (Christian Hick)
    * work on kexts: `AirPortAtheros40-Tahoe` 1.0.3 and `IO80211ElCap` 2.0.2 (AR9380 macOS 26 Tahoe WPA2-PSK-SHA256, HT40/Short GI, and deauth/roam reconnect fixes from #1237), AirPortAtheros40-Tahoe, IO80211ElCap
    * work on CI workflows and repository automation
    * work on documentation
<!-- credit-autofix: new contributors are added above this line -->

### Dortania's OpenCore Legacy Patcher

Credited in [Dortania's OpenCore Legacy Patcher](https://github.com/dortania/OpenCore-Legacy-Patcher#credits), which BridgePatcher is based on:

* [Dortania](https://github.com/dortania)
    * [OpenCore Legacy Patcher](https://github.com/dortania/OpenCore-Legacy-Patcher), the project BridgePatcher is based on, as well as PatcherSupportPkg and MetallibSupportPkg
* [Acidanthera](https://github.com/Acidanthera)
    * OpenCorePkg, as well as many of the core kexts and tools
* [DhinakG](https://github.com/DhinakG)
    * Main co-author of the original OpenCore Legacy Patcher by Dortania
* [Khronokernel](https://github.com/Khronokernel)
    * Main co-author of the original OpenCore Legacy Patcher by Dortania
* [Ausdauersportler](https://github.com/Ausdauersportler)
    * iMacs Metal GPUs Upgrade Patch set and documentation
    * Great amounts of help with debugging, and code suggestions for Dortania's OpenCore Legacy Patcher
* [vit9696](https://github.com/vit9696)
    * Endless amount of help troubleshooting, determining fixes and writing patches
* [EduCovas](https://github.com/covasedu)
  * macOS Tahoe patch set
  * [non-Metal patch set](https://github.com/flagersgit/non-metal-frameworks) for nVidia Tesla/Fermi/Maxwell/Pascal, AMD TeraScale 1/2, and Intel Core 1st/2nd Generation GPUs
  * [3802 Metal patch set](https://github.com/moraea/misc-patches/tree/main/3802-Metal-15) and [MetallibSupportPkg](https://github.com/dortania/MetallibSupportPkg) for nVidia Kepler and Intel Core 3rd/4th Generation GPUs
  * Metal bundle patches and shims for [nVidia Kepler](https://github.com/moraea/misc-patches/tree/main/Kepler%2013%2B), [AMD GCN 1 - 4](https://github.com/moraea/misc-patches/tree/main/GCN%2013%2B), and [AMD GCN 5 (Vega)](https://github.com/moraea/misc-patches/tree/main/vega%2013%2B)
  * [IOSurface offset patches](https://github.com/moraea/misc-patches/tree/main/Sonoma%2014.4%20IOSurface) for nVidia Kepler, AMD GCN 1 - 5, and Intel Core 3rd - 6th Generation GPUs
  * [legacy Wi-Fi patch set](https://github.com/moraea/unsupported-wifi-patches) restores functionality for Wi-Fi cards in all 2007 - 2017 models
  * [T1 patch set](https://github.com/moraea/misc-patches/tree/main/T1-Patch) restores Touch ID, Apple Pay, and other secure functionality in 2016 - 2017 models
  * AppleGVA downgrade for accelerated video decoding on 2012 - 2016 models
  * OpenCL and OpenGL downgrade for AMD GCN
  * [USB 1 patch](https://github.com/moraea/misc-patches/tree/main/IOUSBHostFamily-14.4)
* [ASentientHedgehog](https://github.com/moosethegoose2213)
  * [non-Metal patch set](https://github.com/flagersgit/non-metal-frameworks) for nVidia Tesla/Fermi/Maxwell/Pascal, AMD TeraScale 1/2, and Intel Core 1st/2nd Generation GPUs
* [ASentientBot](https://github.com/ASentientBot)
  * macOS Tahoe patch set
  * 3802 MTLCompiler, 31001 MTLCompiler, T1, WiFi patch sets
  * [dsce](https://github.com/moraea/dsce) and [shared code](https://github.com/moraea/moraea-common) used by some other patches
* [cdf](https://github.com/cdf)
  * Mac Pro on OpenCore Patch set and documentation
  * [Innie](https://github.com/cdf/Innie) and [NightShiftEnabler](https://github.com/cdf/NightShiftEnabler)
* [Syncretic](https://forums.macrumors.com/members/syncretic.1173816/)
  * [AAAMouSSE](https://forums.macrumors.com/threads/mp3-1-others-sse-4-2-emulation-to-enable-amd-metal-driver.2206682/), [telemetrap](https://forums.macrumors.com/threads/mp3-1-others-sse-4-2-emulation-to-enable-amd-metal-driver.2206682/post-28447707) and [SurPlus](https://github.com/reenigneorcim/SurPlus)
* [dosdude1](https://github.com/dosdude1)
  * Main author of the [original GUI of Dortania's OpenCore Legacy Patcher](https://github.com/dortania/OCLP-GUI)
  * Development of previous patchers, laying out much of what needs to be patched
* [parrotgeek1](https://github.com/parrotgeek1)
  * [VMM Patch Set](https://github.com/dortania/OpenCore-Legacy-Patcher/blob/4a8f61a01da72b38a4b2250386cc4b497a31a839/payloads/Config/config.plist#L1222-L1281)
* [BarryKN](https://github.com/BarryKN)
  * Development of previous patchers, laying out much of what needs to be patched
* [mario_bros_tech](https://github.com/mariobrostech) and the rest of the Unsupported Mac Discord
  * Catalyst that started OpenCore Legacy Patcher
* [arter97](https://github.com/arter97/)
  * [SimpleMSR](https://github.com/arter97/SimpleMSR/) to disable firmware throttling in Nehalem+ MacBooks without batteries
* [Mr.Macintosh](https://mrmacintosh.com)
  * Endless hours helping architect and troubleshoot many portions of Dortania's OpenCore Legacy Patcher
* [flagers](https://github.com/flagersgit)
  * Aid with Nvidia Web Driver research and development
  * [non-Metal patch set](https://github.com/flagersgit/non-metal-frameworks) for nVidia Tesla/Fermi/Maxwell/Pascal, AMD TeraScale 1/2, and Intel Core 1st/2nd Generation GPUs
  * [Metal bundle interposer](https://github.com/moraea/misc-patches/tree/main/sequoia%2031001%20interposer) for AMD GCN 1 - 5 and Intel Core 5th/6th Generation GPUs
  * LegacyRVPL, SnapshotIsKill, etc. to aid in rapid testing and development
* [joevt](https://github.com/joevt)
  * [FixPCIeLinkrate](https://github.com/joevt/joevtApps)
* [Jazzzny](https://github.com/Jazzzny)
  * Research and various contributions to Dortania's OpenCore Legacy Patcher
  * UEFI Legacy XHCI research and development
  * NVIDIA OpenCL research and development
  * `MacBook5,2` research and development
    * LegacyKeyboardInjector
  * Pre-Ivy Bridge Aquantia Ethernet Patch
  * Non-Metal Photo Booth Patch for Monterey+
  * GUI and Backend Development
    * Updater UI
    * macOS Downloader UI
    * Downloader UI
    * USB Top Case probing
    * Developer root patching
  * Vaulting implementation
  * macOS 15 3802 Helios Research
  * UEFI bootx64.efi research
  * universal2 build research
  * Various documentation contributions in Dortania's OpenCore Legacy Patcher
* [crystall1nedev](https://github.com/crystall1nedev)
  * Various contributions to Dortania's OpenCore Legacy Patcher and PatcherSupportPkg
* Amazing users who've graciously donated hardware to the developers of Dortania's OpenCore Legacy Patcher:
  * [JohnD](https://forums.macrumors.com/members/johnd.53633/) - 2013 Mac Pro
  * [SpiGAndromeda](https://github.com/SpiGAndromeda) - AMD Vega 64
  * [turbomacs](https://github.com/turbomacs) - 2014 5k iMac
  * [vinaypundith](https://forums.macrumors.com/members/vinaypundith.1212357/) - MacBook7,1
  * [ThatStella7922](https://github.com/ThatStella7922) - 2017 13" MacBook Pro (A1708)
  * zephar - 2008 Mac Pro
  * jazo97 - 2011 15" MacBook Pro
  * And others
* MacRumors and Unsupported Mac Communities
  * Endless testing and reporting issues
* Apple
  * for macOS and many of the kexts, frameworks and other binaries reimplemented into newer OSes
