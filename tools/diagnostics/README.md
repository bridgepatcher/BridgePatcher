# BridgePatcher diagnostics collector

`Collect-BridgePatcher-Diagnostics.command` collects logs and hardware information from a Mac into
one privacy-redacted zip file. We use these bundles for our own research into booting newer macOS
on T2 Macs, for example the SEP / AppleKeyStore kernel panic on the Mac mini 2018 (`Macmini8,1`).

The collector is read-only: it changes nothing on the Mac. It only needs the `zsh` and system tools
that ship with macOS (no Python, Homebrew or Xcode Command Line Tools) and runs on macOS 10.13 and
newer, as well as in RecoveryOS.

## Running it

In Terminal, from this folder:

```sh
zsh ./Collect-BridgePatcher-Diagnostics.command
```

You can also double-click it in Finder. Because the file isn't signed, Finder may block it: in that
case right-click it and choose Open.

The collector asks a few optional questions (where the problem happens, a short note) and offers
one-time admin access. With admin access it also mounts EFI partitions read-only to copy the
OpenCore config and boot logs, and reads `dmesg` and protected logs. Everything else works without it.

The collector also asks which macOS install had the kernel panic, both in a running macOS and in
RecoveryOS. If the panic happened on another install than the one running now (for example a
patched macOS that no longer boots), pick its volume and the collector copies that volume's panic
reports and logs too. The volume has to be mounted: if it isn't listed, mount it in Disk Utility
first. You can also pass `--target /Volumes/<name>` instead of answering.

The finished zip lands on your Desktop.

Run `zsh ./Collect-BridgePatcher-Diagnostics.command --help` for all options.

## What it collects

- Hardware: model, board ID, CPU, PCI devices, `system_profiler` and IORegistry dumps, including the
  T2 / bridge classes (`AppleSEPManager`, `AppleKeyStore`, ...)
- System: macOS version, SIP / authenticated root / FileVault status, NVRAM, disks and APFS,
  loaded kexts, launch items
- BridgePatcher: booted version and settings from NVRAM, installed app versions, root patch
  manifest, settings and logs (also those of installs from before the rename)
- EFI: sanitized OpenCore `config.plist`, kext versions, OpenCore and Lilu logs, and `security.txt`
  with the OpenCore security settings (SecureBootModel, ApECID, Vault, ScanPolicy, DmgLoading,
  boot-args, csr-active-config)
- Logs: kernel panics and crash reports, `/var/log`, macOS unified logs (with a slice for
  SEP / AppleKeyStore / bridgeOS messages)
- Panic install (when you pick one): its panic reports and logs, plus a drive report in
  `offline_target/drive_info.txt`: the disk and how it's connected, the APFS container and volume
  group, FileVault / encryption state and crypto users. With admin access the collector also runs
  a read-only file system check (`diskutil verifyVolume`, the check half of Disk Utility's First
  Aid, without repairing) and saves it in `offline_target/verify_volume.txt`. APFS volumes without
  macOS (an install that never finished) can be picked too.
- `t2/`: the T2 bridge firmware version, Find My Mac and Activation Lock status, and a panic
  summary listing, for every panic report, the panic line, whether it names the SEP, AppleKeyStore
  or bridgeOS, and the kexts in its backtrace

`SUMMARY.md` at the top of the bundle shows the most important values at a glance, and
`manifest.json` holds them in machine-readable form.

## Privacy

Before packaging, the collector removes MAC addresses, Find My tokens, Wi-Fi network names and
passwords, email addresses, the computer name and `/Users/<name>` paths.

It keeps hardware identifiers on purpose, because the T2 research depends on them: serial numbers
(the Mac's, the MLB, USB devices and disks), ROM, UUIDs, the spoofed serial NVRAM variables
(`BridgePatcher-Spoofed-SN/MLB`, including a custom serial number entered in BridgePatcher) and
OpenCore's `ApECID`. Instead of the Find My tokens, the bundle says whether Find My Mac is on and
whether the Mac is Activation Locked. Because the bundle contains these identifiers, share it
privately rather than posting it publicly.

Please unzip the bundle and look through it before you share it anyway: no automatic filter catches
everything. The optional `--sysdiagnose` archive is **not** redacted.

## Credits

Based on the diagnostics collector written by
[cook0001](https://github.com/cook0001) for [T2-OCLP-RnD](https://github.com/cook0001/T2-OCLP-RnD), <!-- branding: keep - name of cook0001's repository -->
distributed under the BSD 3-Clause licence of Dortania's OpenCore Legacy Patcher (see
[LICENSE.txt](../../LICENSE.txt)). The bundle layout is close to the original, so bundles from both
tools can be compared.
