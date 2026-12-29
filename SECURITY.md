# Security Policy

## Supported Versions

Security fixes are applied exclusively to the latest official release. To ensure your system remains secure, always run the most recent release tag.

| Version / Branch | Supported |
| :--- | :--- |
| Latest Tagged Release | :white_check_mark: |
| Pre-release / Draft Tags | Case-by-case |
| Prior / Deprecated Releases | :x: |

Please check the project's [Official Releases Page](../../releases) to confirm you are running the latest version.

---

## SHA256 certificates
Forks should also include in the Release tags the SHA256 certificates of their project, so users can easily verify the SHA256 certificates. Forks should not just copy-paste the SHA256 file from the main project and upload it to Releases.

## Vulnerability disclosure in forks
To ensure **Responsible Vulnerability Disclosure** in forks, forks should enable Private Vulnerability Report via going to Security and quality and enable Private Vulnerability Report. 

## Reporting a Vulnerability

We strongly advocate for **Responsible Vulnerability Disclosure**. If you discover a security flaw in this project, **do not** open a public issue, pull request, or public discussion, unless you're reporting in a fork that has disabled Private Vulnerability Reporting for whatever reason.

### Primary Reporting Method
1. Navigate to the **Security** tab of this repository.
2. Click **Report a vulnerability** to initiate a Private Vulnerability Report.
3. Provide full reproduction steps and a **Safe Proof of Concept (PoC)**. 
   * *A safe PoC must trigger harmless, verifiable behavior (such as writing a benign text log or creating a temporary desktop file) without deploying or executing malicious payloads.*

### Fallback Report Method
If you want to report a vulnerability in a fork that has disabled Private Vulnerability Reporting - open a Bug Report instead, under Mac model, select Not applicable, under macOS version, write a dash (-) and under Issue type, select Security vulnerability - inside the fork itself, not in the main project.

---

## Out-of-Scope Reports

This project intentionally relaxes specific OS security controls to enable extended hardware compatibility. The following items are fundamental to the project's design and are strictly **out-of-scope**:

* **System Integrity Protection (SIP) Modifications:** Disabling or lowering SIP configurations necessary to inject custom kernel extensions.
* **Apple Mobile File Integrity (AMFI) Relaxations:** Disabling AMFI checks required to execute patched runtime drivers.
* **Boot Security & Library Validation Overrides:** System policy adjustments required to bypass native platform hardware restrictions.
* **Exception: if an attacker could trick into injecting policies for T2 Macs on non-T2 systems to intentionally lower security or vice versa, then this is not out out of scope and should be reported immediately.**

Reports concerning these deliberate bypasses will be closed as **By Design**.

---

## Authenticity & Verification Advisory
Forks should not typosquat their names (e.g. BridgеPatcher with a Cyrillic е). The project's former names, OpenCore Legacy Patcher T2 / OpenCore-Legacy-Patcher-T2 / OCLP-T2, also count as typosquats now: they imitate both Dortania's OpenCore Legacy Patcher and this project. If users detect such forks, they should report immediately to the maintainer via Issues. This is an example of typosquatting:
<img width="1712" height="910" alt="image" src="https://github.com/user-attachments/assets/cce043f6-90bd-478a-a4dd-edab048cb79e" />

Also, forks shouldn't spoof their version as if it were newer than it is without disclosing that their project is not affiliated with Albert Steinhof or its contributors. This is an example of version spoofing:
<img width="1712" height="910" alt="image" src="https://github.com/user-attachments/assets/f114a2e9-a41a-40b6-a8dc-aad2a20bb1d4" />

### Third-party downloaders and "fix" instructions
BridgePatcher is only distributed as `BridgePatcher.pkg` (and its uninstaller and `AutoPkg-Assets.pkg`) on this repository's [Official Releases Page](../../releases). Third-party downloaders, wrappers and installer apps that fetch BridgePatcher for you are not affiliated with this project, even if they download the genuine package: they can change, rename or repackage it, and we can't vouch for what they run on your Mac.

Installing or repairing BridgePatcher never needs a Terminal command, a "fix" script or a helper from somewhere else: you download the `.pkg` and open it. BridgePatcher asks for your administrator password only through macOS's own authorization prompt. If an app, website, issue comment, forum post or chat message tells you to paste a command into Terminal, run a script or enter your password somewhere to fix BridgePatcher, don't do it. Report it to the maintainer via Issues.

### Verifying Official Builds
To protect yourself against homoglyph attacks (e.g., lookalike repository names using Cyrillic/Unicode characters) and fake version tagging, always verify binary integrity:

1. Obtain builds **only** from official repository tags.
2. Verify downloaded release archives against the published **SHA-256 checksums**:
   shasum -a 256 <Downloaded-File>.zip

   The checksums are listed in the release notes (under "Asset Information") and in [CHECKSUMS.md](CHECKSUMS.md). They're recorded automatically when the files are uploaded. CHECKSUMS.md only ever gets checksums added, never changed, so if a file on a release is ever replaced, its original checksum stays there and the new one is marked as changed.
3. Verify the **build attestation** of the package. It shows that BridgePatcher's release workflow built the file, which a checksum alone can't. This needs the [GitHub CLI](https://cli.github.com), for example for the uninstaller:
   ```
   gh attestation verify BridgePatcher-Uninstaller.pkg --repo bridgepatcher/BridgePatcher
   ```

   Do this before you open the package. The installer and uninstaller also check themselves when they run, but that can't prove that a package is genuine, because a forged one would leave that check out.

To uninstall BridgePatcher, use **Settings > Uninstall BridgePatcher...**. It downloads the uninstaller of your version, checks its SHA-256 checksum and build attestation, and only opens it if both are valid. If the uninstaller of your version isn't available on GitHub, it asks you to update BridgePatcher first.

This is an example of typosquatting:
<img width="1712" height="910" alt="image" src="https://github.com/user-attachments/assets/cce043f6-90bd-478a-a4dd-edab048cb79e" />
