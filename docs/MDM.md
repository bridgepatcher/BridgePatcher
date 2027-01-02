# BridgePatcher on managed Macs

This page is for administrators who manage Macs with an MDM solution such as Jamf or Microsoft Intune, Apple School Manager, Apple Business or Google Chrome.

## Which Macs count as managed

One of these is enough:

| Managed with | When it counts |
| --- | --- |
| MDM | The Mac is enrolled in MDM |
| Apple School Manager or Apple Business | The Mac is assigned to your organization, even if it isn't enrolled in MDM yet |
| Google Chrome | Chrome is enrolled in your Google Admin console for the whole Mac, with the `CloudManagementEnrollmentToken` policy or the file `/Library/Google/Chrome/CloudManagementEnrollmentToken` |

Someone who only signs in to Chrome with a work or school account doesn't make the Mac a managed one, because it may be their own.

**Apple School Manager and the Google Admin console can't change BridgePatcher's settings themselves.** Such Macs get the defaults on this page. To decide something else, the Mac needs a configuration profile with the keys below, from your MDM or installed by hand.

BridgePatcher can change the serial number a Mac reports ("SMBIOS Spoof Level" set to "Advanced", or custom serial numbers). This can break management and app activations, and it doesn't release the Mac from your organization.

## What BridgePatcher does by default

If a Mac is managed, BridgePatcher warns before it changes the serial number. To continue, an administrator password of that Mac is needed. BridgePatcher never asks for the password of your MDM or Apple Business account. If something asks for it in BridgePatcher's name, don't enter it.

## Allow or block it for your organization

Send your Macs a configuration profile with this setting:

| Preference domain | Key | Type | Value |
| --- | --- | --- | --- |
| `com.bridgepatcher.bridgepatcher` | `AllowSerialNumberSpoofing` | Boolean | `false`: blocked, `true`: allowed without a warning or password |

Without this setting, the warning and the password are used. It only counts if it comes from a configuration profile, `defaults write` has no effect.

### When changes to the setting are used

macOS receives configuration profiles from your MDM on its own. Apps can't request them, so BridgePatcher reads what has already arrived on the Mac:

- when it starts, and then every hour while it's open
- when someone clicks "Sync Policies" in Settings > Company policies. This page also shows the current policy and the last sync. It's only there on managed Macs
- before every OpenCore build

Nothing runs in the background while BridgePatcher is closed. If a new profile doesn't show up, check in your MDM whether the Mac has received it.

### Macs that already use another serial number

If the setting is `false`, BridgePatcher sets "SMBIOS Spoof Level" to "None" and removes custom serial numbers at the next sync, or the next time the app or an automatic update builds OpenCore. The original serial number is used again once OpenCore was built and installed and the Mac has restarted. A sync alone never builds or installs OpenCore. Builds on the command line stop instead.

**Before you send the profile:** a Mac that was enrolled with the changed serial number can lose its enrollment and may have to be enrolled again. Try it on one Mac first.

Macs that are only managed, without this setting, are never reset.

### Example

This profile blocks it. Most MDM solutions can upload it as a custom profile. Replace the organization, the identifiers and both UUIDs (`uuidgen` creates new ones):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadContent</key>
			<dict>
				<key>com.bridgepatcher.bridgepatcher</key>
				<dict>
					<key>Forced</key>
					<array>
						<dict>
							<key>mcx_preference_settings</key>
							<dict>
								<key>AllowSerialNumberSpoofing</key>
								<false/>
							</dict>
						</dict>
					</array>
				</dict>
			</dict>
			<key>PayloadDisplayName</key>
			<string>BridgePatcher</string>
			<key>PayloadIdentifier</key>
			<string>com.example.bridgepatcher.settings</string>
			<key>PayloadType</key>
			<string>com.apple.ManagedClient.preferences</string>
			<key>PayloadUUID</key>
			<string>046F8E10-1422-40C0-9DBD-E188F9ACB62F</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDisplayName</key>
	<string>BridgePatcher settings</string>
	<key>PayloadIdentifier</key>
	<string>com.example.bridgepatcher</string>
	<key>PayloadOrganization</key>
	<string>Example Organization</string>
	<key>PayloadScope</key>
	<string>System</string>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>B54A9278-CB34-46A7-831E-E4BA539E6079</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
```

## Update settings

On managed Macs, users can't change these settings in Settings > Software updates, unless you allow it. Without updates, attackers could use vulnerabilities that are already fixed in a newer version, so your organization should assess that risk before anyone turns them off:

| Setting in the app | What happens by default | Key to decide it yourself | Key to let users decide |
| --- | --- | --- | --- |
| Turn Off Auto App Updates | App updates are installed automatically | `AutoAppUpdates` | `AllowChangingAutoAppUpdates` |
| Turn Off Auto OpenCore Updates | OpenCore is updated automatically | `AutoOpenCoreUpdates` | `AllowChangingAutoOpenCoreUpdates` |
| Turn Off Auto Wi-Fi Firmware Updates (only for T2 Macs that need older firmware) | Wi-Fi firmware is updated automatically | `AutoT2WiFiFirmwareUpdates` | `AllowChangingAutoT2WiFiFirmwareUpdates` |
| Turn Off Auto Root Patch Updates (only for Macs that use root patches) | Root patches are updated automatically | `AutoRootPatchUpdates` | `AllowChangingAutoRootPatchUpdates` |
| Turn Off Auto Patching After macOS Updates (only for Macs that use root patches) | Root patches are installed again after a macOS update | `AutoRootPatchAfterMacOSUpdate` | `AllowChangingAutoRootPatchAfterMacOSUpdate` |
| Include pre-releases | Pre-releases aren't offered | `IncludePrereleases` | `AllowChangingIncludePrereleases` |

All keys are Booleans in the same preference domain, and only count if they come from a configuration profile:

- **Decide it yourself:** `true` turns automatic updates or pre-releases on, `false` turns them off. Users can't change it, even if the other key is `true`.
- **Let users decide:** `true` lets them change the setting in the app.

For example, this turns automatic OpenCore updates off and lets users decide about pre-releases. Add it to the `mcx_preference_settings` of the profile above:

```xml
<key>AutoOpenCoreUpdates</key>
<false/>
<key>AllowChangingIncludePrereleases</key>
<true/>
```

What a user chose earlier stays stored. It's ignored while the setting is managed, and used again once you allow changes or the Mac isn't managed anymore.

Send the profile to the device, not to single users. Parts of BridgePatcher run as root and don't see the profiles of a user.

## System Integrity Protection (SIP)

By default, users can change SIP in the OpenCore settings (Security), also on managed Macs. Your organization can decide about it with these keys. They are in the same preference domain, and only count if they come from a configuration profile:

| Key | Type | Value | What happens |
| --- | --- | --- | --- |
| `AllowChangingSIP` | Boolean | `false` | Users can't change SIP. BridgePatcher uses the value it recommends for that Mac: `0x803` if it needs root patches, has them installed or has a T2 chip, otherwise `0x0` (fully on) |
| `SIPValue` | String | `0x0` to `0xFFF` | SIP is set to this value, and users can't change it. This also counts if `AllowChangingSIP` is `true` |

Write `SIPValue` as text that starts with `0x`. Numbers and values above `0xFFF` are ignored, so check in Settings > Company policies that the value arrived. The [list of SIP flags](https://github.com/apple-oss-distributions/xnu/blob/xnu-8020.101.4/bsd/sys/csr.h) shows what each value allows. Common values are `0x0` (fully on), `0x803` (what root patches need) and `0xFFF` (fully off).

For example, this blocks changes. Add it to the `mcx_preference_settings` of the profile above:

```xml
<key>AllowChangingSIP</key>
<false/>
```

This sets a value instead:

```xml
<key>SIPValue</key>
<string>0x803</string>
```

**Values that are too strict are ignored on some Macs:** if `SIPValue` doesn't include everything in `0x803`, for example `0x0`, these Macs use `0x803` instead, and users still can't change it:

- T2 Macs, because they can't install or update macOS Tahoe without it
- Macs that need root patches or have them installed, because they may not start without it

Settings > Company policies shows if this happened. All other Macs use your value.

**Only set `0xFFF` if you really need it, and remove it as soon as you don't.** It turns off every SIP protection, so malware that gets administrator rights can change system files and load its own kernel extensions. It can also stop macOS updates from being offered. Try it on one Mac first.

- **When it's used:** at the next OpenCore build, in the app, by an automatic update or on the command line. It takes effect once that OpenCore is installed and the Mac has restarted. A new profile or a sync alone doesn't build OpenCore.
- **Blocking changes can also lower SIP:** if a user set a T2 Mac to `0x0`, it goes back to `0x803`, because macOS Tahoe updates need it.
- What a user chose earlier stays stored. It's used again at the next build once you remove the keys.
- This only covers the OpenCore that BridgePatcher builds for the Mac it runs on. It doesn't stop someone from changing SIP in another way, for example with `csrutil` in macOS Recovery.

## Limits

- Automatic app updates are still installed if they're turned off but an online service BridgePatcher needs is gone for good, same as on other Macs.
- Automatic root patching needs a restart. Users can choose "Later", but the Mac restarts on its own after 14 days, with a 10 minute warning.
- A root patch update that already removed the old root patches is still finished if you turn these updates off afterwards, so the Mac isn't left without them.
- Users can still snooze app updates for up to 14 days.

- This is a setting BridgePatcher respects, not a security boundary. BridgePatcher is open source, so someone with administrator rights on the Mac can use a changed version. Don't give users administrator rights if they shouldn't be able to change such things.
- If automatic OpenCore updates are turned off, a Mac keeps a changed serial number until OpenCore is built again.
- macOS can keep the information that a Mac is assigned to an organization for a while after you release it in Apple School Manager or Apple Business. BridgePatcher treats it as managed until macOS updates that.
- If you stop managing Chrome, also remove the enrollment token from the Mac. Otherwise it still counts as managed.
- A Mac that isn't managed anymore doesn't get the warning, and the setting is gone if the profile was removed.
