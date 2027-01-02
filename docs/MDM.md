# BridgePatcher on managed Macs (MDM)

This page is for administrators who manage Macs with an MDM solution such as Jamf or Microsoft Intune.

BridgePatcher can change the serial number a Mac reports ("SMBIOS Spoof Level" set to "Advanced", or custom serial numbers). This can break management and app activations, and it doesn't release the Mac from your organization.

## What BridgePatcher does by default

If a Mac is enrolled in MDM, BridgePatcher warns before it changes the serial number. To continue, an administrator password of that Mac is needed. BridgePatcher never asks for the password of your MDM or Apple Business account. If something asks for it in BridgePatcher's name, don't enter it.

## Allow or block it for your organization

Send your Macs a configuration profile with this setting:

| Preference domain | Key | Type | Value |
| --- | --- | --- | --- |
| `com.bridgepatcher.bridgepatcher` | `AllowSerialNumberSpoofing` | Boolean | `false`: blocked, `true`: allowed without a warning or password |

Without this setting, the warning and the password are used. It only counts if it comes from a configuration profile, `defaults write` has no effect.

### When changes to the setting are used

macOS receives configuration profiles from your MDM on its own. Apps can't request them, so BridgePatcher reads what has already arrived on the Mac:

- when it starts, and then every hour while it's open
- when someone clicks "Sync Policies" in Settings > Company policies. This page also shows the current policy and the last sync. It's only there on Macs enrolled in MDM
- before every OpenCore build

Nothing runs in the background while BridgePatcher is closed. If a new profile doesn't show up, check in your MDM whether the Mac has received it.

### Macs that already use another serial number

If the setting is `false`, BridgePatcher sets "SMBIOS Spoof Level" to "None" and removes custom serial numbers at the next sync, or the next time the app or an automatic update builds OpenCore. The original serial number is used again once OpenCore was built and installed and the Mac has restarted. A sync alone never builds or installs OpenCore. Builds on the command line stop instead.

**Before you send the profile:** a Mac that was enrolled with the changed serial number can lose its enrollment and may have to be enrolled again. Try it on one Mac first.

Macs that are only enrolled in MDM, without this setting, are never reset.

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

## Limits

- This is a setting BridgePatcher respects, not a security boundary. BridgePatcher is open source, so someone with administrator rights on the Mac can use a changed version. Don't give users administrator rights if they shouldn't be able to change such things.
- If automatic OpenCore updates are turned off, a Mac keeps a changed serial number until OpenCore is built again.
- A Mac that isn't enrolled in MDM anymore doesn't get the warning, and the setting is gone if the profile was removed.
