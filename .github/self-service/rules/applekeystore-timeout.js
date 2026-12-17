// Tells people on the latest BridgePatcher who hit the AppleKeyStore
// "sks timeout strike" / "sks request timeout" on a T2 Mac what to do (boot
// native macOS Recovery and restart first without wiping NVRAM, see #1096;
// fall back to saving NVRAM + native NVRAM reset / clean native shutdown,
// see #1037).
// The check is .github/scripts/applekeystore_timeout.py (with OCR of attached
// images when the text alone isn't enough); the workflow passes its result in.
// The thread author's comments are checked together with the post, anyone
// else's comment on its own. Maintainers are skipped.

module.exports = {
  name: 'AppleKeyStore timeout notice',
  events: ['issues.opened', 'issues.edited', 'issue_comment.created', 'discussion.created', 'discussion.edited', 'discussion_comment.created'],
  async run({ thread, facts, lib, core }) {
    const result = facts.applekeystore;
    if (thread.actorIsMaintainer || thread.labelNames().includes('bot-ignore')) return;
    if (!result) { core.info('Check did not run'); return; }
    if (!result.notify) { core.info(`No notice needed (${result.reasons.join('; ') || 'nothing found'})`); return; }

    const { owner, repo } = thread;
    const login = thread.actor.login;
    // One notice per person and thread
    const MARKER = `<!-- applekeystore-timeout-notice:${login.toLowerCase()} -->`;
    const esc = lib.escapeText;
    const releases = `https://github.com/${owner}/${repo}/releases/latest`;
    const tracking = `https://github.com/${owner}/${repo}/issues/1037`;
    const recoveryTracking = `https://github.com/${owner}/${repo}/issues/1096`;

    const found = result.reasons.map(r => `- ${esc(r)}`).join('\n');
    const body = [
      MARKER,
      '> [!IMPORTANT]',
      `> **@${login}, this looks like the T2 AppleKeyStore timeout** (\`sks timeout strike\` 20 times, then a panic or shutdown) on the latest BridgePatcher.`,
      '> Please follow the steps below in this order before you start macOS Tahoe again.',
      '',
      'On the latest release this usually has one of two causes: the T2\'s Secure Enclave hanging after the Mac was turned off uncleanly (forced power-off, freeze, panic, empty battery), ' +
      `or leftover NVRAM keys that BridgePatcher can't rewrite at boot (for example from an older build). See [#1037](${tracking}) and [#1096](${recoveryTracking}).`,
      '',
      '**What to do now:**',
      '1. **Boot native macOS Recovery and restart (no NVRAM wipe needed).** Shut down, turn the Mac on and immediately hold <kbd>Command</kbd>-<kbd>R</kbd> to start macOS Recovery directly (without OpenCore). ' +
      'Once Recovery finishes loading, simply choose **Apple menu → Restart** — you do **not** need to run `nvram -c` or reset NVRAM. ' +
      `If the Mac doesn't start OpenCore automatically afterward, hold <kbd>Option</kbd> at power-on, choose **EFI Boot**, and boot Tahoe. Just booting native Recovery clears the wedged T2 Secure Enclave state while keeping your Wi-Fi, audio and boot settings intact ([#1096](${recoveryTracking})).`,
      '2. **If the timeout is still there, save your NVRAM first.** Boot into macOS Recovery (or any macOS that starts), open **Utilities → Terminal**, run `nvram -p` and save the output. ' +
      'Before you post it here, remove anything that looks like an iCloud, Find My or Bluetooth token. This tells us which key caused it, so it can be cleaned up automatically in a future release.',
      '3. **Reset NVRAM natively, not from OpenCore (only if step 1 didn\'t clear it).** In Recovery\'s **Utilities → Terminal**, run `nvram -c` and restart — or shut down, turn the Mac on and immediately hold <kbd>Option</kbd>-<kbd>Command</kbd>-<kbd>P</kbd>-<kbd>R</kbd> for about 20 seconds ' +
      '(the key combo often doesn\'t register on Mac minis and iMacs, so `nvram -c` in Recovery is more reliable). ' +
      'Don\'t use **Reset NVRAM** in OpenCore\'s boot menu: on T2 Macs it can\'t clear the protected keys. Afterward, hold <kbd>Option</kbd> at power-on, choose **EFI Boot**, and boot Tahoe.',
      '4. **If it still times out (and you have a native macOS installed):** hold <kbd>Option</kbd> at power-on and start a macOS your Mac supports natively (for example Sequoia) from **Apple\'s** boot menu, not OpenCore\'s. ' +
      'At the login or FileVault screen, choose **Shut Down** without logging in. Then boot Tahoe through OpenCore again. OpenCore\'s own **Shut Down** button doesn\'t clear this.',
      '5. **Tell us how it went**, and how your last Tahoe session ended: a normal shutdown, or a freeze, panic, forced power-off or empty battery? If there\'s a `Kernel-*.panic` file in `/Library/Logs/DiagnosticReports/`, please attach it.',
      '',
      `<details><summary>What was detected</summary>\n\n${found}\n\nIf this is wrong (for example it isn't a T2 Mac or not the AppleKeyStore timeout), you can ignore this comment.\n</details>`,
      '',
      '<details><summary>Deutsch</summary>',
      '',
      `**@${login}, das sieht nach dem T2-AppleKeyStore-Timeout aus** (\`sks timeout strike\` 20-mal, danach Kernel Panic oder Ausschalten) mit dem neuesten BridgePatcher. ` +
      'Bitte gehen Sie die Schritte unten der Reihe nach durch, bevor Sie macOS Tahoe wieder starten.',
      '',
      'Mit dem neuesten Release hat das meist eine von zwei Ursachen: Die Secure Enclave des T2 hängt, nachdem der Mac nicht sauber ausgeschaltet wurde (erzwungenes Ausschalten, Einfrieren, Panic, leerer Akku), ' +
      `oder alte NVRAM-Schlüssel, die BridgePatcher beim Start nicht überschreiben kann (z. B. Reste einer älteren Version). Siehe [#1037](${tracking}) und [#1096](${recoveryTracking}).`,
      '',
      '1. **Native macOS-Wiederherstellung starten und neu starten (kein NVRAM-Reset nötig):** Mac ausschalten, einschalten und sofort <kbd>Befehl</kbd>-<kbd>R</kbd> halten, um die macOS-Wiederherstellung direkt ohne OpenCore zu starten. ' +
      'Sobald die Wiederherstellung geladen ist, einfach **Apple-Menü → Neustart** wählen — `nvram -c` oder ein NVRAM-Reset sind dafür **nicht** nötig. ' +
      `Startet OpenCore danach nicht automatisch, beim Einschalten <kbd>Option</kbd> halten, **EFI Boot** wählen und Tahoe starten. Allein der Start in die native Wiederherstellung löst den hängenden Zustand der T2 Secure Enclave, ohne WLAN-, Audio- oder Boot-Einstellungen zu löschen ([#1096](${recoveryTracking})).`,
      '2. **Falls der Timeout bleibt, zuerst den NVRAM sichern:** In die macOS-Wiederherstellung (oder ein startendes macOS) booten, **Dienstprogramme → Terminal** öffnen, `nvram -p` ausführen und die Ausgabe speichern. ' +
      'Vor dem Posten alles entfernen, was nach iCloud-, „Wo ist?“- oder Bluetooth-Token aussieht. So sehen wir, welcher Schlüssel die Ursache war.',
      '3. **NVRAM nativ zurücksetzen, nicht über OpenCore (nur wenn Schritt 1 nicht geholfen hat):** Im Terminal der Wiederherstellung (**Dienstprogramme → Terminal**) `nvram -c` ausführen und neu starten — oder den Mac ausschalten, einschalten und sofort <kbd>Option</kbd>-<kbd>Befehl</kbd>-<kbd>P</kbd>-<kbd>R</kbd> etwa 20 Sekunden lang halten ' +
      '(die Tastenkombination funktioniert auf Mac mini und iMac oft nicht zuverlässig, daher ist `nvram -c` in der Wiederherstellung sicherer). ' +
      '**NVRAM zurücksetzen** im OpenCore-Bootmenü nicht verwenden: Auf T2-Macs kann es die geschützten Schlüssel nicht löschen. Danach beim Einschalten <kbd>Option</kbd> halten, **EFI Boot** wählen und Tahoe starten.',
      '4. **Falls der Timeout weiterhin bleibt (und ein natives macOS installiert ist):** Beim Einschalten <kbd>Option</kbd> halten und im Bootmenü **von Apple** (nicht in OpenCore) ein vom Mac nativ unterstütztes macOS starten (z. B. Sequoia). ' +
      'Am Anmelde- bzw. FileVault-Bildschirm ohne Anmeldung **Ausschalten** wählen. Danach Tahoe wieder über OpenCore starten. Die Schaltfläche **Ausschalten** in OpenCore behebt das nicht.',
      '5. **Bitte Rückmeldung geben**, auch dazu, wie die letzte Tahoe-Sitzung endete: normal ausgeschaltet, oder eingefroren, Panic, erzwungenes Ausschalten oder leerer Akku? Liegt eine `Kernel-*.panic`-Datei in `/Library/Logs/DiagnosticReports/`, bitte anhängen.',
      '</details>',
    ].join('\n');

    if (!(await thread.postOnce(MARKER, body, { botOnly: !thread.isDiscussion }))) return;
    core.info(`Posted the notice for ${login} in #${thread.number}`);
    await thread.addLabels(['applekeystore-timeout'], { color: 'D93F0B', description: 'AppleKeyStore sks timeout on the latest release - native Recovery restart / NVRAM reset' });
  },
};
