// Tells people on the latest BridgePatcher who hit the AppleKeyStore
// "sks timeout strike" / "sks request timeout" on a T2 Mac what to do (NVRAM
// first, then a native NVRAM reset, then a clean native shutdown; see #1037).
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

    const found = result.reasons.map(r => `- ${esc(r)}`).join('\n');
    const body = [
      MARKER,
      '> [!IMPORTANT]',
      `> **@${login}, this looks like the T2 AppleKeyStore timeout** (\`sks timeout strike\` 20 times, then a panic or shutdown) on the latest BridgePatcher.`,
      '> Please follow the steps below in this order before you start macOS Tahoe again.',
      '',
      'On the latest release this usually has one of two causes: NVRAM keys that BridgePatcher can\'t rewrite at boot (for example left behind by an older build), ' +
      `or the T2's Secure Enclave hanging after the Mac was turned off uncleanly (forced power-off, freeze, empty battery). See [#1037](${tracking}).`,
      '',
      '**What to do now:**',
      '1. **Save your NVRAM first.** Boot into macOS Recovery (or any macOS that starts), open **Utilities → Terminal**, run `nvram -p` and save the output. ' +
      'Before you post it here, remove anything that looks like an iCloud, Find My or Bluetooth token. This tells us which key caused it, so it can be cleaned up automatically in a future release.',
      '2. **Reset NVRAM natively, not from OpenCore.** Shut down, turn the Mac on and immediately hold <kbd>Option</kbd>-<kbd>Command</kbd>-<kbd>P</kbd>-<kbd>R</kbd> for about 20 seconds. ' +
      'If that doesn\'t work with your keyboard (common on Mac minis and iMacs), hold <kbd>Command</kbd>-<kbd>R</kbd> at power-on to start macOS Recovery without OpenCore, open **Utilities → Terminal** and run `nvram -c`. ' +
      'Don\'t use **Reset NVRAM** in OpenCore\'s boot menu: on T2 Macs it can\'t clear the protected keys.',
      '3. **Start OpenCore again.** After the reset, the Mac may start without OpenCore. Hold <kbd>Option</kbd> at power-on and choose **EFI Boot**, then boot Tahoe.',
      '4. **If the timeout is still there:** hold <kbd>Option</kbd> at power-on and start a macOS your Mac supports natively (for example Sequoia) from **Apple\'s** boot menu, not OpenCore\'s. ' +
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
      'Mit dem neuesten Release hat das meist eine von zwei Ursachen: NVRAM-Schlüssel, die BridgePatcher beim Start nicht überschreiben kann (z. B. Reste einer älteren Version), ' +
      `oder die Secure Enclave des T2 hängt, nachdem der Mac nicht sauber ausgeschaltet wurde (erzwungenes Ausschalten, Einfrieren, leerer Akku). Siehe [#1037](${tracking}).`,
      '',
      '1. **Zuerst den NVRAM sichern:** In die macOS-Wiederherstellung (oder ein startendes macOS) booten, **Dienstprogramme → Terminal** öffnen, `nvram -p` ausführen und die Ausgabe speichern. ' +
      'Vor dem Posten alles entfernen, was nach iCloud-, „Wo ist?“- oder Bluetooth-Token aussieht. So sehen wir, welcher Schlüssel die Ursache war.',
      '2. **NVRAM nativ zurücksetzen, nicht über OpenCore:** Mac ausschalten, einschalten und sofort <kbd>Option</kbd>-<kbd>Befehl</kbd>-<kbd>P</kbd>-<kbd>R</kbd> etwa 20 Sekunden lang halten. ' +
      'Klappt das mit Ihrer Tastatur nicht (häufig bei Mac mini und iMac), beim Einschalten <kbd>Befehl</kbd>-<kbd>R</kbd> halten, um die macOS-Wiederherstellung ohne OpenCore zu starten, dort **Dienstprogramme → Terminal** öffnen und `nvram -c` ausführen. ' +
      '**NVRAM zurücksetzen** im OpenCore-Bootmenü nicht verwenden: Auf T2-Macs kann es die geschützten Schlüssel nicht löschen.',
      '3. **OpenCore wieder starten:** Nach dem Zurücksetzen startet der Mac eventuell ohne OpenCore. Beim Einschalten <kbd>Option</kbd> halten, **EFI Boot** wählen und Tahoe starten.',
      '4. **Falls der Timeout bleibt:** Beim Einschalten <kbd>Option</kbd> halten und im Bootmenü **von Apple** (nicht in OpenCore) ein vom Mac nativ unterstütztes macOS starten (z. B. Sequoia). ' +
      'Am Anmelde- bzw. FileVault-Bildschirm ohne Anmeldung **Ausschalten** wählen. Danach Tahoe wieder über OpenCore starten. Die Schaltfläche **Ausschalten** in OpenCore behebt das nicht.',
      '5. **Bitte Rückmeldung geben**, auch dazu, wie die letzte Tahoe-Sitzung endete: normal ausgeschaltet, oder eingefroren, Panic, erzwungenes Ausschalten oder leerer Akku? Liegt eine `Kernel-*.panic`-Datei in `/Library/Logs/DiagnosticReports/`, bitte anhängen.',
      '</details>',
    ].join('\n');

    if (!(await thread.postOnce(MARKER, body, { botOnly: !thread.isDiscussion }))) return;
    core.info(`Posted the notice for ${login} in #${thread.number}`);
    await thread.addLabels(['applekeystore-timeout'], { color: 'D93F0B', description: 'AppleKeyStore sks timeout on the latest release - NVRAM reset / clean shutdown' });
  },
};
