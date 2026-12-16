// Tells people who installed Safari 27.2 on a T2 Mac with an affected EFI
// (BridgePatcher 4.0.0 pre-beta RC 1 to beta 2, T2TahoeFixup 1.1.7/1.1.8) to
// reset NVRAM and update. The check is .github/scripts/safari_cryptex_panic.py;
// the workflow passes its result in. Maintainers are skipped.

module.exports = {
  name: 'Safari 27.2 Cryptex panic notice',
  events: ['issues.opened', 'issues.edited', 'issue_comment.created', 'discussion.created', 'discussion.edited', 'discussion_comment.created'],
  async run({ thread, facts, lib, core }) {
    const result = facts.safari;
    if (thread.actorIsMaintainer || thread.labelNames().includes('bot-ignore')) return;
    if (!result) { core.info('Check did not run'); return; }
    if (!result.notify) { core.info(`No notice needed (${result.reasons.join('; ') || 'nothing found'})`); return; }

    const { owner, repo } = thread;
    const login = thread.actor.login;
    // One notice per person and thread
    const MARKER = `<!-- safari-cryptex-panic-notice:${login.toLowerCase()} -->`;
    const esc = lib.escapeText;
    const releases = `https://github.com/${owner}/${repo}/releases/latest`;
    const kext = 'https://github.com/cook0001/T2TahoeFixup/releases/tag/v1.1.9';

    const found = result.reasons.map(r => `- ${esc(r)}`).join('\n');
    const body = [
      MARKER,
      '> [!CAUTION]',
      `> **@${login}, it looks like Safari 27.2 was installed on a T2 Mac whose OpenCore EFI comes from a BridgePatcher build that can't handle it.**`,
      '> Please reset NVRAM and update BridgePatcher before you start macOS Tahoe again.',
      '',
      'BridgePatcher 4.0.0 pre-beta RC 1 to 4.0.0 beta 2 (`4.0.0.2000100` to `4.0.0.2002000`) bundle T2TahoeFixup 1.1.7 or 1.1.8. ' +
      'These mishandle the Safari Cryptex that Safari 27.2 (`Safari27.2TahoeAuto.pkg`) stages, and the Mac kernel panics on the next restart ' +
      '(`BORD: 13` / `ignite() returned 80` in the panic log).',
      '',
      '**What to do now:**',
      '1. **Reset NVRAM.** Shut down the Mac, turn it on and immediately press and hold <kbd>Option</kbd>-<kbd>Command</kbd>-<kbd>P</kbd>-<kbd>R</kbd> for about 20 seconds, then let go.',
      `2. **Update BridgePatcher** to the [latest release](${releases}) (\`${result.fixed_in}\`, 4.0.0 beta 3, or newer, which bundles T2TahoeFixup ${result.fixed_t2tahoefixup} or newer), then **build and install OpenCore again**. ` +
      'If Tahoe doesn\'t start anymore, do this from another macOS installation on the Mac or from another Mac.',
      `   - If you can't do that right away: replacing \`EFI/OC/Kexts/T2TahoeFixup.kext\` with [T2TahoeFixup ${result.fixed_t2tahoefixup}](${kext}) (for example from macOS Recovery or another Mac) gets the Mac booting again without erasing anything. Update BridgePatcher afterwards anyway.`,
      '3. Until the new OpenCore is installed, turn off automatic updates in **System Settings → General → Software Update**, so the update isn\'t installed again.',
      '',
      `<details><summary>What was detected</summary>\n\n${found}\n\nIf this is wrong (for example you already use a newer BridgePatcher, or Safari 27.2 isn't installed), you can ignore this comment.\n</details>`,
      '',
      '<details><summary>Deutsch</summary>',
      '',
      `**@${login}, offenbar wurde Safari 27.2 auf einem T2-Mac installiert, dessen OpenCore-EFI aus einer BridgePatcher-Version stammt, die damit nicht umgehen kann.** ` +
      'Bitte setzen Sie den NVRAM zurück und aktualisieren Sie BridgePatcher, bevor Sie macOS Tahoe wieder starten.',
      '',
      'BridgePatcher 4.0.0 pre-beta RC 1 bis 4.0.0 beta 2 (`4.0.0.2000100` bis `4.0.0.2002000`) enthalten T2TahoeFixup 1.1.7 oder 1.1.8. ' +
      'Diese Versionen behandeln das Safari-Cryptex von Safari 27.2 (`Safari27.2TahoeAuto.pkg`) falsch, und der Mac gerät beim nächsten Neustart in eine Kernel Panic ' +
      '(`BORD: 13` / `ignite() returned 80` im Panic-Log).',
      '',
      '1. **NVRAM zurücksetzen:** Mac ausschalten, einschalten und sofort <kbd>Option</kbd>-<kbd>Befehl</kbd>-<kbd>P</kbd>-<kbd>R</kbd> etwa 20 Sekunden lang gedrückt halten, dann loslassen.',
      `2. **BridgePatcher aktualisieren** auf das [neueste Release](${releases}) (\`${result.fixed_in}\`, 4.0.0 beta 3, oder neuer, mit T2TahoeFixup ${result.fixed_t2tahoefixup} oder neuer), dann **OpenCore neu erstellen und installieren**. ` +
      'Startet Tahoe nicht mehr, das von einer anderen macOS-Installation auf dem Mac oder von einem anderen Mac aus erledigen.',
      `   - Falls das nicht sofort geht: \`EFI/OC/Kexts/T2TahoeFixup.kext\` durch [T2TahoeFixup ${result.fixed_t2tahoefixup}](${kext}) ersetzen (z. B. aus der macOS-Wiederherstellung oder von einem anderen Mac), dann startet der Mac wieder, ohne etwas zu löschen. BridgePatcher trotzdem danach aktualisieren.`,
      '3. Bis das neue OpenCore installiert ist, automatische Updates unter **Systemeinstellungen → Allgemein → Softwareupdate** ausschalten, damit das Update nicht erneut installiert wird.',
      '</details>',
    ].join('\n');

    if (!(await thread.postOnce(MARKER, body, { botOnly: !thread.isDiscussion }))) return;
    core.info(`Posted the notice for ${login} in #${thread.number}`);
    await thread.addLabels(['safari-27.2-panic'], { color: 'B60205', description: 'Safari 27.2 installed with T2TahoeFixup 1.1.7/1.1.8 - reset NVRAM and update' });
  },
};
