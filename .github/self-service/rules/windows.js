// Answers "How do I install Windows 10 / 11 on my Mac?" with the steps from
// windows.json. The printer rule uses the same steps for firmware updates that
// only run on Windows.
//
// Windows 10 is only a step to Windows 11, because it doesn't get security updates
// anymore. Going online briefly at home to upgrade is fine; how to do it offline is
// there for public networks. Macs whose processor is on Microsoft's list only lack
// the TPM 2.0, so they get FlexTPM (a paid driver) first and skipping the check as
// the alternative. The others, also the iMac Pro and the 2019 Mac Pro, only get the
// alternative.
//
// Windows 10 itself is only explained for Macs without SSE4.2 (Core 2 and older),
// because Windows 11 doesn't start there. Boot Camp doesn't support Windows 10 on
// them, nor on other Macs from before 2012, so these get the steps with a DVD.

// "install Windows 11", but not "install Windows drivers / updates"
const INSTALL_EN = String.raw`install\w*\s+(?:(?:a|the|native|microsoft|real|both|either)\s+){0,3}windows(?!\s*(?:7|8|xp|vista|server)\b)(?!(?:\s*1[01])?\s*(?:drivers?|updates?|apps?|software|support|fonts?|tools?)\b)`;
const NOT_PROBLEM = String.raw`(?:(?!n['’]t\b|\bnot\b|\bfail|\bfix\b|\berror)[^\n.?!]){0,45}`;
const QUESTION_RE = new RegExp([
  String.raw`\b(?:how|can i|could i|is it possible|is there a way|steps?|guide|instructions?|tutorial)\b${NOT_PROBLEM}\b${INSTALL_EN}`,
  String.raw`\bhow\b${NOT_PROBLEM}\b(?:upgrade|update)\w*\b[^\n.?!]{0,25}\bwindows 11\b`,
  String.raw`\bhow\b${NOT_PROBLEM}\b(?:use|set ?up|run)\s+(?:boot ?camp|windows)\b`,
  String.raw`\bwie\s+installier\w*\s+(?:ich|man|wir)\s+(?:\w+\s+){0,2}windows(?!-?\s*(?:treiber|updates?))`,
  String.raw`\b(?:wie|kann|könnte|möglich|anleitung)\b(?:(?!\bnicht\b|\bfehler)[^\n.?!]){0,45}\bwindows(?!-?\s*(?:treiber|updates?|7|8))\b(?:(?!\bnicht\b)[^\n.?!]){0,40}(?:installier|aktualisier|upgrade)`,
].join('|'), 'i');

const asks = text => QUESTION_RE.test(text);

// '10', '11' (also when they don't say which), or 'upgrade' from 10 to 11
function version(text) {
  if (/\b(?:upgrad|updat|aktualisier)\w*/i.test(text) && /windows 11|\b11\b/i.test(text)) return 'upgrade';
  return /windows 10\b/i.test(text) && !/\b11\b/.test(text) ? '10' : '11';
}

const MODEL_ID = /\b(?:MacBook(?:Air|Pro)?|Macmini|iMac(?:Pro)?|MacPro|Xserve)\d{1,2},\d\b/gi;

// What the named Mac can run: 'core2' (no SSE4.2, so no Windows 11), 'pre2012' (Windows 11,
// but not with Boot Camp), 'yes' (processor on Microsoft's Windows 11 list), 'no' (not on
// it), or 'unknown' when no Mac is named. A model identifier counts more than a name.
function cpu(windows, text) {
  const { supported_cpu: supported, no_sse42: core2, no_boot_camp: pre2012 } = windows;
  const ids = text.match(MODEL_ID) || [];
  const is = group => (ids.length
    ? ids.some(id => new RegExp(`^(?:${group.models})$`, 'i').test(id))
    : new RegExp(group.names, 'i').test(text));
  if (is(core2)) return 'core2';
  if (is(pre2012)) return 'pre2012';
  if (new RegExp(supported.not, 'i').test(text)) return 'no';
  if (is(supported)) return 'yes';
  return ids.length || /\b(?:macbook|imac|mac ?mini)\b[^\n]{0,40}\b20(?:0\d|1\d)\b/i.test(text) ? 'no' : 'unknown';
}

// The last Windows version that Apple supported on the named Mac from before 2012: '8.1',
// '7-64' or '7-32', 'none', '7' when only a name shows that it can't be 8.1, or 'unknown'.
// No Mac without SSE4.2 is on Apple's list for Windows 8.1.
function appleWindows(windows, text) {
  const groups = Object.entries(windows.apple_windows);
  const ids = text.match(MODEL_ID) || [];
  const found = groups.find(([, group]) => (ids.length
    ? ids.some(id => new RegExp(`^(?:${group.models})$`, 'i').test(id))
    : group.names && cpu(windows, text) === 'pre2012' && new RegExp(group.names, 'i').test(text)));
  if (found) return found[0];
  return cpu(windows, text) === 'core2' ? '7' : 'unknown';
}

const TEXT = {
  en: {
    hi: login => `Hi @${login}, here's how to install Windows on an Intel Mac. This doesn't work on Macs with Apple silicon, because Windows for Intel processors doesn't run there.`,
    hiCore2: login => `Hi @${login}, here's what works for Windows on your Mac.`,
    bootCamp: '**1. Install Windows 10 with Boot Camp**',
    dvd: '**1. Install Windows 10 from a DVD**',
    dvdNote: 'Boot Camp only supports Windows 10 on Macs from 2012 and newer (Mac Pro: 2013), so yours needs a DVD. Apple doesn\'t support this, but many people have done it, and [this guide](https://github.com/nikey22/imac-win10-legacy-install) shows every step with pictures on an iMac from 2009 to 2011. We haven\'t tested it on Macs with BridgePatcher ourselves.',
    olderFirst: '**If that doesn\'t work: install an older Windows first**',
    olderFirstNote: 'Only try this if the steps above fail. It takes longer, but owners of Macs from 2010 and 2011 have reported that it worked. We haven\'t tested it ourselves.',
    olderFirstNone: 'If that doesn\'t work, installing an older Windows first isn\'t an option for you, because [Apple doesn\'t support Windows 7 or 8.1 on your Mac](https://support.apple.com/100503).',
    not10: '**We recommend Windows 11 instead of Windows 10.** Your Mac can run it, and Windows 10 doesn\'t get normal security updates anymore. These steps start with Windows 10 only to upgrade it.',
    maybeCore2: '**Exception:** Macs with a Core 2 Duo or an older processor (most Macs up to 2009, and some from 2010) can\'t run Windows 11. If you have one, ask "How do I install Windows 10?" again and add your Mac model.',
    core2: 'Your Mac can\'t run Windows 11. Since version 24H2, Windows 11 needs a processor with **SSE4.2**, and yours doesn\'t have it. This can\'t be skipped with a setting or command, so Windows 10 is the newest version for your Mac.',
    core2Install: '**Install Windows 10 from a DVD**',
    core2Updates: '**Keep getting security updates**',
    core2Risk: 'Without one of these, Windows 10 doesn\'t get security updates and is a security risk. Then don\'t use it on the internet.',
    core2Once: 'If you only need Windows for the printer, try to borrow a PC, because installing Windows on your Mac is a lot of work.',
    upgrade: v => (v === 'upgrade' ? '**Upgrade to Windows 11**' : '**2. Upgrade to Windows 11**'),
    why: {
      yes: 'The processor of your Mac is on Microsoft\'s Windows 11 list. Only the TPM 2.0 is missing, which Windows 11 checks for.',
      no: 'Windows 11 checks for a TPM 2.0 and a processor on Microsoft\'s list. Your Mac has neither, so the check has to be skipped:',
      unknown: 'Windows 11 checks for a TPM 2.0, which Intel Macs don\'t have, and for a processor on Microsoft\'s list. The Mac mini 2018, the MacBook Air and MacBook Pro from 2018 to 2020, and the iMac 2019 and 2020 have such a processor.',
    },
    flextpm: '**Recommended: with FlexTPM**',
    flextpmFor: 'This only makes sense on Macs with a processor on Microsoft\'s list (see above), so not on older Macs, the iMac Pro or the Mac Pro.',
    flextpmNote: '**What is FlexTPM?** Windows 11 expects a **TPM 2.0**, a security chip that PCs use to store keys, for example for signing in with a PIN and for encrypting the drive. Intel Macs don\'t have one that Windows can use, not even with a T2 chip.\n\nFlexTPM is a Windows driver that does the job of this chip in software. After you install it, Windows shows a TPM 2.0 like on a normal PC. According to its developer, the check for Windows 11 then passes, and Windows Hello (signing in with a PIN) works. BridgePatcher\'s maintainer uses it with Windows 11 on two T2 Macs, a Mac mini 2018 and a 13-inch MacBook Pro 2020 (four Thunderbolt 3 ports), and gets all security updates and new Windows versions there without problems.\n\nIt doesn\'t change your Mac, macOS or OpenCore, and it doesn\'t make a processor supported that isn\'t on Microsoft\'s list. Because it\'s only software, it doesn\'t protect your keys as well as a real chip. The difference to the free way below: that one only skips the check, so Windows still has no TPM and stops getting updates over time.\n\nIt\'s a paid product from another company that has nothing to do with BridgePatcher. It sends your license key and a hardware ID to the developer\'s server to check the license.',
    bypass: '**Not recommended: skip the check without FlexTPM (free)**',
    bypassFlex: 'We advise against this on Macs whose processor is on Microsoft\'s list, such as most of the ones with a T2 chip, unless you only need Windows for a short time.',
    bypassUpdates: '**If you skip the check, Windows stops getting updates over time.** Windows Update usually doesn\'t offer the new Windows 11 version that comes out every year. Security updates for Home and Pro end about two years after a version came out, and Microsoft [doesn\'t guarantee any updates](https://support.microsoft.com/windows/0b2dc4a2-5933-4ad4-9c09-ef0a331518f1) without the requirements. To keep getting them, you have to install each new version yourself with these steps, and Microsoft can block that at any time.',
    after: '**When Windows is installed**',
    offline: '**Even safer, or if you only have public Wi-Fi: upgrade without internet**',
    soon: '**Don\'t stay on Windows 10**, because it doesn\'t get normal security updates anymore. Going online with it for the upgrade is fine if you use your home network, only open the pages linked here, and upgrade right away. Don\'t use it for browsing, email or passwords.',
    note11: flex => `Neither Apple nor Microsoft officially supports Windows 11 on these Macs${flex ? ', not even with FlexTPM' : ''}. Microsoft doesn't guarantee updates for Macs that don't meet the requirements.`,
    once: 'If you only need Windows for the printer, you don\'t have to buy anything: Windows 11 without FlexTPM is enough. Don\'t stay on Windows 10, because it\'s a security risk without security updates. Remove Windows again when the printer is updated.',
    error: 'If Boot Camp Assistant shows an error, please post a screenshot of it here before you try anything else.',
  },
  de: {
    hi: login => `Hallo @${login}, so installierst du Windows auf einem Intel-Mac. Auf Macs mit Apple-Chip geht das nicht, weil Windows für Intel-Prozessoren dort nicht läuft.`,
    hiCore2: login => `Hallo @${login}, das geht mit Windows auf deinem Mac.`,
    bootCamp: '**1. Windows 10 mit Boot Camp installieren**',
    dvd: '**1. Windows 10 von einer DVD installieren**',
    dvdNote: 'Boot Camp unterstützt Windows 10 nur auf Macs ab 2012 (Mac Pro: ab 2013), deshalb braucht deiner eine DVD. Apple unterstützt das nicht, aber viele haben es schon gemacht, und [diese Anleitung](https://github.com/nikey22/imac-win10-legacy-install) (auf Englisch) zeigt jeden Schritt mit Bildern an einem iMac von 2009 bis 2011. Wir selbst haben es auf Macs mit BridgePatcher nicht getestet.',
    olderFirst: '**Falls das nicht klappt: zuerst ein älteres Windows installieren**',
    olderFirstNote: 'Versuch das nur, wenn die Schritte oben nicht funktionieren. Es dauert länger, aber Besitzer von Macs aus 2010 und 2011 haben berichtet, dass es geklappt hat. Wir selbst haben es nicht getestet.',
    olderFirstNone: 'Falls das nicht klappt, kannst du nicht erst ein älteres Windows installieren, denn [Apple unterstützt Windows 7 und 8.1 auf deinem Mac nicht](https://support.apple.com/100503).',
    not10: '**Wir empfehlen Windows 11 statt Windows 10.** Dein Mac kann es ausführen, und Windows 10 bekommt keine normalen Sicherheitsupdates mehr. Diese Schritte beginnen nur mit Windows 10, um es dann zu upgraden.',
    maybeCore2: '**Ausnahme:** Macs mit einem Core 2 Duo oder einem älteren Prozessor (die meisten Macs bis 2009 und einige von 2010) können Windows 11 nicht ausführen. Falls du so einen hast, frage noch einmal „Wie installiere ich Windows 10?“ und nenne dein Mac-Modell.',
    core2: 'Dein Mac kann Windows 11 nicht ausführen. Seit Version 24H2 braucht Windows 11 einen Prozessor mit **SSE4.2**, und deiner hat das nicht. Das lässt sich nicht mit einer Einstellung oder einem Befehl überspringen, also ist Windows 10 die neueste Version für deinen Mac.',
    core2Install: '**Windows 10 von einer DVD installieren**',
    core2Updates: '**Weiter Sicherheitsupdates bekommen**',
    core2Risk: 'Ohne eines davon bekommt Windows 10 keine Sicherheitsupdates und ist ein Sicherheitsrisiko. Nutze es dann nicht im Internet.',
    core2Once: 'Falls du Windows nur für den Drucker brauchst, leih dir möglichst einen PC, denn die Installation auf deinem Mac ist viel Arbeit.',
    upgrade: v => (v === 'upgrade' ? '**Upgrade auf Windows 11**' : '**2. Upgrade auf Windows 11**'),
    why: {
      yes: 'Der Prozessor deines Macs steht auf der Windows-11-Liste von Microsoft. Es fehlt nur das TPM 2.0, das Windows 11 voraussetzt.',
      no: 'Windows 11 prüft, ob es ein TPM 2.0 und einen Prozessor von Microsofts Liste gibt. Dein Mac hat beides nicht, deshalb muss die Prüfung übersprungen werden:',
      unknown: 'Windows 11 prüft, ob es ein TPM 2.0 gibt, das Intel-Macs nicht haben, und ob der Prozessor auf Microsofts Liste steht. Beim Mac mini 2018, beim MacBook Air und MacBook Pro von 2018 bis 2020 und beim iMac 2019 und 2020 steht er darauf.',
    },
    flextpm: '**Empfohlen: mit FlexTPM**',
    flextpmFor: 'Das ist nur bei Macs sinnvoll, deren Prozessor auf Microsofts Liste steht (siehe oben), also nicht bei älteren Macs, beim iMac Pro oder beim Mac Pro.',
    flextpmNote: '**Was ist FlexTPM?** Windows 11 erwartet ein **TPM 2.0**. Das ist ein Sicherheitschip, in dem PCs Schlüssel speichern, zum Beispiel für die Anmeldung mit einer PIN und für die Verschlüsselung der Festplatte. Intel-Macs haben keinen, den Windows nutzen kann, auch nicht mit T2-Chip.\n\nFlexTPM ist ein Windows-Treiber, der die Aufgabe dieses Chips in Software übernimmt. Nach der Installation zeigt Windows ein TPM 2.0 an wie auf einem normalen PC. Laut Entwickler wird die Prüfung für Windows 11 damit bestanden, und Windows Hello (die Anmeldung mit einer PIN) funktioniert. Der Maintainer von BridgePatcher nutzt es mit Windows 11 auf zwei T2-Macs, einem Mac mini 2018 und einem MacBook Pro 13" 2020 (vier Thunderbolt-3-Anschlüsse), und bekommt dort alle Sicherheitsupdates und neuen Windows-Versionen ohne Probleme.\n\nEs ändert nichts an deinem Mac, an macOS oder an OpenCore, und ein Prozessor, der nicht auf Microsofts Liste steht, wird dadurch nicht unterstützt. Weil es nur Software ist, schützt es deine Schlüssel nicht so gut wie ein echter Chip. Der Unterschied zum kostenlosen Weg unten: Dort wird nur die Prüfung übersprungen. Windows hat danach immer noch kein TPM und bekommt mit der Zeit keine Updates mehr.\n\nEs ist ein kostenpflichtiges Produkt einer anderen Firma, die nichts mit BridgePatcher zu tun hat. Es sendet deinen Lizenzschlüssel und eine Hardware-ID an den Server des Entwicklers, um die Lizenz zu prüfen.',
    bypass: '**Nicht empfohlen: Prüfung ohne FlexTPM überspringen (kostenlos)**',
    bypassFlex: 'Wir raten davon bei Macs ab, deren Prozessor auf Microsofts Liste steht, zum Beispiel bei den meisten mit T2-Chip, außer du brauchst Windows nur für kurze Zeit.',
    bypassUpdates: '**Wenn du die Prüfung überspringst, bekommt Windows mit der Zeit keine Updates mehr.** Windows Update bietet die neue Windows-11-Version, die jedes Jahr erscheint, meistens nicht an. Sicherheitsupdates für Home und Pro enden etwa zwei Jahre nach dem Erscheinen einer Version, und Microsoft [garantiert keine Updates](https://support.microsoft.com/windows/0b2dc4a2-5933-4ad4-9c09-ef0a331518f1), wenn die Voraussetzungen fehlen. Um weiter welche zu bekommen, musst du jede neue Version mit diesen Schritten selbst installieren, und Microsoft kann das jederzeit blockieren.',
    after: '**Wenn Windows installiert ist**',
    offline: '**Noch sicherer, oder falls du nur öffentliches WLAN hast: Upgrade ohne Internet**',
    soon: '**Bleib nicht bei Windows 10**, denn es bekommt keine normalen Sicherheitsupdates mehr. Für das Upgrade damit online zu gehen, ist in Ordnung, wenn du dein Heimnetzwerk benutzt, nur die hier verlinkten Seiten öffnest und sofort upgradest. Nutze es nicht zum Surfen, für E-Mails oder Passwörter.',
    note11: flex => `Weder Apple noch Microsoft unterstützen Windows 11 auf diesen Macs offiziell${flex ? ', auch nicht mit FlexTPM' : ''}. Für Macs, die die Voraussetzungen nicht erfüllen, garantiert Microsoft keine Updates.`,
    once: 'Falls du Windows nur für den Drucker brauchst, musst du nichts kaufen: Windows 11 ohne FlexTPM reicht. Bleib nicht bei Windows 10, denn ohne Sicherheitsupdates ist es ein Sicherheitsrisiko. Entferne Windows wieder, sobald der Drucker aktualisiert ist.',
    error: 'Falls der Boot Camp-Assistent einen Fehler zeigt, poste hier bitte einen Screenshot davon, bevor du etwas anderes versuchst.',
  },
};

const numbered = steps => steps.map((s, i) => `${i + 1}. ${s}`);

// Windows 10 on Macs from before 2012: from a DVD, or else as an upgrade from Windows 7 or 8.1
function dvdSteps(windows, lang, apple = 'unknown') {
  const t = TEXT[lang];
  const lines = [t.dvdNote, '', ...numbered(windows.dvd[lang]), ''];
  if (apple === 'none') return [...lines, t.olderFirstNone, ''];
  const parts = windows.older_first_versions[lang][apple];
  const steps = windows.older_first[lang].map(step => step.replace(/\{(\w+)\}/g, (_, key) => parts[key]));
  return [...lines, t.olderFirst, '', t.olderFirstNote, '', ...numbered(steps), ''];
}

// Windows 10 for Macs without SSE4.2: how to install it, and how it keeps getting updates
function guideCore2(windows, { version: v, apple, lang }) {
  const t = TEXT[lang];
  return [
    ...(v === 'printer' ? [t.core2Once, ''] : []),
    t.core2, '',
    ...(v === 'upgrade' ? [] : [t.core2Install, '', ...dvdSteps(windows, lang, apple)]),
    t.core2Updates, '', ...windows.windows10_updates[lang].map(s => `- ${s}`), '', t.core2Risk,
    ...(v === 'printer' ? ['', windows.firmware[lang]] : []),
  ];
}

// The steps without greeting. version: '10', '11', 'upgrade' or 'printer' (Windows 11 for a
// firmware update). '10' gets Windows 11 too, unless the Mac can't run it.
function guide(windows, { version: v, cpu: processor, apple, lang }) {
  if (processor === 'core2') return guideCore2(windows, { version: v, apple, lang });
  const t = TEXT[lang];
  const dvd = processor === 'pre2012';
  const flex = processor === 'yes' || processor === 'unknown';
  const lines = [];
  if (v === 'printer') lines.push(t.once, '');
  if (v === '10') lines.push(t.not10, '');
  if (processor === 'unknown') lines.push(t.maybeCore2, '');
  if (v !== 'upgrade') {
    lines.push(...(dvd ? [t.dvd, '', ...dvdSteps(windows, lang, apple)] : [t.bootCamp, '', ...numbered(windows.boot_camp[lang]), '']));
  }
  lines.push(t.upgrade(v), '', t.soon, '', t.why[dvd ? 'no' : processor], '');
  if (flex) lines.push(t.flextpm, '', ...(processor === 'unknown' ? [t.flextpmFor, ''] : []), t.flextpmNote, '', ...numbered(windows.flextpm[lang]), '', t.bypass, '', t.bypassFlex, '');
  lines.push(t.bypassUpdates, '');
  lines.push(...numbered(windows.skip_check[lang]), '', ...windows.finish[lang].flatMap(p => [p, '']));
  lines.push(t.offline, '', ...numbered(windows.offline[lang].slice(0, flex ? undefined : -1)), '');
  const after = windows.after[lang].slice(0, dvd ? 1 : undefined);   // the rest is about Boot Camp Assistant
  lines.push(t.after, '', ...(v === 'printer' ? [windows.firmware[lang], ...after] : after).map(s => `- ${s}`), '');
  lines.push(t.note11(flex));
  if (v !== 'upgrade' && !dvd) lines.push('', t.error);
  return lines;
}

// Someone who got the general steps can still ask about the upgrade or an old Mac
const marker = (login, { version: v, cpu: processor } = {}) => {
  const kind = processor === 'core2' ? ':core2' : v === 'upgrade' ? ':upgrade' : '';
  return `<!-- install-windows:${login.toLowerCase()}${kind} -->`;
};

module.exports = {
  name: 'How to install Windows',
  events: [
    'issues.opened', 'issues.edited', 'issue_comment.created', 'issue_comment.edited',
    'discussion.created', 'discussion.edited', 'discussion_comment.created',
  ],
  async run({ thread, facts, lib, core, state }) {
    if (!facts.windows) throw new Error('windows.json is missing or not valid JSON');
    if (thread.maintainerComment || (thread.actor && thread.actor.type === 'Bot') || thread.labelNames().includes('bot-ignore')) return;
    const post = `${thread.title}\n${thread.body}`;
    const text = lib.ownWords(thread.comment ? thread.comment.body : post);
    if (!asks(text)) { core.info('No question about installing Windows'); return; }
    if (lib.HACKINTOSH_RE.test(post) || lib.HACKINTOSH_RE.test(text)) { core.info('Skipped: Hackintosh, Boot Camp is only for Macs'); return; }

    const login = thread.actor.login;
    const lang = lib.language(text);
    // The Mac named in the post is only theirs if it's their post
    const own = thread.commentByAuthor ? `${text}\n${post}` : text;
    const question = text.split('\n').filter(asks).join('\n') || text;
    const options = { version: version(question), cpu: cpu(facts.windows, own), apple: appleWindows(facts.windows, own), lang };
    const lines = [options.cpu === 'core2' ? TEXT[lang].hiCore2(login) : TEXT[lang].hi(login), '', ...guide(facts.windows, options)];
    state.answered = true;
    if (await thread.postOnce(marker(login, options), [marker(login, options), ...lines].join('\n'), { botOnly: true })) core.info('Explained how to install Windows');
  },
  asks, version, cpu, appleWindows, guide, marker,
};
