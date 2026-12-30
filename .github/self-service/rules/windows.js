// Answers "How do I install Windows 10 / 11 on my Mac?" with the steps from
// windows.json. The printer rule uses the same steps for firmware updates that
// only run on Windows.
//
// Windows 10 doesn't get security updates anymore, so it stays offline: Windows 11
// is downloaded in macOS and installed over it from a USB drive. That needs the
// command that skips the check for a TPM 2.0. Macs whose processor is on
// Microsoft's list only lack the TPM, so they're told to add one with FlexTPM (a
// paid driver) afterwards. It needs the internet, so not before the upgrade. The
// others, also the iMac Pro and the 2019 Mac Pro, can't meet the requirements.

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

// Is the processor on Microsoft's Windows 11 list? 'yes', 'no', or 'unknown' when no Mac is named
function cpu(windows, text) {
  const { models, names, not } = windows.supported_cpu;
  if (new RegExp(not, 'i').test(text)) return 'no';
  if (new RegExp(`\\b(?:${models})\\b|${names}`, 'i').test(text)) return 'yes';
  return /\b(?:MacBook(?:Air|Pro)?|Macmini|iMac)\d{1,2},\d\b|\b(?:macbook|imac|mac ?mini)\b[^\n]{0,40}\b20(?:0\d|1\d)\b/i.test(text) ? 'no' : 'unknown';
}

const TEXT = {
  en: {
    hi: login => `Hi @${login}, here's how to install Windows on an Intel Mac. This doesn't work on Macs with Apple silicon, because they don't have Boot Camp.`,
    bootCamp: v => (v === '10' ? '**Install Windows 10 with Boot Camp**' : '**1. Install Windows 10 with Boot Camp**'),
    upgrade: v => (v === 'upgrade' ? '**Upgrade to Windows 11**' : '**2. Upgrade to Windows 11**'),
    why: {
      yes: 'The processor of your Mac is on Microsoft\'s Windows 11 list. Only the TPM 2.0 is missing. The command below skips the check for it, and you can add a TPM afterwards.',
      no: 'Windows 11 checks for a TPM 2.0 and a processor on Microsoft\'s list. Your Mac has neither, so the command below skips the check.',
      unknown: 'Windows 11 checks for a TPM 2.0, which Intel Macs don\'t have, and for a processor on Microsoft\'s list. The Mac mini 2018, the MacBook Air and MacBook Pro from 2018 to 2020, and the iMac 2019 and 2020 have such a processor. The command below skips the check on all Intel Macs.',
    },
    flextpm: '**Recommended: add the missing TPM 2.0 with FlexTPM**',
    flextpmFor: 'This only makes sense on Macs with a processor on Microsoft\'s list (see above), so not on older Macs, the iMac Pro or the Mac Pro.',
    flextpmNote: 'FlexTPM is a paid Windows driver from another company that has nothing to do with BridgePatcher. It works in software and doesn\'t add a real chip. It sends your license key and a hardware ID to the developer\'s server to check the license, so install it only when Windows 11 is running.',
    bypass: 'If you don\'t want to buy FlexTPM, you can leave it out. Windows 11 also runs without a TPM.',
    after: '**When Windows is installed**',
    note10: '**We recommend Windows 11 instead.** Windows 10 has only got security updates through Microsoft\'s Extended Security Updates (ESU) since October 2025, and for home users these end in October 2027. Without them, Windows 10 is a security risk. If you still want it, sign up for ESU under **Settings → Update & Security → Windows Update** right after the installation. That needs the internet, so Windows 10 is unprotected for a short time, which you can avoid with Windows 11. If you want Windows 11, reply "How do I upgrade to Windows 11?".',
    offline: '**Don\'t connect Windows 10 to the internet anymore.** It doesn\'t get security updates without Extended Security Updates, so even a short time online is a risk.',
    soon: '**Do this right after installing Windows 10, and don\'t connect it to the internet before.** Windows 10 doesn\'t get security updates anymore, so even a short time online is a risk.',
    note11: flex => `Neither Apple nor Microsoft officially supports Windows 11 on these Macs${flex ? ', not even with FlexTPM' : ''}. Microsoft doesn't guarantee updates for Macs that don't meet the requirements.`,
    once: 'If you only need Windows for the printer, you don\'t have to buy anything: Windows 11 without FlexTPM is enough. Don\'t stay on Windows 10, because it\'s a security risk without security updates. Remove Windows again when the printer is updated.',
    error: 'If Boot Camp Assistant shows an error, please post a screenshot of it here before you try anything else.',
  },
  de: {
    hi: login => `Hallo @${login}, so installierst du Windows auf einem Intel-Mac. Auf Macs mit Apple-Chip geht das nicht, weil es dort kein Boot Camp gibt.`,
    bootCamp: v => (v === '10' ? '**Windows 10 mit Boot Camp installieren**' : '**1. Windows 10 mit Boot Camp installieren**'),
    upgrade: v => (v === 'upgrade' ? '**Upgrade auf Windows 11**' : '**2. Upgrade auf Windows 11**'),
    why: {
      yes: 'Der Prozessor deines Macs steht auf der Windows-11-Liste von Microsoft. Es fehlt nur das TPM 2.0. Der Befehl unten überspringt die Prüfung dafür, und du kannst danach ein TPM ergänzen.',
      no: 'Windows 11 prüft, ob es ein TPM 2.0 und einen Prozessor von Microsofts Liste gibt. Dein Mac hat beides nicht, deshalb überspringt der Befehl unten die Prüfung.',
      unknown: 'Windows 11 prüft, ob es ein TPM 2.0 gibt, das Intel-Macs nicht haben, und ob der Prozessor auf Microsofts Liste steht. Beim Mac mini 2018, beim MacBook Air und MacBook Pro von 2018 bis 2020 und beim iMac 2019 und 2020 steht er darauf. Der Befehl unten überspringt die Prüfung auf allen Intel-Macs.',
    },
    flextpm: '**Empfohlen: das fehlende TPM 2.0 mit FlexTPM ergänzen**',
    flextpmFor: 'Das ist nur bei Macs sinnvoll, deren Prozessor auf Microsofts Liste steht (siehe oben), also nicht bei älteren Macs, beim iMac Pro oder beim Mac Pro.',
    flextpmNote: 'FlexTPM ist ein kostenpflichtiger Windows-Treiber einer anderen Firma, die nichts mit BridgePatcher zu tun hat. Er arbeitet rein in Software und ergänzt keinen echten Chip. Er sendet deinen Lizenzschlüssel und eine Hardware-ID an den Server des Entwicklers, um die Lizenz zu prüfen. Installiere ihn deshalb erst, wenn Windows 11 läuft.',
    bypass: 'Falls du FlexTPM nicht kaufen willst, kannst du es weglassen. Windows 11 läuft auch ohne TPM.',
    after: '**Wenn Windows installiert ist**',
    note10: '**Wir empfehlen stattdessen Windows 11.** Windows 10 bekommt seit Oktober 2025 nur noch über Microsofts erweiterte Sicherheitsupdates (ESU) Sicherheitsupdates, und für Privatnutzer enden sie im Oktober 2027. Ohne sie ist Windows 10 ein Sicherheitsrisiko. Falls du es trotzdem willst, melde dich direkt nach der Installation unter **Einstellungen → Update und Sicherheit → Windows Update** für ESU an. Das geht nur mit Internet, Windows 10 ist also kurze Zeit ungeschützt. Mit Windows 11 vermeidest du das. Falls du Windows 11 willst, antworte „Wie kann ich auf Windows 11 upgraden?“.',
    offline: '**Verbinde Windows 10 nicht mehr mit dem Internet.** Ohne erweiterte Sicherheitsupdates bekommt es keine Sicherheitsupdates, deshalb ist auch eine kurze Zeit online ein Risiko.',
    soon: '**Mach das direkt nach der Installation von Windows 10 und verbinde es vorher nicht mit dem Internet.** Windows 10 bekommt keine Sicherheitsupdates mehr, deshalb ist auch eine kurze Zeit online ein Risiko.',
    note11: flex => `Weder Apple noch Microsoft unterstützen Windows 11 auf diesen Macs offiziell${flex ? ', auch nicht mit FlexTPM' : ''}. Für Macs, die die Voraussetzungen nicht erfüllen, garantiert Microsoft keine Updates.`,
    once: 'Falls du Windows nur für den Drucker brauchst, musst du nichts kaufen: Windows 11 ohne FlexTPM reicht. Bleib nicht bei Windows 10, denn ohne Sicherheitsupdates ist es ein Sicherheitsrisiko. Entferne Windows wieder, sobald der Drucker aktualisiert ist.',
    error: 'Falls der Boot Camp-Assistent einen Fehler zeigt, poste hier bitte einen Screenshot davon, bevor du etwas anderes versuchst.',
  },
};

const numbered = steps => steps.map((s, i) => `${i + 1}. ${s}`);

// The steps without greeting. version: '10', '11', 'upgrade' or 'printer' (Windows 11 for a firmware update)
function guide(windows, { version: v, cpu: processor, lang }) {
  const t = TEXT[lang];
  const base = v === '10' ? '10' : '11';
  const flex = processor !== 'no';
  const lines = [];
  if (v === 'printer') lines.push(t.once, '');
  if (v === '10') lines.push(t.note10, '');
  if (v !== 'upgrade') {
    const steps = windows.boot_camp[lang].map(s => (s === '{space}' ? windows.space[base][lang] : s === '{iso}' ? windows.iso[base][lang] : s === '{usb}' ? (base === '11' ? windows.usb[lang] : null) : s)).filter(Boolean);
    lines.push(t.bootCamp(v), '', ...numbered(steps), '');
  }
  if (base === '11') {
    lines.push(t.upgrade(v), '', ...(v === 'upgrade' ? [t.offline, ''] : [t.soon, '']), t.why[processor], '');
    // Upgrading an existing Windows 10: the ISO still has to come from macOS
    lines.push(...numbered([...(v === 'upgrade' ? [windows.usb[lang]] : []), ...windows.upgrade[lang]]), '');
    if (flex) lines.push(t.flextpm, '', ...(processor === 'unknown' ? [t.flextpmFor, ''] : []), t.flextpmNote, '', ...numbered(windows.flextpm[lang]), '', t.bypass, '');
  }
  lines.push(t.after, '', ...(v === 'printer' ? [windows.firmware[lang], ...windows.after[lang]] : windows.after[lang]).map(s => `- ${s}`), '');
  if (base === '11') lines.push(t.note11(flex), '');
  if (v !== 'upgrade') lines.push(t.error);
  return lines;
}

// Someone who got the steps for Windows 10 can still ask for the upgrade
const marker = (login, v = '11') => `<!-- install-windows:${login.toLowerCase()}${v === '10' || v === 'upgrade' ? `:${v}` : ''} -->`;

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
    const v = version(question);
    const lines = [TEXT[lang].hi(login), '', ...guide(facts.windows, { version: v, cpu: cpu(facts.windows, own), lang })];
    state.answered = true;
    if (await thread.postOnce(marker(login, v), [marker(login, v), ...lines].join('\n'), { botOnly: true })) core.info('Explained how to install Windows');
  },
  asks, version, cpu, guide, marker,
};
