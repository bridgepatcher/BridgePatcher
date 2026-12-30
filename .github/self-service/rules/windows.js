// Answers "How do I install Windows 10 / 11 on my Mac?" with the steps from
// windows.json. The printer rule uses the same steps for firmware updates that
// only run on Windows.
//
// Windows 11 checks for a supported processor and a TPM 2.0. Macs whose
// processor is on Microsoft's list only lack the TPM, so they get FlexTPM (a
// paid driver) first and skipping the check as the alternative. The others,
// also the iMac Pro and the 2019 Mac Pro, only get the alternative.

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
      yes: 'The processor of your Mac is on Microsoft\'s Windows 11 list. Only the TPM 2.0 is missing, which Windows 11 checks for.',
      no: 'Windows 11 checks for a TPM 2.0 and a processor on Microsoft\'s list. Your Mac has neither, so the check has to be skipped:',
      unknown: 'Windows 11 checks for a TPM 2.0, which Intel Macs don\'t have, and for a processor on Microsoft\'s list. The Mac mini 2018, the MacBook Air and MacBook Pro from 2018 to 2020, and the iMac 2019 and 2020 have such a processor. For these, use the recommended way. For older Macs, the iMac Pro and the Mac Pro, use the alternative.',
    },
    flextpm: '**Recommended: add a TPM 2.0 with FlexTPM**',
    flextpmNote: 'FlexTPM is a paid Windows driver from another company that has nothing to do with BridgePatcher. It works in software and doesn\'t add a real chip. According to its developer, the check for Windows 11 passes with it. It sends your license key and a hardware ID to the developer\'s server to check the license.',
    bypass: '**Alternative: skip the check (free)**',
    after: '**When Windows is installed**',
    note10: 'The normal support for Windows 10 has ended, so it doesn\'t get security updates unless you sign up for Microsoft\'s Extended Security Updates.',
    note11: flex => `Neither Apple nor Microsoft officially supports Windows 11 on these Macs${flex ? ', not even with FlexTPM' : ''}. If you skip the check, Microsoft doesn't guarantee updates.`,
    once: 'If you only need Windows for the printer, you don\'t have to upgrade or buy anything: you can also update the firmware from Windows 10 and then remove Windows again.',
    error: 'If Boot Camp Assistant shows an error, please post a screenshot of it here before you try anything else.',
  },
  de: {
    hi: login => `Hallo @${login}, so installierst du Windows auf einem Intel-Mac. Auf Macs mit Apple-Chip geht das nicht, weil es dort kein Boot Camp gibt.`,
    bootCamp: v => (v === '10' ? '**Windows 10 mit Boot Camp installieren**' : '**1. Windows 10 mit Boot Camp installieren**'),
    upgrade: v => (v === 'upgrade' ? '**Upgrade auf Windows 11**' : '**2. Upgrade auf Windows 11**'),
    why: {
      yes: 'Der Prozessor deines Macs steht auf der Windows-11-Liste von Microsoft. Es fehlt nur das TPM 2.0, das Windows 11 voraussetzt.',
      no: 'Windows 11 prüft, ob es ein TPM 2.0 und einen Prozessor von Microsofts Liste gibt. Dein Mac hat beides nicht, deshalb muss die Prüfung übersprungen werden:',
      unknown: 'Windows 11 prüft, ob es ein TPM 2.0 gibt, das Intel-Macs nicht haben, und ob der Prozessor auf Microsofts Liste steht. Beim Mac mini 2018, beim MacBook Air und MacBook Pro von 2018 bis 2020 und beim iMac 2019 und 2020 ist das so. Nimm dort den empfohlenen Weg. Nimm bei älteren Macs, beim iMac Pro und beim Mac Pro die Alternative.',
    },
    flextpm: '**Empfohlen: TPM 2.0 mit FlexTPM ergänzen**',
    flextpmNote: 'FlexTPM ist ein kostenpflichtiger Windows-Treiber einer anderen Firma, die nichts mit BridgePatcher zu tun hat. Er arbeitet rein in Software und ergänzt keinen echten Chip. Laut Entwickler wird die Prüfung für Windows 11 damit bestanden. Er sendet deinen Lizenzschlüssel und eine Hardware-ID an den Server des Entwicklers, um die Lizenz zu prüfen.',
    bypass: '**Alternative: Prüfung überspringen (kostenlos)**',
    after: '**Wenn Windows installiert ist**',
    note10: 'Der normale Support für Windows 10 ist beendet. Es bekommt also keine Sicherheitsupdates, außer du meldest dich für Microsofts erweiterte Sicherheitsupdates (ESU) an.',
    note11: flex => `Weder Apple noch Microsoft unterstützen Windows 11 auf diesen Macs offiziell${flex ? ', auch nicht mit FlexTPM' : ''}. Wenn du die Prüfung überspringst, garantiert Microsoft keine Updates.`,
    once: 'Falls du Windows nur für den Drucker brauchst, musst du weder upgraden noch etwas kaufen: Du kannst die Firmware auch unter Windows 10 aktualisieren und Windows danach wieder entfernen.',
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
  if (v !== 'upgrade') {
    const steps = windows.boot_camp[lang].map(s => (s === '{space}' ? windows.space[base][lang] : s === '{iso}' ? windows.iso[base][lang] : s));
    lines.push(t.bootCamp(v), '', ...numbered(steps), '');
  }
  if (base === '11') {
    lines.push(t.upgrade(v), '', t.why[processor], '');
    if (flex) lines.push(t.flextpm, '', t.flextpmNote, '', ...numbered(windows.flextpm[lang]), '', t.bypass, '');
    lines.push(...numbered(windows.bypass[lang]), '', windows.restarts[lang], '');
  }
  lines.push(t.after, '', ...(v === 'printer' ? [windows.firmware[lang], ...windows.after[lang]] : windows.after[lang]).map(s => `- ${s}`), '');
  lines.push(base === '10' ? t.note10 : t.note11(flex), ...(v === 'upgrade' ? [] : ['', t.error]));
  return lines;
}

const marker = login => `<!-- install-windows:${login.toLowerCase()} -->`;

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
    const lines = [TEXT[lang].hi(login), '', ...guide(facts.windows, { version: version(question), cpu: cpu(facts.windows, own), lang })];
    state.answered = true;
    if (await thread.postOnce(marker(login), [marker(login), ...lines].join('\n'), { botOnly: true })) core.info('Explained how to install Windows');
  },
  asks, version, cpu, guide, marker,
};
