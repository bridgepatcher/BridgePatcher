// Answers "can I install macOS <version> on my unsupported Mac with BridgePatcher?" for Sierra
// and newer. Which Macs Apple and BridgePatcher support comes from the patcher's own datasets
// (facts.index.macs, built by .github/scripts/self_service_index.py). What BridgePatcher
// supports is what the README says: Monterey to Tahoe, and only Tahoe on T2 Macs that Apple dropped.

const os = (key, name, re, number) => ({ key, name, re, number });
// Oldest first. The number only counts after "macOS" or "OS X", and not for updates (26.3).
const VERSIONS = [
  os('sierra', 'Sierra', '(?<!high )(?<!high-)\\bsierra\\b', '10.12'),
  os('high_sierra', 'High Sierra', '\\bhigh[ -]?sierra\\b', '10.13'),
  os('mojave', 'Mojave', '\\bmojave\\b', '10.14'),
  os('catalina', 'Catalina', '\\bcatalina\\b', '10.15'),
  os('big_sur', 'Big Sur', '\\bbig[ -]?sur\\b', '11'),
  os('monterey', 'Monterey', '\\bmonterr?ey\\b', '12'),
  os('ventura', 'Ventura', '\\bventura\\b', '13'),
  os('sonoma', 'Sonoma', '\\bsonoma\\b', '14'),
  os('sequoia', 'Sequoia', '\\bseq[uo]{2,3}ia\\b', '15'),
  os('tahoe', 'Tahoe', '\\btahoe\\b', '26'),
  os('golden_gate', '27 (Golden Gate)', '\\bgolden[ -]?gate\\b', '27'),
];
const source = ({ re, number }) => `(?:${re}|\\b(?:mac ?os|os x)(?: x)? ${number.replace('.', '\\.')}(?!${number.includes('.') ? '' : '[\\d.]*'}\\d))`;
const ANY = VERSIONS.map(source).join('|');
const order = key => VERSIONS.findIndex(v => v.key === key);

// The oldest macOS that newer Macs can run: nothing older than what they came with. All others
// in the datasets came with Sierra or something older.
const FIRST = [
  [/^(?:iMacPro1,1|MacBookPro15,[12])$/, 'high_sierra'],
  [/^(?:MacBookPro15,[34]|MacBookAir8,\d|Macmini8,1|iMac19,\d)$/, 'mojave'],
  [/^(?:MacBookPro16,\d|MacBookAir9,1|iMac20,\d|MacPro7,1)$/, 'catalina'],
];

// ---- The question -----------------------------------------------------------

// Up to four words between the verb and the version, but no other thing that's installed "on" it
const GAP = '(?:\\s+(?!(?:on|in|under|with|for|from|auf|unter|mit|von|für)\\b)[\\w\'()./,-]+){0,4}?\\s+';
const ABOUT_RE = new RegExp([
  `\\b(?:install|run|get|put|have|use|support|supports|boot(?: into)?|(?:upgrade|update|go|switch|move)(?: [\\w(),\'-]+){0,8}? to)${GAP}(?:${ANY})`,
  `(?<!\\b(?:on|in|under|from|with|for) )(?<!\\b(?:on|in|under|from|with|for) macos )(?:${ANY})[^.?!]*?\\b(?:work|works|run|runs|supported|possible|compatible|be installed|installable)\\b`,
  `\\b(?:unterstützt|läuft|funktioniert|geht)${GAP}(?:${ANY})`,
  `(?<!\\b(?:auf|unter|in|von|mit) )(?:${ANY})[^.?!]*?\\b(?:installieren|installierbar|nutzen|verwenden|laufen|läuft|unterstützt|möglich|kompatibel|zum laufen)\\b`,
  `\\bauf (?:macos )?(?:${ANY})[^.?!]*?\\b(?:updaten|upgraden|aktualisieren|wechseln)\\b`,
].join('|'), 'iu');
// "How do I install ...?" is only answered here for versions that need another tool
const YES_NO_RE = /^\W*(?:(?:hi|hello|hey|hallo|so|and|also|und|btw|please)\W+)*(?:can(?!['’]?t|not)|could|is|are|does|do|will|would|may|which|what|am i|has anyone|kann|könnte|ist|geht|läuft|unterstützt|funktioniert|wird|welche[srn]?|darf|lässt)\b|\b(?:can (?:i|we|you|it)|is it possible|possible to|kann ich|kann man|ist es möglich)\b/i;
const HOW_RE = /\bhow (?:do|can|could|to|would)\b|\b(?:wie (?:kann|installiere|bekomme|geht))\b/i;
const NOT_RE = /\b(?:when|wann|why|warum|downgrad\w*|go back|zurück|error|fehler|fail\w*|crash\w*|panic\w*|stuck|hängt|freez\w*|bug|safe(?:ly)?|sicher)\b/i;
const WHICH_RE = /\b(?:which|what) (?:mac ?os|os|operating system)s?(?: versions?| releases?)?\b[^.?!]*\b(?:support\w*|install|run|work\w*|use)\b|\b(?:welche|welches) (?:mac ?os)(?:[ -]?version(?:en)?)?\b[^.?!]*\b(?:unterstütz\w*|installier\w*|läuft|laufen|nutzen)\b/i;

const sentences = text => text.split(/\n|(?<=[?!])\s+|(?<=[a-z)]\.)\s+/i).map(s => s.trim()).filter(Boolean);

// The versions someone asks about, oldest first; [] for "which versions ...?"; null: no question
function asked(text) {
  const keys = new Set();
  let which = false;
  for (const sentence of sentences(text)) {
    // "from High Sierra to Monterey" only asks about Monterey
    const s = sentence.replace(new RegExp(`\\b(?:from|von) (?:mac ?os )?(?:${ANY})`, 'giu'), '').replace(/ {2,}/g, ' ');
    if (NOT_RE.test(s)) continue;
    const found = VERSIONS.filter(v => new RegExp(source(v), 'iu').test(s)).map(v => v.key);
    if (!found.length) { which ||= WHICH_RE.test(s); continue; }
    if (!ABOUT_RE.test(s)) continue;
    const isQuestion = YES_NO_RE.test(s) && (/\?/.test(s) || /^\W*(?:can|could|is|does|will|kann|ist|geht|läuft|unterstützt)\b/i.test(s));
    const isHow = HOW_RE.test(s) && order(found[0]) < order('monterey');
    if (!isQuestion && !isHow) continue;
    if (HOW_RE.test(s) && !isHow) continue;
    found.forEach(k => keys.add(k));
    // "Mojave and newer"
    if (/\b(?:and|or) (?:newer|later|above|up)\b|\bund (?:neuer|höher)\w*|\boder neuer\b/i.test(s)) {
      VERSIONS.slice(order(found[0]), order('golden_gate')).forEach(v => keys.add(v.key));
    }
  }
  if (keys.size) return VERSIONS.map(v => v.key).filter(k => keys.has(k));
  return which ? [] : null;
}

// ---- The Mac ------------------------------------------------------------------

const ID_RE = /\b(MacBookPro|MacBookAir|MacBook|Macmini|iMacPro|iMac|MacPro|Xserve)\s?(\d{1,2})\s?,\s?(\d)\b/gi;
const NAME_RE = /\b(macbook ?pro|macbook ?air|macbook|mac ?mini|imac ?pro|imac|mac ?pro|xserve)\b([^\n]{0,40}?)\b(20(?:0[6-9]|1\d|20))\b([^\n]{0,20})/gi;
// Models sold in more years than their name in the datasets says
const ALSO = {
  'MacBookPro 2013': ['MacBookPro10,1', 'MacBookPro10,2'], 'MacPro 2012': ['MacPro5,1'], 'iMac 2014': ['iMac15,1'],
  'MacBookAir 2014': ['MacBookAir6,1', 'MacBookAir6,2'], 'MacBookAir 2017': ['MacBookAir7,2'],
  'MacBookPro 2018': ['MacBookPro15,3'], 'MacBookPro 2019': ['MacBookPro15,1', 'MacBookPro15,2'],
};
const family = id => id.replace(/\d.*$/, '');

// Every model the person's Mac could be: exactly one with an identifier, or some for a name and year
function models(text, macs) {
  const ids = Object.fromEntries(Object.keys(macs).map(id => [id.toLowerCase(), id]));
  const exact = [...text.matchAll(ID_RE)].map(m => ids[`${m[1]}${m[2]},${m[3]}`.toLowerCase()]).filter(Boolean);
  if (exact.length) return [...new Set(exact)];
  const names = [...text.matchAll(NAME_RE)];
  if (!names.length) return [];
  const [, kind, before, year, after] = names[0];
  const wanted = kind.toLowerCase().replace(/ /g, '');
  let list = Object.keys(macs).filter(id => family(id).toLowerCase() === wanted);
  const extra = list.length ? ALSO[`${family(list[0])} ${year}`] || [] : [];
  list = list.filter(id => macs[id].name.includes(year) || extra.includes(id));
  // "Late 2009", when that leaves any
  const part = `${before}${after}`.match(/\b(early|mid|late)\b/i);
  const narrower = part ? list.filter(id => new RegExp(`\\b${part[1]} ${year}`, 'i').test(macs[id].name) || extra.includes(id)) : [];
  return narrower.length ? narrower : list;
}

// ---- The answer ----------------------------------------------------------------

// What happens with a version on one Mac
function verdict(id, mac, key) {
  const at = order(key);
  if (key === 'golden_gate') return 'golden_gate';
  const first = (FIRST.find(([re]) => re.test(id)) || [])[1];
  if (first && at < order(first)) return 'too_new';
  const last = mac.last === 'max_os' ? order('tahoe') : order(mac.last);   // -1: older than Sierra
  if (at <= last) return 'native';
  if (at < order('big_sur')) return 'dosdude1';
  if (at === order('big_sur')) return 'big_sur';
  if (!mac.supported) return 'too_old';
  if (mac.t2) return key === 'tahoe' ? 't2' : 't2_no';
  return 'yes';
}

// Without a known Mac: what's true for every Mac that Apple doesn't support the version on
const general = key => (key === 'golden_gate' ? 'golden_gate' : order(key) < order('big_sur') ? 'dosdude1' : key === 'big_sur' ? 'big_sur' : 'yes');

const TOOLS = {
  sierra: 'https://dosdude1.com/software.html', high_sierra: 'https://dosdude1.com/software.html',
  mojave: 'https://dosdude1.com/mojave/', catalina: 'https://dosdude1.com/catalina/',
};
const UPSTREAM = '[Dortania\'s OpenCore Legacy Patcher](https://github.com/dortania/OpenCore-Legacy-Patcher)';  // branding: keep - Dortania's own app

const TEXT = {
  en: {
    and: ' and ',
    hi: login => `Hi @${login},`,
    mac: name => `here's what works on your **${name}**:`,
    noMac: 'here\'s what works on Macs where Apple doesn\'t support the version:',
    yes: v => `✅ **${v}: yes, with BridgePatcher.**`,
    t2: v => `✅ **${v}: yes, with BridgePatcher.** Support for T2 Macs is still experimental, so it can have problems. Start the installer from a USB drive through OpenCore (**EFI Boot**), not from inside your current macOS.`,
    t2_no: v => `❌ **${v}: no.** On T2 Macs that Apple dropped, BridgePatcher only supports Tahoe.`,
    native: v => `✅ **${v}: yes, but you don't need BridgePatcher.** Apple supports this on your Mac, so install it the normal way.`,
    big_sur: v => `⚠️ **${v}: not with BridgePatcher.** It only supports Monterey and newer. Use ${UPSTREAM} for Big Sur.`,
    dosdude1: (v, keys) => `⚠️ **${v}: not with BridgePatcher.** It only supports Monterey and newer. Use dosdude1's patchers instead, and check there first whether your Mac is on the list: ${keys.map(k => `[${VERSIONS[order(k)].name}](${TOOLS[k]})`).join(', ')}.`,
    too_new: v => `❌ **${v}: no.** Your Mac came with a newer macOS and can't run older ones. No patcher changes that.`,
    too_old: v => `❌ **${v}: no.** Your Mac is older than anything BridgePatcher supports.`,
    golden_gate: v => `❌ **${v}: no.** It only runs on Macs with Apple silicon. Tahoe is the last macOS for Intel Macs.`,
    t2Note: 'If your Mac has a T2 chip and Apple dropped it, BridgePatcher only supports **Tahoe** there, and that\'s still experimental.',
    nativeNote: 'If Apple supports a version on your Mac, you don\'t need a patcher for it.',
    which: `**BridgePatcher supports macOS Monterey, Ventura, Sonoma, Sequoia and Tahoe.** For Big Sur, use ${UPSTREAM}. For Sierra, High Sierra, Mojave and Catalina, use [dosdude1's patchers](https://dosdude1.com/software.html). macOS 27 and newer only run on Apple silicon.`,
    ask: 'For an exact answer, ask again and add your model identifier. This command in Terminal shows it: `sysctl -n hw.model`',
    old: 'macOS Ventura and older don\'t get security updates anymore. If you don\'t need an old version for a certain app, a newer one is safer.',
    start: 'Back up your Mac first. The [BridgePatcher guide](https://bridgepatcher.github.io/) explains how to install macOS, step by step.',
  },
  de: {
    and: ' und ',
    hi: login => `Hallo @${login},`,
    mac: name => `das geht auf deinem **${name}**:`,
    noMac: 'das geht auf Macs, auf denen Apple die Version nicht unterstützt:',
    yes: v => `✅ **${v}: ja, mit BridgePatcher.**`,
    t2: v => `✅ **${v}: ja, mit BridgePatcher.** Die Unterstützung für T2-Macs ist noch experimentell, es kann also Probleme geben. Starte das Installationsprogramm über OpenCore (**EFI Boot**) von einem USB-Stick, nicht aus deinem jetzigen macOS heraus.`,
    t2_no: v => `❌ **${v}: nein.** Auf T2-Macs, die Apple nicht mehr unterstützt, unterstützt BridgePatcher nur Tahoe.`,
    native: v => `✅ **${v}: ja, aber dafür brauchst du BridgePatcher nicht.** Apple unterstützt das auf deinem Mac, installiere es also ganz normal.`,
    big_sur: v => `⚠️ **${v}: nicht mit BridgePatcher.** Es unterstützt nur Monterey und neuer. Nimm für Big Sur ${UPSTREAM}.`,
    dosdude1: (v, keys) => `⚠️ **${v}: nicht mit BridgePatcher.** Es unterstützt nur Monterey und neuer. Nimm stattdessen die Patcher von dosdude1 und sieh dort zuerst nach, ob dein Mac auf der Liste steht: ${keys.map(k => `[${VERSIONS[order(k)].name}](${TOOLS[k]})`).join(', ')}.`,
    too_new: v => `❌ **${v}: nein.** Dein Mac wurde mit einem neueren macOS ausgeliefert und kann ältere nicht ausführen. Daran ändert kein Patcher etwas.`,
    too_old: v => `❌ **${v}: nein.** Dein Mac ist älter als alles, was BridgePatcher unterstützt.`,
    golden_gate: v => `❌ **${v}: nein.** Es läuft nur auf Macs mit Apple-Chip. Tahoe ist das letzte macOS für Intel-Macs.`,
    t2Note: 'Falls dein Mac einen T2-Chip hat und Apple ihn nicht mehr unterstützt, unterstützt BridgePatcher dort nur **Tahoe**, und das ist noch experimentell.',
    nativeNote: 'Für Versionen, die Apple auf deinem Mac unterstützt, brauchst du keinen Patcher.',
    which: `**BridgePatcher unterstützt macOS Monterey, Ventura, Sonoma, Sequoia und Tahoe.** Nimm für Big Sur ${UPSTREAM}. Für Sierra, High Sierra, Mojave und Catalina gibt es die [Patcher von dosdude1](https://dosdude1.com/software.html). macOS 27 und neuer läuft nur auf Macs mit Apple-Chip.`,
    ask: 'Für eine genaue Antwort frag noch einmal und nenne deine Modellkennung. Dieser Befehl im Terminal zeigt sie an: `sysctl -n hw.model`',
    old: 'macOS Ventura und älter bekommen keine Sicherheitsupdates mehr. Wenn du die alte Version nicht für eine bestimmte App brauchst, ist eine neuere sicherer.',
    start: 'Mach vorher ein Backup. Die [BridgePatcher-Anleitung](https://bridgepatcher.github.io/) (auf Englisch) erklärt Schritt für Schritt, wie du macOS installierst.',
  },
};

function answer(login, keys, text, macs, lang) {
  const t = TEXT[lang];
  const candidates = models(text, macs);
  // Only when every model it could be gets the same answer
  const known = candidates.length > 0 && keys.length > 0 &&
    keys.every(k => new Set(candidates.map(id => verdict(id, macs[id], k))).size === 1);
  const say = known ? k => verdict(candidates[0], macs[candidates[0]], k) : general;
  const name = candidates.length === 1 ? macs[candidates[0]].name : (text.match(NAME_RE) || [''])[0].trim();

  if (!keys.length) return [t.hi(login), '', t.which, '', `${t.nativeNote} ${t.t2Note}`, '', t.start];
  // Versions next to each other with the same answer share a line
  const groups = [];
  for (const k of keys) {
    const last = groups[groups.length - 1];
    if (last && last.verdict === say(k)) last.keys.push(k);
    else groups.push({ verdict: say(k), keys: [k] });
  }
  const label = list => {
    const names = list.map(k => VERSIONS[order(k)].name);
    return `macOS ${names.length > 1 ? `${names.slice(0, -1).join(', ')}${t.and}${names.at(-1)}` : names[0]}`;
  };
  const used = groups.map(g => g.verdict);
  const lines = [`${t.hi(login)} ${known ? t.mac(candidates.length === 1 ? name : shortName(text)) : t.noMac}`, ''];
  for (const g of groups) lines.push(`- ${t[g.verdict](label(g.keys), g.keys)}`);
  lines.push('');
  if (!known) lines.push(used.includes('yes') ? `${t.nativeNote} ${t.t2Note}` : t.nativeNote, '', t.ask, '');
  if (keys.some((k, i) => order(k) <= order('ventura') && !['too_new', 'too_old'].includes(say(k)))) lines.push(t.old, '');
  if (used.some(v => ['yes', 't2'].includes(v))) lines.push(t.start, '');
  return lines.slice(0, -1);
}

// "iMac 2012" from what they wrote
function shortName(text) {
  const [, kind, , year] = [...text.matchAll(NAME_RE)][0];
  const names = { macbookpro: 'MacBook Pro', macbookair: 'MacBook Air', macbook: 'MacBook', macmini: 'Mac mini', imacpro: 'iMac Pro', imac: 'iMac', macpro: 'Mac Pro', xserve: 'Xserve' };
  return `${names[kind.toLowerCase().replace(/ /g, '')]} ${year}`;
}

module.exports = {
  name: 'Can I install this macOS?',
  events: [
    'issues.opened', 'issues.edited', 'issue_comment.created', 'issue_comment.edited',
    'discussion.created', 'discussion.edited', 'discussion_comment.created',
  ],
  async run({ thread, facts, lib, core, state }) {
    if (state.answered) { core.info('Already answered by another rule'); return; }
    if (thread.maintainerComment || (thread.actor && thread.actor.type === 'Bot') || thread.labelNames().includes('bot-ignore')) return;
    const post = `${thread.title}\n${thread.body}`;
    const text = lib.ownWords(thread.comment ? thread.comment.body : post).slice(0, 20000);
    let keys = asked(text);
    // golden-gate.js already answers issues about macOS 27 and newer
    if (keys && !thread.isDiscussion && !thread.comment && keys.includes('golden_gate')) {
      keys = keys.filter(k => k !== 'golden_gate');
      if (!keys.length) keys = null;
    }
    if (!keys) { core.info('No question about installing a macOS version'); return; }
    if (lib.HACKINTOSH_RE.test(post) || lib.HACKINTOSH_RE.test(text)) { core.info('Skipped: Hackintosh'); return; }
    const macs = facts.index && facts.index.macs;
    if (!macs || !Object.keys(macs).length) throw new Error('No Mac models in the index (self_service_index.py)');

    const login = thread.actor.login;
    // The Mac named in the post is only theirs if it's their post
    const own = thread.comment && thread.commentByAuthor && !models(text, macs).length ? `${text}\n${post}` : text;
    const marker = `<!-- macos-support:${login.toLowerCase()}:${keys.join('+') || 'all'}:${models(own, macs).length ? 'mac' : 'any'} -->`;
    state.answered = true;
    const lines = answer(login, keys, own, macs, lib.language(text));
    if (await thread.postOnce(marker, [marker, ...lines].join('\n'), { botOnly: true })) core.info(`Answered about ${keys.join(', ') || 'all versions'}`);
  },
  asked, models, verdict, answer,
};
