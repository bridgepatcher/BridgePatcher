// Answers "is <website or repository> safe / official / fake?" from the warning issues that the
// typosquat, lookalike and impersonation watches keep up to date (upstream_typosquat_watch.py,
// bridgepatcher_tracker.py). They're read when someone asks, so the answer always matches them.
//
// Nothing asked about is opened or downloaded here. Names are only posted as code, never as links.

const { domainToASCII, domainToUnicode } = require('url');

const BOT = 'github-actions[bot]';
// Label and hidden marker of each warning issue. The lists of forks and lookalikes may not exist.
const LISTS = [
  { label: 'lookalike-tracker', marker: '<!-- bridgepatcher-tracker -->', required: true },
  { label: 'upstream-typosquat', marker: '<!-- upstream-typosquat-tracker -->', required: true },
  { label: 'bridgepatcher-lookalikes', marker: '<!-- bridgepatcher-lookalikes -->' },
  { label: 'upstream-lookalike-forks', marker: '<!-- upstream-lookalike-tracker -->' },
];

const OFFICIAL = [
  { re: /^(?:(?:old\.)?reddit\.com\/r\/bridgepatcher|bridgepatcher\/[\w.-]+|bridgepatcher\.github\.io(?:\/.*)?)$/, of: 'bridgepatcher' },
  { re: /^(?:dortania\/[\w.-]+|dortania\.github\.io(?:\/.*)?)$/, of: 'upstream' },
];
// Names that suggest it's this project or the upstream one
const SIMILAR_RE = /opencorelegacy|legacyopencore|legacypatcher|oclp|bridgepatcher/;
const NAMES = ['opencorelegacypatcher', 'bridgepatcher'];  // branding: keep - what the copies imitate
// Letters from other alphabets and digits that pass for Latin letters
const LOOKALIKE = {
  а: 'a', е: 'e', ё: 'e', о: 'o', р: 'p', с: 'c', у: 'y', х: 'x', і: 'i', ї: 'i', ѕ: 's', ј: 'j', к: 'k', м: 'm', т: 't', н: 'h', в: 'b',
  ԁ: 'd', ɡ: 'g', һ: 'h', ո: 'n', α: 'a', ε: 'e', ο: 'o', ρ: 'p', τ: 't', ι: 'i', κ: 'k', υ: 'u', ı: 'i', 0: 'o', 1: 'l', 3: 'e',
};
// Bare names with these endings are files (BridgePatcher.app), not websites
const FILE_RE = /\.(?:app|kext|plist|pkg|dmg|zip|efi|log|txt|md|py|sh|js|json|iso|dylib|framework|img|exe|msi|gz|bundle|ips|panic)$/;

// ---- The question -----------------------------------------------------------

const SAFETY_RE = new RegExp([
  "\\b(?:un)?safe(?!\\s*(?:mode|boot))\\b", '\\bsafely\\b', '\\blegit(?:imate)?\\b', '\\btrust(?:ed|worthy)?\\b',
  '\\bofficial\\b', '\\bfake\\b', '\\bscam\\w*', '\\bmalware\\b', '\\bmalicious\\b', '\\bvirus(?:es)?\\b', '\\bdangerous\\b',
  '\\btypo-?squat\\w*', '\\bphishing\\b', '\\bgenuine\\b', '\\breliable\\b',
  '\\b(?:un)?sicher\\b', '\\b(?:un)?seriös\\w*', '\\bvertrau\\w*', '\\boffiziell\\w*', '\\bgefälscht\\w*', '\\becht\\b',
  '\\bgefährlich\\w*', '\\bschadsoftware\\b', '\\bschädlich\\w*', '\\bbösartig\\w*', '\\bbetrug\\w*',
].join('|'), 'i');
const ASKING_RE = /\?\s*$|^\W*(?:is|are|can|could|should|does|do|would|has|which|who|anyone|how safe|ist|sind|kann|darf|soll|sollte|hat|welche|wer|wie sicher)\b/i;
const PLACE_RE = /\b(?:(?:web)?sites?|pages?|repo(?:s|sitor\w+)?|forks?|links?|sources?|downloads?|domains?|(?:web)?seiten?|quellen?|homepage)\b/i;
// Asked about the copies in general, without naming one
const COPIES_RE = /\b(?:typo-?squat\w*|cyber-?squat\w*|look-?alikes?|copycats?|fake|gefälscht\w*|kopien)\b/i;

const sentences = text => text.split(/\n|(?<=[?!])\s+|(?<=\.)\s+/).map(s => s.trim()).filter(Boolean);
const questions = text => sentences(text).filter(s => SAFETY_RE.test(s) && ASKING_RE.test(s));

// How many letters have to change to turn one word into the other
function distance(a, b) {
  let row = [...b, ''].map((_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++) next[j] = Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    row = next;
  }
  return row[b.length];
}

// Can this name be mistaken for the project's? "bridgepatcher.example", a typo, or look-alike letters
function looksSimilar(name) {
  const [first, ...rest] = name.split('/');
  // A website counts by its address (example.com/bridgepatcher can be anything, e.g. a forum topic),
  // except where everyone gets a path of their own
  const path = !first.includes('.') || /\.(?:github|gitlab)\.io$/.test(first) ? rest : [];
  const plain = [domainToUnicode(first) || first, ...path].join('/').normalize('NFD').replace(/\p{M}/gu, '');
  const folded = [...plain].map(c => LOOKALIKE[c] || c).join('');
  return [plain, folded].some(n => SIMILAR_RE.test(n.replace(/[-_]/g, '')) ||
    n.replace(/[-_]/g, '').split(/[./]/).some(part => NAMES.some(real => Math.abs(part.length - real.length) <= 2 && distance(part, real) <= 2)));
}

// Websites ("example.com/path") and GitHub repositories ("owner/name") in a text, in lower case
function targets(text) {
  const found = [];
  const add = t => { if (t && !found.includes(t)) found.push(t); };
  text.replace(/(?:https?:\/\/)?(?:www\.)?github\.com\/([\w-]+)\/([\w.-]+)[^\s)>\]"']*/gi, (_, owner, repo) => {
    add(`${owner}/${repo.replace(/\.git$|\.+$/i, '')}`.toLowerCase());
    return ' ';
  }).replace(/(?<![\w./@-])([a-z\d][\w-]*\/[\w.-]*\w)(?![\w/])/gi, (_, repo) => {
    add(repo.toLowerCase());
    return ' ';
  }).replace(/(?:(https?:\/\/)|(?<![\p{L}\p{N}@/.-]))((?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+(?:xn--[a-z0-9-]+|\p{L}{2,}))((?:\/[\w.~%-]+)*)/giu, (_, scheme, host, path) => {
    const ascii = domainToASCII(host.toLowerCase()).replace(/^www\./, '');
    const isFile = !scheme && !path && FILE_RE.test(ascii);
    if (ascii && ascii !== 'github.com') add((isFile ? 'file:' : '') + ascii + path.replace(/\.+$/, '').toLowerCase());
    return ' ';
  });
  return found;
}

// ---- The lists ---------------------------------------------------------------

const NAME_RE = /^[\w.-]+(?:\/[\w.~%/-]+)?$/;
// Worst first; the same name can be in more than one list
const VERDICTS = ['malicious', 'fake404', 'warning', 'article', 'name', 'unchecked', 'parked', 'gone', 'dismissed'];

function verdict(section, status) {
  if (/dismissed/i.test(section)) return /deleted|made private/i.test(status) ? 'gone' : 'dismissed';
  if (/no longer/i.test(section) || status.startsWith('🔴')) return 'gone';
  if (/[🐛⛔]/u.test(status)) return 'malicious';
  if (/🟠/u.test(status)) return 'fake404';
  if (/articles/i.test(section)) return 'article';
  if (/to avoid/i.test(section) || /⚠|↪/u.test(status)) return 'warning';
  if (/🟡|⚪/u.test(status)) return 'parked';
  return /❔/u.test(status) ? 'unchecked' : 'name';
}

// Every row of a warning issue's tables: { name, verdict, status, url }
function readList(body, url) {
  const rows = [];
  let section = '';
  let columns = null;
  for (const line of body.split('\n')) {
    const heading = line.match(/^###\s+(.+)|<summary>(.+?)<\/summary>/);
    if (heading) { section = heading[1] || heading[2]; columns = null; continue; }
    if (!line.startsWith('|')) { columns = null; continue; }
    const cells = line.split(/(?<!\\)\|/).slice(1, -1).map(c => c.trim());
    if (!columns) { columns = cells; continue; }
    const name = (cells[0].match(/^`([^`]+)`/) || [])[1];
    // The addresses to report a site to are in a table of their own, without a verdict
    if (!name || !NAME_RE.test(name) || /report these/i.test(section)) continue;
    const at = columns.findIndex(c => /^(?:status|why)/i.test(c));
    const what = columns.indexOf('What we found');
    const status = at < 0 ? '' : cells[at] || '';
    const row = { name, verdict: verdict(section, status), url };
    row.status = row.verdict === 'warning' && !/⚠|↪/u.test(status) && what > 0 ? cells[what] : status;
    rows.push(row);
    // Still listed after it was renamed: people know it by its new name
    const renamed = status.match(/renamed to ([\w-]+\/[\w.-]*\w)/);
    if (renamed) rows.push({ ...row, name: renamed[1] });
  }
  return rows;
}

async function loadLists({ github, owner, repo }) {
  const rows = [];
  const urls = [];
  for (const { label, marker, required } of LISTS) {
    const { data } = await github.rest.issues.listForRepo({ owner, repo, labels: label, state: 'all', per_page: 100 });
    // Only the watches' own issues: anyone can put these names in an issue
    const issue = data.find(i => !i.pull_request && i.user && i.user.login === BOT && (i.body || '').includes(marker));
    if (issue) {
      rows.push(...readList(issue.body, issue.html_url));
      if (required) urls.push(issue.html_url);
    } else if (required) {
      throw new Error(`The warning issue "${label}" wasn't found, so nothing can be said about any site`);
    }
  }
  return { rows, urls };
}

function matches(name, target) {
  const n = name.toLowerCase();
  if (n === target) return true;
  const isSite = n.split('/')[0].includes('.') && target.split('/')[0].includes('.');
  if (!isSite) return false;
  const [host, targetHost] = [n.split('/')[0], target.split('/')[0]];
  if (n.includes('/')) return host === targetHost && (!target.includes('/') || target.startsWith(`${n}/`));
  return targetHost === host || targetHost.endsWith(`.${host}`);
}

const worst = rows => [...rows].sort((a, b) => VERDICTS.indexOf(a.verdict) - VERDICTS.indexOf(b.verdict))[0];

// What to say about each site and repository the text asks about: { name, verdict, status, url }
function answers(text, rows) {
  const asked = questions(text);
  if (!asked.length) return [];
  const direct = targets(asked.join('\n'));
  const pointsToPlace = asked.some(s => PLACE_RE.test(s));
  const found = [];
  for (const name of targets(text)) {
    const isFile = name.startsWith('file:');
    const target = name.replace(/^file:/, '');
    const official = OFFICIAL.find(o => o.re.test(target));
    const listed = !official && worst(rows.filter(r => matches(r.name, target)));
    if (listed) { found.push(listed); continue; }
    if (isFile) continue;
    // Anything else only when the question is about it
    if (!direct.includes(target) && !pointsToPlace) continue;
    if (official) found.push({ name: target, verdict: 'official', of: official.of });
    else if (NAME_RE.test(target) && looksSimilar(target)) found.push({ name: target, verdict: 'unlisted' });
  }
  // "Is the TEA-ching fork safe?"
  for (const row of rows.filter(r => r.name.includes('/') && !r.name.split('/')[0].includes('.'))) {
    const owner = row.name.split('/')[0].toLowerCase();
    if (owner.length < 5 || found.some(f => f.name.toLowerCase().startsWith(`${owner}/`) && !f.byOwner)) continue;
    if (asked.some(s => s.toLowerCase().split(/[^\w./-]+/).map(w => w.replace(/[.]+$/, '')).includes(owner))) {
      found.push({ ...worst(rows.filter(r => r.name.toLowerCase() === row.name.toLowerCase())), byOwner: true });
    }
  }
  return found.filter((f, i) => found.findIndex(o => o.name.toLowerCase() === f.name.toLowerCase()) === i).slice(0, 5);
}

// A question about a website or repository, so the person's own Mac doesn't matter
const isAboutPlace = text => questions(text).some(s => PLACE_RE.test(s) || targets(s).some(t => !t.startsWith('file:')));
const asksAboutCopies = text => questions(text).some(s => COPIES_RE.test(s) && PLACE_RE.test(s));

// ---- The answer ---------------------------------------------------------------

const TEXT = {
  en: {
    hi: login => `Hi @${login},`,
    malicious: n => `⛔ **${n} is not safe.** Don't download or open anything from there. Our checks marked it as malicious.`,
    fake404: n => `⛔ **Don't use ${n}.** It isn't official, and it hides behind its own fake "not found" page. It can show something else at any time.`,
    warning: n => `⚠️ **We advise against ${n}.** It isn't official, and it's on our list with a warning.`,
    article: n => `⚠️ **${n} isn't official.** It has an article that misleads people about this project. Don't download BridgePatcher from links there.`,
    name: n => `⚠️ **Don't download anything from ${n}.** It isn't official, and its name can be mistaken for the real one. Our checks haven't found anything malicious there, but that doesn't prove it's safe, and it can change at any time.`,
    unchecked: n => `⚠️ **Don't download anything from ${n}.** It isn't official, and our checks couldn't look at it because it blocks them. We can't say whether it's malicious.`,
    parked: n => `⚠️ **${n} isn't official.** There was no page imitating the project the last time we checked. If one shows up there, don't download anything from it.`,
    gone: n => `**${n} isn't official**, and it was gone or no longer imitated the project the last time we checked. If it's back, don't download anything from it.`,
    dismissed: n => `**${n}** isn't on our warning list anymore, because a maintainer looked at it and removed it. It still isn't an official download source.`,
    unlisted: n => `⚠️ **${n} isn't official.** It isn't on our warning lists either, but that doesn't mean it's safe: we may just not have found or checked it yet. Don't download the app from there.`,
    official: {
      bridgepatcher: n => `✅ **${n} is official.** It belongs to BridgePatcher.`,
      upstream: n => `✅ **${n} is official.** It belongs to Dortania, who make the original app for non-T2 Macs. BridgePatcher is a separate project and isn't affiliated with them.`,
    },
    copies: '⛔ **No, don\'t use typosquatting or lookalike sites and repositories**, even if nothing malicious was found there. They aren\'t official, and what they offer can change at any time. If you tell me the address, I can look it up in our lists.',
    entry: (status, url) => `Our entry: ${status} ([list](${url}))`,
    installed: 'If you already installed something from there, delete it, check your Mac with a malware scanner such as Malwarebytes, and change any password you typed in on that site or into that app. Then get the app from an official source.',
    sources: '**Official sources**',
    bridgepatcher: 'BridgePatcher: https://github.com/bridgepatcher/BridgePatcher and https://bridgepatcher.github.io/',
    upstream: 'The original app by Dortania: https://github.com/dortania/OpenCore-Legacy-Patcher and https://dortania.github.io/OpenCore-Legacy-Patcher/',  // branding: keep - Dortania's own app
    lists: urls => `Everything we know about is listed in ${urls.join(' and ')}. The lists are checked automatically.`,
  },
  de: {
    hi: login => `Hallo @${login},`,
    malicious: n => `⛔ **${n} ist nicht sicher.** Lade dort nichts herunter und öffne nichts von dort. Unsere Prüfungen haben es als bösartig markiert.`,
    fake404: n => `⛔ **Nutze ${n} nicht.** Es ist nicht offiziell und versteckt sich hinter einer eigenen, gefälschten „Nicht gefunden“-Seite. Dort kann jederzeit etwas anderes erscheinen.`,
    warning: n => `⚠️ **Wir raten von ${n} ab.** Es ist nicht offiziell und steht mit einer Warnung auf unserer Liste.`,
    article: n => `⚠️ **${n} ist nicht offiziell.** Dort steht ein Artikel, der über dieses Projekt in die Irre führt. Lade BridgePatcher nicht über Links von dort herunter.`,
    name: n => `⚠️ **Lade nichts von ${n} herunter.** Es ist nicht offiziell, und der Name kann mit dem echten verwechselt werden. Unsere Prüfungen haben dort nichts Bösartiges gefunden, aber das beweist nicht, dass es sicher ist, und es kann sich jederzeit ändern.`,
    unchecked: n => `⚠️ **Lade nichts von ${n} herunter.** Es ist nicht offiziell, und unsere Prüfungen konnten es nicht ansehen, weil es sie blockiert. Ob es bösartig ist, können wir nicht sagen.`,
    parked: n => `⚠️ **${n} ist nicht offiziell.** Bei der letzten Prüfung gab es dort keine Seite, die das Projekt nachahmt. Falls dort eine auftaucht, lade nichts davon herunter.`,
    gone: n => `**${n} ist nicht offiziell** und war bei der letzten Prüfung verschwunden oder ahmte das Projekt nicht mehr nach. Falls es wieder da ist, lade nichts davon herunter.`,
    dismissed: n => `**${n}** steht nicht mehr auf unserer Warnliste, weil ein Maintainer es angesehen und entfernt hat. Eine offizielle Download-Quelle ist es trotzdem nicht.`,
    unlisted: n => `⚠️ **${n} ist nicht offiziell.** Es steht auch nicht auf unseren Warnlisten, aber das heißt nicht, dass es sicher ist: Vielleicht haben wir es nur noch nicht gefunden oder geprüft. Lade die App nicht von dort herunter.`,
    official: {
      bridgepatcher: n => `✅ **${n} ist offiziell.** Es gehört zu BridgePatcher.`,
      upstream: n => `✅ **${n} ist offiziell.** Es gehört Dortania, den Entwicklern der ursprünglichen App für Macs ohne T2-Chip. BridgePatcher ist ein eigenes Projekt und gehört nicht zu ihnen.`,
    },
    copies: '⛔ **Nein, nutze keine Typosquatting- oder Lookalike-Seiten und -Repositories**, auch wenn dort nichts Bösartiges gefunden wurde. Sie sind nicht offiziell, und was sie anbieten, kann sich jederzeit ändern. Wenn du mir die Adresse nennst, kann ich in unseren Listen nachsehen.',
    entry: (status, url) => `Unser Eintrag (auf Englisch): ${status} ([Liste](${url}))`,
    installed: 'Falls du schon etwas von dort installiert hast, lösche es, prüfe deinen Mac mit einem Malware-Scanner wie Malwarebytes und ändere jedes Passwort, das du auf dieser Seite oder in dieser App eingegeben hast. Hol dir die App danach aus einer offiziellen Quelle.',
    sources: '**Offizielle Quellen**',
    bridgepatcher: 'BridgePatcher: https://github.com/bridgepatcher/BridgePatcher und https://bridgepatcher.github.io/',
    upstream: 'Die ursprüngliche App von Dortania: https://github.com/dortania/OpenCore-Legacy-Patcher und https://dortania.github.io/OpenCore-Legacy-Patcher/',  // branding: keep - Dortania's own app
    lists: urls => `Alles, was wir kennen, steht in ${urls.join(' und ')}. Die Listen werden automatisch geprüft.`,
  },
};

const WITH_ENTRY = ['malicious', 'fake404', 'warning', 'name', 'unchecked'];

function reply(login, found, urls, lang, lib) {
  const t = TEXT[lang];
  const lines = [t.hi(login), ''];
  for (const f of found) {
    const text = f.verdict === 'official' ? t.official[f.of] : t[f.verdict];
    lines.push(text(`\`${f.name}\``), '');
    if (WITH_ENTRY.includes(f.verdict) && f.status) lines.push(t.entry(lib.escapeText(f.status.replace(/\\\|/g, '|')), f.url), '');
  }
  if (!found.length) lines.push(t.copies, '');
  if (found.some(f => ['malicious', 'fake404', 'warning'].includes(f.verdict))) lines.push(t.installed, '');
  return [...lines, t.sources, '', `- ${t.bridgepatcher}`, `- ${t.upstream}`, '', t.lists(urls)];
}

// One per name, so the same one isn't explained twice in a thread
const marker = name => `<!-- site-safety:${Buffer.from(name.toLowerCase()).toString('base64url')} -->`;

module.exports = {
  name: 'Is this website or repository safe?',
  events: [
    'issues.opened', 'issues.edited', 'issue_comment.created', 'issue_comment.edited',
    'discussion.created', 'discussion.edited', 'discussion_comment.created',
  ],
  async run({ github, thread, lib, core, state }) {
    if (thread.maintainerComment || (thread.actor && thread.actor.type === 'Bot') || thread.labelNames().includes('bot-ignore')) return;
    // The warning issues themselves: owners dispute their entry there, which is for the maintainers
    if (thread.data.user && thread.data.user.type === 'Bot') { core.info('Skipped: opened by a bot'); return; }
    const text = lib.ownWords(thread.comment ? thread.comment.body : `${thread.title}\n${thread.body}`).slice(0, 20000);
    if (!questions(text).length) { core.info('No question about whether something is safe'); return; }
    const general = asksAboutCopies(text);
    if (!general && !targets(text).length && !questions(text).some(s => PLACE_RE.test(s))) { core.info('No website or repository named'); return; }

    const { rows, urls } = await loadLists({ github, owner: thread.owner, repo: thread.repo });
    const found = answers(text, rows);
    if (!found.length && !general) { core.info('Nothing asked about is on a list or looks like this project'); return; }
    state.answered = true;
    const names = found.length ? found.map(f => f.name) : ['copies'];
    const fresh = [];
    for (const name of names) if (!(await thread.findMarker(marker(name), { botOnly: true }))) fresh.push(name);
    if (!fresh.length) { core.info('Already answered'); return; }
    const lines = reply(thread.actor.login, found.filter(f => fresh.includes(f.name)), urls, lib.language(text), lib);
    await thread.post([...fresh.map(marker), ...lines].join('\n'));
    core.info(`Answered about ${fresh.join(', ')}`);
  },
  questions, targets, readList, answers, asksAboutCopies, isAboutPlace, looksSimilar, reply,
};
