// Asks for the panic log when someone says their Mac kernel panics but posts
// nothing that explains it: no log text, no file or video, and no photo that
// shows the cause. Photos are read with OCR (.github/scripts/panic_images.py).
// A photo that shows the cause is enough; if it doesn't, the reply says what is
// still missing.
//
// Unlike the other "ask for ..." rules this looks at each person on their own,
// because panics are often reported in a comment on someone else's issue
// (#1269). Everyone gets each request at most once per thread. In issues the request is
// removed once that person adds the log, and the label once nobody's log is
// missing. Maintainers, security reports and feature requests are skipped.

const LABEL = 'needs-panic-log';
const MARKER_PREFIX = '<!-- panic-log-bot:';

// ---- Does the text report a panic? ----------------------------------------

// "kernel panic(s)", "Kernel-Panik", "it panics", "panicked", "a panic on boot"
const PANIC_RE = /\bkernel[\s-]*pani[ck]\w*|\bpanic(?:s|ked|king)\b|\bpanic\s+(?:on|at|during|when|after|while|loop|beim|bei|nach)\b/i;
// The log itself isn't a claim ("where is the kernel panic log?")
const LOG_NOUN_RE = /\b(?:kernel[\s-]*)?pani[ck][\s-]*(?:logs?|reports?|files?|strings?|messages?|texts?|protokolle?\w*|meldung\w*)\b/gi;
// "no kernel panic", "doesn't panic anymore", "kein Kernel Panic", "ohne Kernel Panic"
const NEGATED_RE = /\b(?:no|without|never|zero|kein\w*|ohne|nie)\s+(?:(?:a|any|more|further|single|longer|new|weitere\w*|mehr)\s+){0,2}(?:kernel[\s-]*)?pani[ck]\w*|\b(?:not|doesn['’]?t|didn['’]?t|don['’]?t|won['’]?t|isn['’]?t|stopped)\s+(?:kernel[\s-]*)?pani[ck]\w*/gi;
// "fixed the kernel panic", "the panic is gone", "Kernel Panic behoben"
const SOLVED_RE = /\b(?:fixe[sd]|solve[sd]|resolve[sd]|cured)\s+(?:(?:the|my|this|that|a)\s+)?(?:kernel[\s-]*)?pani[ck]\w*|\bpani[ck]\w*\s+(?:(?:is|are|was|were|has been|ist|sind|wurde)\s+)?(?:now\s+|jetzt\s+)?(?:gone|fixed|solved|resolved|behoben|gelöst|weg)\b/gi;
// "Does it kernel panic?", "What is a kernel panic?" ask about panics instead of reporting one
const QUESTION_RE = /^(?:so\s+|and\s+|but\s+)?(?:what(?:['’]s| is| are)|does|did|do|is|are|will|would|was ist|was sind|gibt es|bekommst|hast du)\b[^\n]*\?\s*$/i;
const OWN_RE = /\b(?:i|my|me|mein\w*|ich|mir)\b/i;

// The person's own words: no quotes of others, form headings, code or comments
function ownWords(text) {
  return (text || '')
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/```[\s\S]*?(?:```|$)/g, '')
    .split('\n').filter(l => !/^\s*(?:>|###\s)/.test(l)).join('\n');
}

function reportsPanic(text) {
  return ownWords(text).split(/(?<=[.!?])\s+|\n+/).some(sentence => {
    const s = sentence.trim();
    if (QUESTION_RE.test(s) && !OWN_RE.test(s)) return false;
    return PANIC_RE.test(s.replace(NEGATED_RE, ' ').replace(SOLVED_RE, ' ').replace(LOG_NOUN_RE, ' '));
  });
}

// ---- Is there something that explains the panic? --------------------------

// Lines that name the cause. Also matched against text read from photos, where
// OCR drops or swaps characters, so brackets and spaces are optional.
const CAUSE_RE = new RegExp([
  /\bsks\s*(?:request\s+)?time\s?out\b/, /\bBORD\s*[:;]\s*\d+/, /\bignite\s*\(?\)?\s*returned\b/,
  /\bwatchdog\s+time\s?out\b/, /\bno\s+(?:successful\s+)?check-?ins?\s+from\b/, /\binitproc\s+(?:exited|failed)\b/,
  // "@AppleSEPManagerIntel.cpp:809"
  /@\s?[\w./+-]+\.(?:cpp|c|mm|m|hpp|h|s)\s?[:;]\s?\d+/,
  // panic(cpu 4 caller 0xffffff801a75d7d4): <the reason>
  /\bpanic\s*[({\[]?\s*cpu\s*\d+\s*caller\s*[0O]?x?[0-9a-fO ]{6,30}\s*[)}\]]?\s*[:;]\s*"?(?!\s*(?:Kernel\s+trap|\n|$))[^\n]{8,}/,
].map(r => r.source).join('|'), 'i');
// A kernel trap (page fault, ...) says what happened, but not where: the
// backtrace has to name the kext as well
const TRAP_RE = /\bKernel\s+trap\s+at\b|\bpage\s+fault\b|\bgeneral\s+protection\b/i;
const BACKTRACE_KEXT_RE = /\bKernel\s+Extensions\s+in\s+backtrace\b[^\n]*\n?[^\n]*?\b(?:com|org|as|net|dev)\s?\.\s?[\w.-]+/i;
// Something of a panic is there, but not the cause
const PARTIAL_RE = /\bpanic\s*[({\[]?\s*cpu\b|\bDebugger\s+(?:called|message)\b|\bBacktrace\s*\(CPU|\bPanicked\s+(?:task|thread)\b|\bKernel\s+Extensions\s+in\s+backtrace\b|\bMac OS version\b|\bKernel\s+(?:slide|text\s+base|UUID)\b/i;
// A photo may also show just the word, or the "restarted because of a problem" window
const PARTIAL_PHOTO_RE = /\bpanic|\brestarted\s+because\s+of\s+a\s+problem\b|\baufgrund\s+eines\s+Problems\s+neu\s*gestartet\b/i;

// 'clear': the cause is there. 'partial': shows a panic, but not enough. 'none': no panic text
function judge(text, { photo = false } = {}) {
  const t = text || '';
  if (CAUSE_RE.test(t) || (TRAP_RE.test(t) && BACKTRACE_KEXT_RE.test(t))) return 'clear';
  if (TRAP_RE.test(t) || PARTIAL_RE.test(t) || (photo && PARTIAL_PHOTO_RE.test(t))) return 'partial';
  return 'none';
}

// Photos: Markdown or <img> images uploaded to GitHub. .github/scripts/panic_images.py reads them.
const PHOTO_RE = /(?:!\[[^\]]*\]\(|<img\b[^>]*?\bsrc\s*=\s*["'])\s*(https:\/\/(?:github\.com\/user-attachments\/assets\/[0-9a-f-]{36}|(?:private-)?user-images\.githubusercontent\.com\/[^\s"')<>]+))/gi;
const MAX_PHOTOS = 3;
// Log files, videos (a bare attachment link) and links to other places. They
// can't be checked here, so they count as the log.
const FILE_RE = /https:\/\/(?:github\.com\/(?:user-attachments\/(?:assets|files)|[\w.-]+\/[\w.-]+\/(?:files|assets))\/|(?:private-)?user-images\.githubusercontent\.com\/|gist\.github\.com\/|(?:www\.)?pastebin\.com\/|drive\.google\.com\/|(?:www\.)?dropbox\.com\/|(?:www\.)?icloud\.com\/|1drv\.ms\/|(?:www\.)?youtube\.com\/|youtu\.be\/|(?:i\.)?imgur\.com\/)/i;

const photosIn = text => [...(text || '').matchAll(PHOTO_RE)].map(m => m[1]);
const firstReport = messages => messages.findIndex(reportsPanic);

// Photos worth reading: only when a panic is reported and nothing else explains
// it. The newest ones, since the panic photo usually comes last.
function photosToRead(messages) {
  if (firstReport(messages) === -1 || missingLog(messages, null) === null) return [];
  return [...new Set(messages.flatMap(photosIn))].slice(-MAX_PHOTOS);
}

// What to ask one person for, or null when nothing is missing.
//   messages: everything they wrote in the thread, oldest first
//   photoTexts: { url: text }, null for a photo that couldn't be downloaded or read;
//               null instead of the object: photos weren't read yet, ignore them
// Returns 'missing' (nothing there), 'partial' (shows a panic, not the cause) or
// 'unclear' (there's a photo, but no panic text was found in it).
function missingLog(messages, photoTexts) {
  const first = firstReport(messages);
  if (first === -1) return null;
  const text = judge(messages.join('\n'));
  if (text === 'clear') return null;
  // Files and photos only count from the first message that reports the panic
  // on: earlier ones show something else (in #1269 they were a photo of the
  // working desktop and the version number).
  const since = messages.slice(first);
  if (since.some(m => FILE_RE.test((m || '').replace(PHOTO_RE, '')))) return null;
  if (photoTexts) {
    const all = messages.flatMap(photosIn);
    const verdict = url => judge(photoTexts[url], { photo: true });
    if (all.some(url => verdict(url) === 'clear')) return null;
    const recent = since.flatMap(photosIn);
    // Not read (download failed, too many photos): a person has to look at it, so don't nag
    if (recent.some(url => typeof photoTexts[url] !== 'string')) return null;
    if (recent.some(url => verdict(url) === 'partial')) return 'partial';
    if (recent.length) return 'unclear';
  }
  return text === 'partial' ? 'partial' : 'missing';
}

// ---- Reply ------------------------------------------------------------------

const INTRO = {
  en: {
    missing: 'you mentioned a kernel panic, but there\'s no panic log here yet. Without it we can only guess which part of macOS or which kext caused it. Please reply with **one** of these:',
    partial: 'thanks, this shows a kernel panic, but not enough to tell what caused it. The important part is the line that starts with `panic(cpu` and the lines right below it, including **Kernel Extensions in backtrace** if it\'s there. Please reply with **one** of these:',
    unclear: 'you mentioned a kernel panic, but I couldn\'t find any panic text in your photo. I read photos automatically, so if the line starting with `panic(cpu` is readable in it, you can ignore this. Otherwise, please reply with **one** of these:',
  },
  de: {
    missing: 'du hast einen Kernel Panic erwähnt, aber hier gibt es noch kein Panic-Protokoll. Ohne das Protokoll können wir nur raten, welcher Teil von macOS oder welche Kext ihn ausgelöst hat. Bitte antworte mit **einem** davon:',
    partial: 'danke, das zeigt einen Kernel Panic, reicht aber nicht, um die Ursache zu erkennen. Wichtig sind die Zeile, die mit `panic(cpu` beginnt, und die Zeilen direkt darunter, auch **Kernel Extensions in backtrace**, falls vorhanden. Bitte antworte mit **einem** davon:',
    unclear: 'du hast einen Kernel Panic erwähnt, aber ich konnte in deinem Foto keinen Panic-Text finden. Ich lese Fotos automatisch: Falls die Zeile, die mit `panic(cpu` beginnt, darauf lesbar ist, kannst du das hier ignorieren. Sonst antworte bitte mit **einem** davon:',
  },
};

const REPLY = {
  en: (login, need) => [
    `Hi @${login}, ${INTRO.en[need]}`,
    '',
    '**If you can still start macOS** (for example with an older BridgePatcher version, or a USB drive with a working OpenCore)',
    '1. In Finder, choose **Go → Go to Folder…** and open `/Library/Logs/DiagnosticReports`.',
    '2. Look for the newest file that ends in `.panic` and drag it into your reply. If GitHub doesn\'t accept it, compress it first (right-click → **Compress**).',
    '',
    '**If there\'s no such file, or macOS doesn\'t start**',
    '',
    'A panic early in the boot often isn\'t saved, so please film the screen:',
    '1. If you can open BridgePatcher, go to **OpenCore → Debugging**, turn on **Verbose**, click **Install OpenCore** and restart. If you can\'t, film what the screen shows anyway.',
    '2. Film the boot, ideally in slow motion, because the text is often only visible for a moment. The lines starting with `panic(cpu` matter most.',
    '3. Add the video, or a sharp photo of these lines, to your reply.',
    '',
    'Please also tell us your Mac model, your macOS version, and the last BridgePatcher version that worked and the first one that panics.',
  ],
  de: (login, need) => [
    `Hallo @${login}, ${INTRO.de[need]}`,
    '',
    '**Falls macOS noch startet** (zum Beispiel mit einer älteren BridgePatcher-Version oder einem USB-Stick mit funktionierendem OpenCore)',
    '1. Im Finder **Gehe zu → Gehe zum Ordner …** wählen und `/Library/Logs/DiagnosticReports` öffnen.',
    '2. Die neueste Datei suchen, die auf `.panic` endet, und in deine Antwort ziehen. Falls GitHub sie nicht annimmt, vorher komprimieren (Rechtsklick → **Komprimieren**).',
    '',
    '**Falls es keine solche Datei gibt oder macOS nicht startet**',
    '',
    'Ein Panic früh im Startvorgang wird oft nicht gespeichert. Bitte filme dann den Bildschirm:',
    '1. Falls sich BridgePatcher öffnen lässt: **OpenCore → Debugging** öffnen, **Verbose** einschalten, auf **Install OpenCore** klicken und neu starten. Falls nicht, filme trotzdem, was der Bildschirm zeigt.',
    '2. Den Start filmen, am besten in Zeitlupe, weil der Text oft nur kurz sichtbar ist. Am wichtigsten sind die Zeilen, die mit `panic(cpu` beginnen.',
    '3. Das Video oder ein scharfes Foto dieser Zeilen in deine Antwort einfügen.',
    '',
    'Bitte nenne auch dein Mac-Modell, deine macOS-Version sowie die letzte BridgePatcher-Version, die funktioniert hat, und die erste mit Panic.',
  ],
};

// ---- Rule -------------------------------------------------------------------

// What the person who triggered this wrote here, oldest first, or null when
// this rule doesn't apply to them
async function personsMessages({ thread, lib, core }) {
  const { actor, comment, data } = thread;
  if (thread.isPullRequest || !actor || actor.type === 'Bot' || thread.actorIsMaintainer) return null;
  // Contributors commenting on someone else's issue are helping, not reporting (#1113)
  if (comment && !thread.commentByAuthor && thread.actorAssociation === 'CONTRIBUTOR') { core.info('Skipped: contributor helping'); return null; }
  if (data.state && data.state !== 'open') { core.info('Skipped: closed'); return null; }

  const labels = thread.labelNames().map(l => l.toLowerCase());
  const SKIP_LABELS = ['bot-ignore', 'security', 'vulnerability', 'enhancement', 'feature request', 'documentation', 'announcement'];
  if (labels.some(l => SKIP_LABELS.includes(l))) { core.info('Skipped: skip label'); return null; }
  if (lib.isStatusSummary(comment ? (comment.body || '') : `${thread.title}\n${thread.body}`)) return null;
  const report = lib.classifyReport(thread.title, thread.body);
  if (report.isSecurity || (report.usedForm && report.isSuggestion)) { core.info('Skipped: not a problem report'); return null; }

  const all = await thread.comments();
  const messages = all.filter(c => c.user && c.user.login === actor.login).map(c => c.body || '');
  if (data.user && data.user.login === actor.login) messages.unshift(`${thread.title}\n${thread.body}`);
  // Replies in discussions aren't in the list
  if (comment && !messages.includes(comment.body || '')) messages.push(comment.body || '');
  return messages;
}

module.exports = {
  name: 'Ask for the panic log',
  events: [
    'issues.opened', 'issues.edited', 'issues.reopened', 'issue_comment.created', 'issue_comment.edited',
    'discussion.created', 'discussion.edited', 'discussion_comment.created',
  ],
  async run({ thread, facts, lib, core }) {
    const messages = await personsMessages({ thread, lib, core });
    if (!messages) return;

    // {} when the photos couldn't be read: they then count as the log
    const need = missingLog(messages, facts.panicImages || {});
    // The AppleKeyStore and Safari notices already say what to do
    const login = thread.actor.login;
    const covered = ['applekeystore', 'safari'].some(n => facts[n] && facts[n].notify)
      || !!(await thread.findMarker(`<!-- applekeystore-timeout-notice:${login.toLowerCase()} -->`, { botOnly: true }))
      || !!(await thread.findMarker(`<!-- safari-cryptex-panic-notice:${login.toLowerCase()} -->`, { botOnly: true }));

    const marker = kind => `<!-- panic-log-bot:${login.toLowerCase()}:${kind} -->`;
    const wanted = covered ? null : need;
    // Remove a request that's answered, or that no longer fits (first nothing, now a photo without the cause)
    for (const kind of Object.keys(INTRO.en)) {
      if (kind !== wanted) await thread.remove(marker(kind));
    }
    if (!wanted) {
      if (!(await thread.findMarker(MARKER_PREFIX, { botOnly: true }))) await thread.removeLabel(LABEL);
      core.info('No panic reported, or it is explained');
      return;
    }

    const lines = REPLY[lib.language(ownWords(messages.join('\n')))](login, wanted);
    if (await thread.postOnce(marker(wanted), [marker(wanted), ...lines].join('\n'), { botOnly: true })) {
      core.info(`Asked for the panic log (${wanted})`);
    }
    if (!thread.labelNames().some(l => l.toLowerCase() === LABEL)) {
      await thread.addLabels([LABEL], { color: 'D93F0B', description: 'Kernel panic reported without a log or photo that shows the cause' });
    }
  },
  // Called by the workflow before the OCR step: which photos have to be read?
  async photos({ github, context, core }) {
    const lib = require('../lib.js');
    const messages = await personsMessages({ thread: lib.makeThread({ github, context, core }), lib, core });
    return messages ? photosToRead(messages) : [];
  },
  // For tests
  reportsPanic, judge, missingLog, photosToRead,
};
