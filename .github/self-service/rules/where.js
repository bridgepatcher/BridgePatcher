// Tells people where a feature is in BridgePatcher and how to use it.
//
// - `/where <something>` in an issue, discussion or comment (anyone can use it)
//   lists the best matches: windows, tabs, settings and buttons, and for code
//   names (e.g. `/where build_efi`) the file and line in the source.
// - Questions like "where can I find the verbose option?", "how do I turn on
//   verbose mode?", "Wo finde ich die Update-Einstellungen?" or "Wie aktiviere
//   ich Verbose?" get an answer on their own, but only when a setting or button
//   matches clearly.
// - The best match comes with step-by-step instructions: which window and tab
//   to open, what to tick or click, and what happens after the change.
//
// The index comes from .github/scripts/self_service_index.py, built from the
// source on every run, so new settings show up without changing this file.

// Words that say nothing about which feature is meant
const STOP = new Set(`
a an the and or of to in on at for from with by is are was be it its this that these those there here my me we you your
i can could would should do does did how where what which who find found located location locate get go set turn
enable enabled disable disabled change toggle switch on off option options setting button buttons function feature features
thing app patcher bridgepatcher gui menu window screen please help need want use using about now still
wo ist sind finde finden ich kann man die der das den dem des ein eine einen einer und oder in im am an auf für mit
von zu zum zur gibt es bitte option einstellung einstellungen knopf schalter funktion fenster menü befindet sich
aktivieren deaktivieren aktiviere deaktiviere ändern ändere stelle schalte ein aus
einschalten ausschalten anschalten abschalten nutzen benutzen verwenden nutze benutze verwende bekomme mode modus
mac macs macos macbook imac mini air pro zeige anzeigen
`.split(/\s+/).filter(Boolean));

// "Where is ...?" and "How do I turn on ...?" questions, English and German.
// The group is the part that names the feature.
// For "how do I ..." the verb stays in the group: "revert root patches" names
// the button, while words like "turn on" or "enable" are dropped as STOP words.
const QUESTION_RES = [
  /\bwhere\s+(?:is|are|do|does|can|could|would|should|i)\b([^?\n]{0,150})/i,
  /\bhow\s+(?:do|can|could|should|would)\s+(?:i|you|we|one)\b([^?\n]{0,150})/i,
  /\bhow\s+to\b([^?\n]{0,150})/i,
  /\bwo\s+(?:ist|sind|finde|kann|stelle|schalte|aktiviere|deaktiviere|gibt\s+es|befindet)\b([^?\n]{0,150})/i,
  // German: the verb stays in the group ("installiere ich OpenCore"), the pronoun is a STOP word
  /\bwie\s+((?:aktiviere|deaktiviere|schalte|stelle|ändere|nutze|benutze|verwende|bekomme|starte|boote|erstelle|installiere|baue|zeige|komme|entferne|mache)\s+(?:ich|man)\b[^?\n]{0,150})/i,
  /\bwie\s+(?:kann|könnte)\s+(?:ich|man)\b([^?\n]{0,150})/i,
];
// The question is about turning something off
const OFF_RE = /\b(?:turn|switch)\s+(?:\S+\s+){0,4}?off\b|\b(?:disable|deactivate|hide|stop)\b|ausschalten|abschalten|deaktivier|\b(?:schalte|stelle)\b[^?\n]*\baus\b/i;
const COMMAND_RE = /^\s*\/where\s+([^\n]{1,150})$/im;

function stem(word) {
  return word.length > 4 && word.endsWith('s') ? word.slice(0, -1) : word;
}

// `camel`: split camelCase code names ("AutomaticUpdates"). Not for app
// names like "OpenCore", which people write as one word.
function tokens(text, { camel = false } = {}) {
  return (camel ? (text || '').replace(/([a-z])([A-Z])/g, '$1 $2') : (text || ''))
    .toLowerCase()
    .replace(/\bwi-fi\b/g, 'wifi')
    .split(/[^a-z0-9äöüß]+/)
    .filter(w => w.length >= 2 && !STOP.has(w) && !/^\d+$/.test(w))
    .map(stem);
}

function matches(word, list) {
  return list.some(t => t === word || (word.length >= 4 && t.length >= 4 && (t.startsWith(word) || word.startsWith(t))));
}

// How well one name of an entry (its label or an alias) matches the query words
function scoreName(name, desc, path, query) {
  let points = 0, hits = 0, unmatched = 0;
  for (const q of query) {
    if (name.includes(q)) { points += 3; hits++; }
    else if (matches(q, name)) { points += 2; hits++; }
    else if (matches(q, desc)) points += 1;
    else if (matches(q, path)) points += 1;
    else unmatched++;
  }
  let result = points / (3 * query.length);
  // The whole name was named
  if (name.length && name.every(l => matches(l, query))) result += 0.3;
  const share = name.length ? name.filter(l => matches(l, query)).length / name.length : 0;
  return { result, labelHits: hits, labelShare: share, unmatched };
}

// 0..1+: how well an index entry matches the query words, by its best name.
// `labelShare` is how much of that name the query names, `unmatched` how many
// query words matched nothing.
function score(entry, query, rawQuery) {
  const desc = tokens(entry.description);
  const path = tokens(entry.path.join(' '));
  const camel = entry.path.length === 0;
  const names = [entry.label, ...(entry.aliases || [])].map(n => tokens(n, { camel }));
  const best = names.map(name => scoreName(name, desc, path, query))
    .sort((a, b) => b.result - a.result || b.labelShare - a.labelShare)[0];
  if (entry.path.length === 0) {
    // An exact code name, e.g. "/where build_efi"; otherwise the app's own
    // windows and settings come before code
    const name = entry.label.split('.').pop().toLowerCase().replace(/^_+/, '');
    const exact = rawQuery.toLowerCase().split(/[^\w.]+/).some(w => w === name || w === entry.label.toLowerCase());
    best.result = exact ? best.result + 1 : best.result * 0.8;
  }
  return best;
}

// strict (questions asked without /where): the query has to name at least half
// of the label (all of it for a one-word query), and at most one of its words
// may match nothing
function search(index, rawQuery, { includeCode, minScore, limit, strict = false }) {
  const query = tokens(rawQuery);
  if (!query.length) return [];
  const pool = index.gui.concat(includeCode ? index.code : []);
  const ranked = pool
    .map(entry => ({ entry, ...score(entry, query, rawQuery) }))
    .filter(r => r.labelHits > 0 && r.result >= minScore)
    // A one-word question ("how do I update?") only counts when it is the whole label
    .filter(r => !strict || (r.labelShare >= (query.length === 1 ? 1 : 0.5) && r.unmatched <= (query.length >= 3 ? 1 : 0)))
    .sort((a, b) => b.result - a.result);
  if (!ranked.length) return [];
  // Keep only answers close to the best one
  const cutoff = ranked[0].result * 0.75;
  const seen = new Set();
  return ranked
    .filter(r => r.result >= cutoff)
    // The same button can be listed in two windows that lead to each other
    .filter(r => !seen.has(r.entry.label.toLowerCase()) && seen.add(r.entry.label.toLowerCase()))
    .slice(0, limit);
}

// The query as an inline code span, where nothing in it can turn into markup or a mention
function quote(rawQuery) {
  return '`' + rawQuery.replace(/[`\r\n]/g, ' ').trim().slice(0, 100) + '`';
}

// Answer texts. Names in the app (windows, tabs, settings, buttons) stay in
// English in both languages, since that is what the app shows.
const TEXT = {
  en: {
    mainWindow: 'Main window',
    openMain: b => `Open BridgePatcher and click ${b} in the main window.`,
    openTab: (tab, section) => `Open the ${tab} tab${section ? `, section ${section}` : ''}.`,
    click: b => `Click ${b}.`,
    tick: (b, warning) => `Tick ${b}${warning ? ' and confirm the warning that appears' : ''}. Untick it again to undo the change.`,
    untick: b => `Untick ${b}.`,
    choice: b => `Pick an option under ${b}.`,
    spin: b => `Set the number next to ${b}.`,
    notes: { conditional: 'only shown on Macs it applies to', experimental_tab: 'this tab is only shown with **Enable Experimental Features** on (Settings → App)' },
    note: n => `_Note: ${n}._`,
    source: 'source',
    whereTitle: q => `Where to find ${q} in BridgePatcher`,
    others: 'Other matches:',
    line: n => `line ${n}`,
    nothing: q => `🔎 Nothing in BridgePatcher matches ${q}. Try other words, for example the name shown next to the checkbox or button.`,
    footerAuto: '_Answered automatically from the patcher\'s source. If this isn\'t what you were looking for, just say so; you can also ask again with `/where <what you\'re looking for>`._',
    footer: '_Found in the patcher\'s source. Settings marked "only shown on Macs it applies to" don\'t appear on every model._',
  },
  de: {
    mainWindow: 'Hauptfenster',
    openMain: b => `BridgePatcher öffnen und im Hauptfenster auf ${b} klicken.`,
    openTab: (tab, section) => `Den Tab ${tab} öffnen${section ? `, Abschnitt ${section}` : ''}.`,
    click: b => `Auf ${b} klicken.`,
    tick: (b, warning) => `${b} anhaken${warning ? ' und die Warnung bestätigen, die erscheint' : ''}. Zum Rückgängigmachen den Haken wieder entfernen.`,
    untick: b => `Den Haken bei ${b} entfernen.`,
    choice: b => `Unter ${b} eine Option wählen.`,
    spin: b => `Die Zahl neben ${b} einstellen.`,
    notes: { conditional: 'wird nur auf Macs angezeigt, für die sie gilt', experimental_tab: 'dieser Tab erscheint nur, wenn **Enable Experimental Features** an ist (Settings → App)' },
    note: n => `_Hinweis: ${n}._`,
    source: 'Quellcode',
    whereTitle: q => `Wo ${q} in BridgePatcher zu finden ist`,
    others: 'Weitere Treffer:',
    line: n => `Zeile ${n}`,
    nothing: q => `🔎 In BridgePatcher passt nichts zu ${q}. Andere Wörter versuchen, zum Beispiel den Namen neben dem Häkchen oder Knopf.`,
    footerAuto: '_Automatisch aus dem Quellcode des Patchers beantwortet. Falls das nicht gemeint war, einfach Bescheid geben; mit `/where <Suchbegriff>` lässt sich auch noch einmal fragen._',
    footer: '_Aus dem Quellcode des Patchers. Einstellungen mit dem Hinweis „nur auf Macs, für die sie gilt“ erscheinen nicht auf jedem Modell._',
  },
};

// The path with "Main window" in the answer's language
function pathText(entry, t) {
  return entry.path.map((p, i) => (i === 0 ? t.mainWindow : p)).join(' → ');
}

// Step-by-step instructions for a window, setting or button
function steps(entry, { lib, off, lang }) {
  const t = TEXT[lang];
  const bold = x => `**${lib.escapeText(x, 80)}**`;
  const [, window, ...rest] = entry.path;
  const list = [];
  if (!window) {
    list.push(t.openMain(bold(entry.label)));
  } else {
    list.push(t.openMain(bold(window)));
    if (entry.control) {
      // Settings windows: tab, then section
      const [tab, section] = rest;
      if (tab) list.push(t.openTab(bold(tab), section ? bold(section) : ''));
    } else {
      // Other windows: each step is a button that opens the next one
      for (const button of rest) list.push(t.click(bold(button)));
    }
  }
  const label = bold(entry.label);
  if (entry.control === 'checkbox') {
    // "Turn Off Auto Updates" is ticked to turn something off
    const inverted = /^(turn off|disable|hide)\b/i.test(entry.label);
    list.push((inverted ? off : !off) ? t.tick(label, entry.warning) : t.untick(label));
  } else if (entry.control === 'choice') {
    list.push(t.choice(label));
  } else if (entry.control === 'spinctrl') {
    list.push(t.spin(label));
  } else if (window) {
    list.push(t.click(label));
  }
  // One step, or a list of steps
  const after = entry.after && (entry.after[lang] || entry.after.en);
  if (after) list.push(...[].concat(after));
  return list.map((step, i) => `${i + 1}. ${step}`);
}

function format(results, { lib, thread, context, rawQuery, auto, off, lang }) {
  const t = TEXT[lang];
  const blob = file => `https://github.com/${thread.owner}/${thread.repo}/blob/${context.sha}/${file}`;
  const source = entry => `[${t.source}](${blob(entry.file)}#L${entry.line})`;
  const lines = [];
  const [best, ...others] = results.map(r => r.entry);

  if (best.path.length) {
    lines.push(`🔎 **${lib.escapeText(best.label, 80)}**: ${pathText(best, t)}`, '');
    if (best.description) lines.push(`> ${lib.escapeText(best.description, 300)}`, '');
    lines.push(...steps(best, { lib, off, lang }));
    for (const note of best.notes) lines.push('', t.note(t.notes[note] || note));
    lines.push('', source(best));
  } else {
    lines.push(`🔎 **${t.whereTitle(quote(rawQuery))}**`, '');
  }

  const list = best.path.length ? others : [best, ...others];
  if (list.length) {
    if (best.path.length) lines.push('', t.others);
    for (const entry of list) {
      if (entry.path.length) {
        lines.push(`- **${lib.escapeText(entry.label, 80)}**: ${pathText(entry, t)} · ${source(entry)}`);
      } else {
        lines.push(`- \`${entry.label}\` (${entry.kind}): [\`${entry.file}\` ${t.line(entry.line)}](${blob(entry.file)}#L${entry.line})` +
          (entry.description ? `: ${lib.escapeText(entry.description, 200)}` : ''));
      }
    }
  }
  lines.push('', auto ? t.footerAuto : t.footer);
  return lines.join('\n');
}

module.exports = {
  name: 'Where is ... in the patcher?',
  events: ['issues.opened', 'issue_comment.created', 'discussion.created', 'discussion_comment.created'],
  search,
  async run({ thread, facts, lib, core, context, state }) {
    const index = facts.index;
    if (!index) { core.info('No feature index'); return; }
    const text = thread.comment ? (thread.comment.body || '') : `${thread.title}\n${thread.body}`;
    const id = thread.comment ? thread.comment.id : 'post';
    const marker = `<!-- self-service-where:${id} -->`;

    const lang = lib.language(text);
    const command = text.match(COMMAND_RE);
    if (command) {
      const rawQuery = command[1].trim();
      const results = search(index, rawQuery, { includeCode: true, minScore: 0.3, limit: 5 });
      const body = results.length
        ? format(results, { lib, thread, context, rawQuery, auto: false, off: OFF_RE.test(rawQuery), lang })
        : TEXT[lang].nothing(quote(rawQuery));
      await thread.postOnce(marker, `${marker}\n${body}`);
      return;
    }

    // Questions asked on their own (not maintainer comments): only clear matches, and only
    // when a known-issues entry hasn't already answered (e.g. "how do I reset NVRAM?")
    if (state.answered) { core.info('Already answered as a known issue'); return; }
    if (thread.maintainerComment) { core.info('Comment by a maintainer - skipping'); return; }
    if (thread.labelNames().includes('bot-ignore')) { core.info('bot-ignore label - skipping'); return; }
    for (const re of QUESTION_RES) {
      const m = text.match(re);
      if (!m) continue;
      // "where can I find the verbose option" -> "verbose option"
      const rawQuery = m[1].trim()
        .replace(/^(i|we|you|man|ich)\s+(find|get|see|turn|set|change|enable|disable|finden|einstellen)?\s*/i, '')
        .replace(/^(turn|switch)?\s*(on|off)\s+/i, '')
        .replace(/^(\S+)\s+(ich|man)\s+/i, '$1 ')
        .replace(/^(the|die|der|das|den)\s+/i, '');
      const results = search(index, rawQuery, { includeCode: false, minScore: 0.6, limit: 3, strict: true });
      if (!results.length) { core.info(`No clear match for "${rawQuery}"`); return; }
      core.info(`Answering "${rawQuery}" with ${results[0].entry.label}`);
      const off = OFF_RE.test(m[0]);
      await thread.postOnce(marker, `${marker}\n${format(results, { lib, thread, context, rawQuery, auto: true, off, lang })}`);
      return;
    }
    core.info('No "where" or "how" question found');
  },
};
