// Answers problems from the website's troubleshooting pages, questions from its FAQ, and
// hardware problems (heat, battery, speakers, fans, failing graphics) from troubleshooting.json.
//
// Everyone gets each answer at most once per thread, and several matching topics go into one
// comment. Answers can differ by Mac ("variants"), so a T2 Mac isn't told to install root
// patches. For batteries the rule asks for the cycle count first and answers once it's there.
// For a noise that could be a fan or a speaker, it explains how to tell and answers the reply.
// If there's a video of it, its sound was checked before (videos(), then listen.js), and the
// answer says what it could be.

const macosSupport = require('./macos-support.js');

const MAX_TOPICS = 3;
const MAX_LINES = 70;   // A slow Mac can need a new drive and more memory

const QUESTION_RE = /\?|^\W*(?:how|what|why|where|when|which|can|could|is|are|do|does|should|will|wie|was|warum|wieso|wo|wann|welche\w*|kann|ist|soll|geht|gibt)\b|\b(?:how (?:do|can|to)|wie (?:kann|man))\b/i;
// "it's fixed now", but not "still not fixed"
const SOLVED_RE = /(?<!\b(?:not|n['’]t|nicht|never|isn['’]t)\s+(?:\w+\s+)?)\b(?:solved|fixed|resolved|works? (?:now|again)|working (?:now|again)|gelöst|behoben|(?:funktioniert|geht|läuft) (?:jetzt|wieder|nun))\b/i;
const T2_RE = /(?<!\b(?:non|not|no|without|nicht|kein|keinen|ohne)[\s-](?:an? |einen? )?)\bt2\b/i;

// "doesn't cause the CPU to overheat", "I'm not trying to disable the GPU": the opposite of the
// problem. Not "I don't know why my Mac is slow" or "won't boot and has no sound".
const NEGATED_RE = /\b(?:not|never|without|no longer|\w+n['’]t|nicht|nie|ohne|kein\w*)(?:\s+(?!(?:know|sure|understand|see|why|because|if|when|since|but|and|or|only|just|weiß|weil|warum|wenn|aber|und|oder|nur)\b)[\p{L}\d'’-]+){0,5}\s+$/iu;
// For topics that people also mention when all is well ("iPhone Mirroring works")
const TROUBLE_RE = /\b(?:not|never|no|nothing|\w+n['’]t|cannot|unable|without|broke\w*|fail\w*|error\w*|issue\w*|problem\w*|bugs?|bugg?y|stuck|missing|stopped|crash\w*|hangs?|nicht|nie|nichts|kein\w*|fehl\w*|kaputt|geht nur|hängt)\b/i;

const any = (list, text) => (list || []).some(re => new RegExp(re, 'iu').test(text));
// Does the text report it, instead of ruling it out?
const reports = (list, text) => (list || []).some(re => [...text.matchAll(new RegExp(re, 'giu'))]
  .some(m => !NEGATED_RE.test(text.slice(Math.max(0, m.index - 100), m.index).split(/[\n.,;:!?()]/).pop())));
const sentences = text => text.split(/\n|(?<=[.?!])\s+/);
const marker = (id, login) => `<!-- troubleshoot:${id}:${login.toLowerCase()} -->`;

// ---- The Mac ------------------------------------------------------------------

// { models, t2 }: the models it could be, and whether it has a T2 chip (null: unknown)
function findMac(text, macs) {
  let models = macosSupport.models(text, macs);
  // "MacBook Pro 2011 15 inch"
  const size = models.length > 1 && text.match(/\b(1[1-7]|2[0147](?:[.,]5)?)\s?(?:["”″]|-?\s?(?:inch|zoll)\b)/i);
  if (size) {
    const fits = models.filter(id => macs[id].name.includes(`${size[1].replace(',', '.')}-inch`));
    if (fits.length) models = fits;
  }
  const chips = [...new Set(models.map(id => macs[id].t2))];
  return { models, t2: chips.length === 1 ? chips[0] : (T2_RE.test(text) || null) };
}

// The person's Mac from the first text that names one. Without a model, "T2" somewhere is
// still enough to know that.
function macOf(texts, macs) {
  const all = texts.map(text => findMac(text, macs));
  return all.find(m => m.models.length) || all.find(m => m.t2 !== null) || { models: [], t2: null };
}

const fits = (re, models, how) => models.length > 0 && models[how](id => new RegExp(`^(?:${re})$`).test(id));

function forThisMac(topic, mac, text, macs) {
  // Can BridgePatcher install anything on it?
  if (topic.supported && mac.models.length && !mac.models.some(id => macs[id].supported)) return false;
  if (topic.mac === 't2' && mac.t2 !== true) return false;
  if (topic.mac === 'not_t2' && mac.t2 === true) return false;
  if (!topic.models || fits(topic.models, mac.models, 'some')) return true;
  if (topic.text && new RegExp(topic.text, 'iu').test(text)) return true;
  return !topic.required && !mac.models.length;
}

// The first variant for this Mac, -1: the general answer. It must fit every model it could be.
function pickVariant(topic, mac) {
  for (const [i, v] of (topic.variants || []).entries()) {
    if (v.mac ? mac.t2 === true : fits(v.models, mac.models, 'every')) return i;
    if (v.models && fits(v.models, mac.models, 'some')) return -1;
  }
  return -1;
}

// ---- Batteries ----------------------------------------------------------------

const NUMBER = '(\\d{1,2}[.,]\\d{3}|\\d{1,5})(?![\\d%])';
const CYCLES = [
  new RegExp(`(?<![\\d.,])${NUMBER}\\s*(?:(?:charge|charging|battery|full)\\s+)?(?:cycles|ladezyklen|zyklen|ladevorgänge)\\b`, 'i'),
  new RegExp(`\\b(?:cycle count|cycles|anzahl der ladevorgänge|ladezyklen|zyklen)\\b[^\\d\\n]{0,15}${NUMBER}`, 'i'),
];
const WORN_RE = /\b(?:service (?:recommended|battery)|replace (?:now|soon)|check battery|(?:service|wartung) empfohlen|(?:bald|jetzt) (?:ersetzen|austauschen))\b|\bcondition\W{1,6}(?:poor|fair)\b/i;
const CAPACITY_RE = /\b(?:maximum capacity|battery health|maximale kapazität|batteriezustand)\b[^\d\n]{0,15}(\d{2,3})\s?%/i;
const SWOLLEN_RE = /(?<!\b(?:not|n['’]t|isn['’]t|nicht|if|falls|wenn)\s+(?:\w+\s+){0,3})\b(?:swollen|bulging|puffy|aufgebläht|aufgequollen)\b/i;

// { kind: 'ask' | 'worn' | 'ok', why, cycles, limit }. `asked`: a reply to our question, where
// a line with only a number is the count
function battery(text, mac, data, asked) {
  const hit = CYCLES.map(re => text.match(re)).find(Boolean) || (asked && text.match(/^\W*(\d{1,2}[.,]\d{3}|\d{1,5})\W*$/m));
  const cycles = hit ? Number(hit[1].replace(/[.,]/g, '')) : null;
  const special = data.limits.find(l => fits(l.models, mac.models, 'every'));
  const limit = special ? special.cycles : data.default;
  const capacity = text.match(CAPACITY_RE);
  if (SWOLLEN_RE.test(text)) return { kind: 'worn', why: 'swollen', cycles, limit };
  if (cycles !== null && cycles >= limit) return { kind: 'worn', why: 'count', cycles, limit };
  if (WORN_RE.test(text) || (capacity && Number(capacity[1]) < 80)) return { kind: 'worn', why: 'condition', cycles, limit };
  if (cycles !== null) return { kind: 'ok', why: 'ok', cycles, limit };
  return { kind: 'ask' };
}

// ---- Which topics? --------------------------------------------------------------

function matches(topic, text, whole) {
  if (any(topic.unless, text)) return false;
  if (topic.and && !topic.and.every(re => new RegExp(re, 'iu').test(whole))) return false;
  if (topic.faq) return sentences(text).some(s => QUESTION_RE.test(s) && any(topic.match, s));
  if (topic.problem) return sentences(text).some(s => (/\?/.test(s) || TROUBLE_RE.test(s)) && any(topic.match, s));
  return reports(topic.match, text);
}

// [{ topic, variant, battery }]. `text`: what's new, `whole`: with the person's own post,
// `asked(id)`: did this person get that topic's question before? `mac`: theirs, see macOf()
function find(text, whole, data, macs, asked = () => false, mac = macOf([text, whole], macs)) {
  const found = [];
  for (const topic of data.topics) {
    if (!forThisMac(topic, mac, whole, macs)) continue;
    if (topic.battery) {
      const replied = asked('battery-ask');
      if (!matches(topic, text, whole) && !replied) continue;
      const state = battery(text, mac, data.battery, replied);
      if (state.kind !== topic.battery || (replied && state.kind === 'ask')) continue;
      found.push({ topic, variant: -1, battery: state });
      continue;
    }
    const variant = pickVariant(topic, mac);
    // They answered our question about the model
    const replied = (topic.ask_model && variant >= 0 && asked(topic.id))
      || (topic.reply_to && asked(topic.reply_to) && any(topic.reply, text));
    if (replied || matches(topic, text, whole)) found.push({ topic, variant });
  }
  return undecided(found, asked);
}

// A topic with "between" asks which of those topics it is. With one of them it's clear already;
// with several, only the question is left, unless this person was asked before
function undecided(found, asked) {
  const question = found.find(f => f.topic.between);
  if (!question) return found;
  const { id, between } = question.topic;
  const causes = found.filter(f => between.includes(f.topic.id));
  if (causes.length === 1 || asked(id)) return found.filter(f => f !== question);
  return found.filter(f => !causes.includes(f));
}

// ---- Videos of a noise -----------------------------------------------------------

// A bare attachment link is a video, images are in ![]() or <img>
const VIDEO_RE = /(?<![("'=])https:\/\/github\.com\/user-attachments\/assets\/[0-9a-f-]{36}(?![\w-])/gi;
const MAX_VIDEOS = 3;   // per person and thread
const videoId = (question, url) => `${question.id}#${url.slice(-36, -28).toLowerCase()}`;

// The videos of the noise that this person didn't get an answer about yet, with what it can be
// on their Mac: { url: ['fan', 'speaker'] }
function videosOf({ found, text, data, mac, posted }) {
  const question = data.topics.find(t => t.causes);
  if (!(posted.has(question.id) ? !found.length : found.some(f => f.topic === question))) return {};
  const left = MAX_VIDEOS - [...posted].filter(id => id.startsWith(`${question.id}#`)).length;
  const urls = [...new Set(text.match(VIDEO_RE) || [])].filter(url => !posted.has(videoId(question, url)));
  const causes = Object.entries(question.causes)
    .filter(([, c]) => !(c.not_t2 && mac.t2 === true) && !(c.not_on && fits(c.not_on, mac.models, 'every'))).map(([name]) => name);
  return Object.fromEntries((left > 0 ? urls.slice(-left) : []).map(url => [url, causes]));
}

// Adds what was heard to the question about the noise, also when the video is a reply to it. The
// repair steps only follow after the test: Gemini can be sure and still wrong.
// `heard`: { url: cause } from listen.js
function withVideo(post, heard) {
  const { found, data } = post;
  const question = data.topics.find(t => t.causes);
  const urls = Object.keys(videosOf(post)).filter(url => heard && heard[url]);
  if (!urls.length) return found;
  const causes = urls.map(url => heard[url]);
  const cause = causes.find(c => question.causes[c]) || causes[0];
  return [...found.filter(f => f.topic !== question), { topic: question, variant: -1, heard: cause, videos: urls.map(url => videoId(question, url)) }];
}

// ---- The answer -----------------------------------------------------------------

const TEXT = {
  en: {
    hi: login => `Hi @${login},`,
    problem: 'this looks like something we know. Here\'s what helps:',
    question: 'here\'s the answer:',
    more: 'More details',
    end: '*If this doesn\'t help, reply with what you tried and what happened.*',
  },
  de: {
    hi: login => `Hallo @${login},`,
    problem: 'das sieht nach etwas aus, das wir kennen. Das hilft:',
    question: 'hier ist die Antwort:',
    more: 'Mehr dazu',
    end: '*Falls das nicht hilft, antworte und schreib, was du versucht hast und was passiert ist.*',
  },
};

function answer(login, found, data, lang, posted = new Set()) {
  const t = TEXT[lang];
  const lines = [t.hi(login), '', found.every(f => f.topic.faq) ? t.question : t.problem];
  for (const { topic, variant, battery: state, heard } of found) {
    let body = (variant >= 0 ? topic.variants[variant] : topic)[lang];
    if (state && state.why) {
      const why = data.battery.why[lang][state.why].replace('{cycles}', state.cycles).replace('{limit}', state.limit);
      body = body.map(line => line.replace('{why}', () => why));
    }
    // They have the test already when the video is a reply to it
    if (heard) body = posted.has(topic.id) ? [topic.heard[lang][heard]] : [topic.heard[lang][heard], '', ...body];
    lines.push('', `### ${topic.title[lang]}`, '', ...body);
    const url = (variant >= 0 && topic.variants[variant].url) || topic.url;
    if (url) lines.push('', `[${t.more}](${url[lang]})`);
  }
  if (!found.every(f => f.topic.faq)) lines.push('', t.end);
  return lines;
}

// What the person wrote, the topics that match and those they got before. Undefined: not for this rule
async function read({ thread, facts, lib, core }) {
  if (thread.maintainerComment || !thread.actor || thread.actor.type === 'Bot' || thread.labelNames().includes('bot-ignore')) return;
  // Null: a contributor who helps, a closed issue, a security report ... Maintainers only get FAQ answers
  const messages = thread.actorIsMaintainer ? null : await lib.personsMessages(thread, core);
  if (!messages && !thread.actorIsMaintainer) return;

  // Without tables: they're logs and measurements ("Battery drop | 0"), not something they report
  const own = text => lib.ownWords(text, { keepCode: true }).replace(/^\s*\|.*\|\s*$/gm, '').slice(0, 20000);
  const post = own(`${thread.title}\n${thread.body}`);
  const text = thread.comment ? own(thread.comment.body) : post;
  const whole = thread.comment && thread.commentByAuthor ? `${text}\n${post}` : text;
  if (lib.HACKINTOSH_RE.test(post) || lib.HACKINTOSH_RE.test(text)) { core.info('Skipped: Hackintosh'); return; }
  if (SOLVED_RE.test(thread.comment ? text : thread.title)) { core.info('Skipped: solved'); return; }

  const data = facts.troubleshooting;
  const macs = (facts.index && facts.index.macs) || {};
  const login = thread.actor.login;
  const posted = new Set();
  for (const c of await thread.comments()) {
    if (!c.user || c.user.type !== 'Bot') continue;
    for (const m of (c.body || '').matchAll(/<!-- troubleshoot:([\w#-]+):([\w-]+) -->/g)) if (m[2] === login.toLowerCase()) posted.add(m[1]);
  }

  // They may have named their Mac earlier in the thread
  const mac = macOf([text, whole, ...(messages || []).map(own).reverse()], macs);
  const found = find(text, whole, data, macs, i => posted.has(i), mac).filter(f => !thread.actorIsMaintainer || f.topic.faq);
  return { thread, text, whole, data, mac, posted, found };
}

async function run({ thread, facts, lib, core, state }) {
  const post = await read({ thread, facts, lib, core });
  if (!post) return;
  const { text, whole, data, posted } = post;
  const login = thread.actor.login;
  // A variant of a topic that asks for the model is a new answer, any other one isn't
  const id = f => (f.topic.ask_model && f.variant >= 0 ? `${f.topic.id}#${f.variant}` : f.topic.id);
  let found = thread.actorIsMaintainer ? post.found : withVideo(post, facts.noiseVideos);
  // Another rule answered the question, but maybe only whether it works, not how
  if (state.answered) found = found.filter(f => !f.topic.faq || f.topic.always);
  if (!found.length) { core.info('Nothing from the troubleshooting pages or the FAQ'); return; }
  state.answered = true;
  found = found.filter(f => !posted.has(id(f)) || f.heard);
  const picked = [];
  let lines = 0;
  for (const f of found) {
    const length = (f.variant >= 0 ? f.topic.variants[f.variant] : f.topic).en.length;
    if (picked.length && (picked.length === MAX_TOPICS || lines + length > MAX_LINES)) continue;
    picked.push(f);
    lines += length;
  }
  if (!picked.length) { core.info('Already answered'); return; }
  const own = text.replace(VIDEO_RE, '').trim();
  // A short reply ("A", "523") doesn't show the language, the person's own post does
  await thread.post([...picked.flatMap(f => [id(f), ...(f.videos || [])]).map(i => marker(i, login)),
    ...answer(login, picked, data, lib.language(own.length < 40 ? whole : text), posted)].join('\n'));
  core.info(`Answered: ${picked.map(id).join(', ')}`);
}

module.exports = {
  name: 'Troubleshooting and FAQ',
  events: [
    'issues.opened', 'issues.edited', 'issue_comment.created', 'issue_comment.edited',
    'discussion.created', 'discussion.edited', 'discussion_comment.created',
  ],
  run,
  // Called by the workflow before the answer: which videos have to be listened to?
  async videos({ github, context, core, facts }) {
    const lib = require('../lib.js');
    const post = await read({ thread: lib.makeThread({ github, context, core }), facts, lib, core });
    return post && !post.thread.actorIsMaintainer ? videosOf(post) : {};
  },
  find, findMac, macOf, battery, answer,
};
