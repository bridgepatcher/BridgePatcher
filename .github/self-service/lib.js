// Shared helpers for the self-service rules (see README.md in this folder).
//
// Everything a rule reads from the issue, discussion or comment is untrusted
// text: it is only matched with regular expressions and put into comments,
// never run or used to build a command.

const MAINTAINER = ['OWNER', 'MEMBER', 'COLLABORATOR'];

// Issue forms render fields as "### Heading\n\nvalue"
function section(body, headingRe, { strip = false } = {}) {
  for (const part of (body || '').split(/^###\s+/m).slice(1)) {
    const nl = part.indexOf('\n');
    if (nl === -1) continue;
    if (headingRe.test(part.slice(0, nl))) {
      const value = part.slice(nl + 1);
      return (strip ? value.replace(/[`*_>]/g, '') : value).trim();
    }
  }
  return null;
}

// ---- Report classification (shared by the "ask for ..." rules) -----------

const SECURITY_TYPE_RE = /security|vulnerab|sicherheitsl|malicious|malware|bösartig|typosquat|tippfehler|fork/i;
const MALICIOUS_RE = /\b(typo-?squat\w*|phishing|malware|malicious|impersonat\w*|homoglyph\w*|look-?alike (site|domain|repo\w*)|fake (site|website|domain|download|repo\w*|copy)|scam\w*|bösartig\w*|tippfehler-?\w*|gefälscht\w*)\b/i;
const SECURITY_RE = /\b(security|vulnerab\w*|cve-\d{4}-\d+|ghsa-[\w-]+|exploit\w*|rce|remote code execution|code injection|command injection|privilege escalation)\b/i;
const SUGGEST_RE = /\b(suggest\w*|feature request|request(ing)? (a |an |the )?(feature|change|option)|would be (nice|great|cool|awesome)|(could|can) you (please )?add|please add|propos(e|al|ing)|vorschlag\w*|vorschlagen|wäre (schön|toll|cool|super))\b|bitte hinzufügen/i;
const SUGGEST_TITLE_RE = /\b(icons?|logos?|artwork|wallpapers?|themes?|design|mockup|features?|ideas?|idee|improvements?|verbesserung\w*|changes?|enhancements?|translations?)\b|änderung|übersetzung/i;
const PROBLEM_RE = /\b(bug|panic\w*|crash\w*|boot\w*|freez\w*|froze|hang(s|ing)?|hängt|stuck|error\w*|fehler\w*|fail\w*|broken|kaputt|missing|fehlt|not (working|showing|loading)|(doesn'?t|does not|won'?t|will not|can'?t|cannot) (work|boot|start|install|open|load|show)|black screen|kext|kernel)\b/i;
// Titles like "Add ...", "Change ...", "[Feature] ..." are requests even if they mention booting etc.
const REQUEST_TITLE_RE = /^\s*\[(feature|suggestion|request|idea|vorschlag)\]|^\s*(add|change|make|allow|improve|implement|replace|rename|support for|option to|füge|ergänze|ändere)\b/i;
// Announcements / notices / PSAs written without the form
const ANNOUNCE_RE = /\b(announcements?|psa|heads[- ]up|notice|important (info|information|update)|hi (everyone|all)|hello (everyone|all)|everyone who|all users|to all|switch (back )?to|update (source|channel)|ankündigung|hinweis|an alle|wichtige info\w*)\b/i;
const HACKINTOSH_RE = /\b(hackintosh\w*|hackintosch|hackbook|non[- ]apple (pc|hardware|machine)|not an? (real|genuine) mac|custom[- ]built pc|amd hackintosh)\b/i;

// What kind of report an issue is, from the reporter's own text. The form's
// own headings say "malicious forks, typosquatting sites or security
// vulnerabilities", so they are left out before matching.
function classifyReport(title, body) {
  const userBody = (body || '').split('\n').filter(l => !/^###\s/.test(l)).join('\n');
  const userText = `${title}\n${userBody}`;
  const issueText = `${title}\n${body || ''}`;
  const usedForm = /^###\s+(mac model|mac-modell|issue type|typ fehler)/im.test(body || '');
  const issueType = section(body, /issue type|typ fehler/i, { strip: true });
  const isSecurity = usedForm
    ? (!!issueType && SECURITY_TYPE_RE.test(issueType)) || MALICIOUS_RE.test(userText)
    : SECURITY_RE.test(userText) || MALICIOUS_RE.test(userText);
  const isSuggestion = usedForm
    ? !!issueType && /suggestion|empfehlung|feature/i.test(issueType)
    : SUGGEST_RE.test(issueText) || REQUEST_TITLE_RE.test(title) || (SUGGEST_TITLE_RE.test(title) && !PROBLEM_RE.test(issueText));
  const isAnnouncement = !usedForm && ANNOUNCE_RE.test(userText) && !PROBLEM_RE.test(userText);
  return {
    userText, issueText, usedForm, issueType, isSecurity, isSuggestion, isAnnouncement,
    isProblem: PROBLEM_RE.test(userText),
    isHackintosh: HACKINTOSH_RE.test(userText),
  };
}

// ---- Status summaries -----------------------------------------------------

// A status summary / tracker post (for example "Active bugs", "Hardware
// verification gaps" with links to a dozen issues) lists other people's
// problems. It is not a report or a question of its own, so no rule answers it
// (discussion #1126: the AppleKeyStore notice answered a T2 status summary).
// Kept in sync with is_status_summary() in .github/scripts/t2_status_bot.py.
const REF_RE = /(?:^|[^\w&/])#(\d{1,6})\b|\/(?:issues|pull|discussions)\/(\d{1,6})\b/g;
function isStatusSummary(text) {
  const t = text || '';
  if (t.length < 800) return false;
  const refs = new Set([...t.matchAll(REF_RE)].map(m => m[1] || m[2]));
  const headings = (t.match(/^\s{0,3}#{1,6}\s+\S/gm) || []).length;
  // "- **Topic (#123):**" items
  const boldItems = (t.match(/^\s*[-*]\s+\*\*[^*\n]+\*\*/gm) || []).length;
  return refs.size >= 10 || (refs.size >= 6 && (headings >= 2 || boldItems >= 4));
}

// ---- Versions -------------------------------------------------------------

const VERSION_RE = /(?<![\d.])\d+\.\d+\.\d+\.\d+(?:\.\d+)?s?(?![\d.])/g;

function versionsIn(text) {
  return [...(text || '').matchAll(VERSION_RE)].map(m => m[0]);
}

// The patcher version a user most likely means: one right after
// "Patcher", the old app name or "version", otherwise the first 4-part version.
function preferredVersion(text) {
  const near = (text || '').match(/(?:patcher(?:\s+t2)?|oclp(?:-t2)?|version)[^\d\n]{0,20}(\d+\.\d+\.\d+\.\d+)/i);  // branding: keep - what users write
  if (near) return near[1];
  const any = (text || '').match(/\b(\d+\.\d+\.\d+\.\d+)\b/);
  return any ? any[1] : null;
}

function isOlder(a, b) {
  const pa = a.replace(/s$/, '').split('.').map(Number);
  const pb = b.replace(/s$/, '').split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || 0, y = pb[i] || 0;
    if (x !== y) return x < y;
  }
  return false;
}

// "de" when a text is clearly German, otherwise "en". Counts common words of
// each language; umlauts and ß count for German.
const DE_WORDS = /\b(ich|wie|wo|nicht|und|der|die|das|den|dem|ist|mein|meine|meinen|kann|welche|welcher|taste|ein|eine|einen|mit|auf|für|zum|zur|man|bitte|danke|geht|funktioniert|starten|zurücksetzen|aktiviere|finde|komme|bekomme|schalte|wird|habe|hat)\b/gi;
const EN_WORDS = /\b(i|how|where|the|is|my|and|can|which|key|to|do|does|not|with|on|for|it|please|thanks|works?|start|reset|enable|find|get|turn|have|has)\b/gi;
function wordCounts(text) {
  const t = text || '';
  return {
    de: (t.match(DE_WORDS) || []).length + 2 * (t.match(/[äöüß]/gi) || []).length,
    en: (t.match(EN_WORDS) || []).length,
  };
}
function language(text) {
  const { de, en } = wordCounts(text);
  return de >= 2 && de > en ? 'de' : 'en';
}

// Keeps text from a user from turning into markup or mentions in a bot comment
function escapeText(s, max = 300) {
  return String(s ?? '').replace(/[|`<>\[\]\\*_]/g, c => '&#' + c.charCodeAt(0) + ';')
    .replace(/@/g, '@​').replace(/\s+/g, ' ').slice(0, max);
}

// ---- Thread helpers -------------------------------------------------------

// Wraps the triggering issue or discussion so rules don't need to care which
// one it is. Comments are fetched once and shared by all rules.
function makeThread({ github, context, core }) {
  const { owner, repo } = context.repo;
  const p = context.payload;
  const isDiscussion = context.eventName.startsWith('discussion');
  const data = isDiscussion ? p.discussion : p.issue;
  const comment = p.comment || null;
  const number = data.number;
  let cache = null;
  let discussionId = null;

  async function comments() {
    if (cache) return cache;
    if (isDiscussion) {
      const q = await github.graphql(`query($owner: String!, $repo: String!, $number: Int!) {
        repository(owner: $owner, name: $repo) { discussion(number: $number) { id
          comments(last: 100) { nodes { id body createdAt author { __typename login }
            replies(last: 100) { nodes { id body createdAt author { __typename login } } } } } } } }`, { owner, repo, number });
      discussionId = q.repository.discussion.id;
      // Same shape and order as REST issue comments, as far as the rules use them. The
      // replies too: most of the bot's own answers are replies (see replyToId())
      const all = q.repository.discussion.comments.nodes.flatMap(c => [c, ...c.replies.nodes]);
      all.sort((a, b) => a.createdAt.localeCompare(b.createdAt));
      cache = all.map(c => ({
        id: c.id, body: c.body,
        user: { login: c.author ? c.author.login : '', type: c.author && c.author.__typename === 'Bot' ? 'Bot' : 'User' },
      }));
    } else {
      cache = await github.paginate(github.rest.issues.listComments, { owner, repo, issue_number: number, per_page: 100 });
    }
    return cache;
  }

  async function findMarker(marker, { botOnly = false } = {}) {
    return (await comments()).find(c => (!botOnly || (c.user && c.user.type === 'Bot')) && (c.body || '').includes(marker));
  }

  // In the language of the person it answers (see translate.js)
  const localized = body => require('./translate.js').reply(body, p.reply_language, core);

  // Where an answer to a comment in a discussion belongs: in the same thread. GitHub only
  // takes a top-level comment here, so a reply is answered below the comment it replies to.
  // null when the discussion itself is answered.
  async function replyToId() {
    if (!comment) return null;
    const { node } = await github.graphql(`query($id: ID!) {
      node(id: $id) { ... on DiscussionComment { id replyTo { id } } } }`, { id: comment.node_id });
    return node.replyTo ? node.replyTo.id : node.id;
  }

  async function post(english) {
    await comments();
    const body = await localized(english);
    if (isDiscussion) {
      const r = await github.graphql(`mutation($id: ID!, $body: String!, $replyTo: ID) {
        addDiscussionComment(input: { discussionId: $id, body: $body, replyToId: $replyTo }) { comment { id } } }`,
      { id: discussionId, body, replyTo: await replyToId() });
      cache.push({ id: r.addDiscussionComment.comment.id, body, user: { login: 'github-actions[bot]', type: 'Bot' } });
    } else {
      const r = await github.rest.issues.createComment({ owner, repo, issue_number: number, body });
      cache.push(r.data);
    }
  }

  // Posts the comment unless one with the marker is already there
  async function postOnce(marker, body, opts = {}) {
    if (await findMarker(marker, opts)) { core.info(`Already posted (${marker})`); return false; }
    await post(body);
    return true;
  }

  // Creates or updates the comment with the marker (issues only)
  async function upsert(marker, body) {
    const existing = await findMarker(marker, { botOnly: true });
    if (!existing) return post(body);
    if (existing.body === body || existing.body.includes(require('./translate.js').sourceMarker(body))) return;
    await github.rest.issues.updateComment({ owner, repo, comment_id: existing.id, body: await localized(body) });
  }

  async function remove(marker) {
    const existing = await findMarker(marker, { botOnly: true });
    if (!existing || isDiscussion) return;
    await github.rest.issues.deleteComment({ owner, repo, comment_id: existing.id });
    cache = cache.filter(c => c.id !== existing.id);
  }

  const labelNames = () => (data.labels || []).map(l => (typeof l === 'string' ? l : l.name));

  // Labels are only used on issues. Missing labels are created with the
  // given colour and description.
  async function addLabels(labels, { color = 'ededed', description = '' } = {}) {
    if (isDiscussion || !labels.length) return;
    for (const name of labels) {
      try {
        await github.rest.issues.getLabel({ owner, repo, name });
      } catch (e) {
        if (e.status !== 404) throw e;
        await github.rest.issues.createLabel({ owner, repo, name, color, description }).catch(() => {});
      }
    }
    try {
      await github.rest.issues.addLabels({ owner, repo, issue_number: number, labels });
      data.labels = [...(data.labels || []), ...labels.map(name => ({ name }))];
    } catch (e) {
      core.warning(`Could not add labels ${labels.join(', ')}: ${e.message}`);
    }
  }

  async function removeLabel(name) {
    if (isDiscussion || !labelNames().some(l => l.toLowerCase() === name.toLowerCase())) return;
    await github.rest.issues.removeLabel({ owner, repo, issue_number: number, name }).catch(() => {});
    data.labels = (data.labels || []).filter(l => (typeof l === 'string' ? l : l.name).toLowerCase() !== name.toLowerCase());
  }

  async function close(reason = 'not_planned') {
    if (isDiscussion || data.state !== 'open') return;
    await github.rest.issues.update({ owner, repo, issue_number: number, state: 'closed', state_reason: reason });
    data.state = 'closed';
  }

  return {
    owner, repo, isDiscussion, data, comment, number,
    title: data.title || '', body: data.body || '',
    isPullRequest: !isDiscussion && !!data.pull_request,
    // Who triggered this: the comment's author, or the post's author
    actor: comment ? comment.user : data.user,
    actorAssociation: comment ? comment.author_association : data.author_association,
    actorIsMaintainer: MAINTAINER.includes(comment ? comment.author_association : data.author_association),
    // Maintainers' comments are usually answers to others, so question rules skip
    // them. A new issue or discussion that asks a question is answered from anyone.
    maintainerComment: !!comment && MAINTAINER.includes(comment.author_association),
    authorIsMaintainer: MAINTAINER.includes(data.author_association),
    commentByAuthor: !!comment && !!data.user && comment.user.login === data.user.login,
    labelNames, comments, findMarker, post, postOnce, upsert, remove, addLabels, removeLabel, close,
    releasesUrl: `https://github.com/${owner}/${repo}/releases`,
  };
}

// The "please add ..." rules only look at open issues, and only at comments
// by the issue's author (other people's comments aren't about this report).
function askEligible(thread) {
  return !thread.isDiscussion && thread.data.state === 'open' &&
    thread.data.user && thread.data.user.type !== 'Bot' &&
    (!thread.comment || thread.commentByAuthor);
}

// Everything the issue's author wrote: title, body and their comments
async function authorText(thread) {
  const login = thread.data.user.login;
  return (await thread.comments()).filter(c => c.user && c.user.login === login).map(c => c.body || '').join('\n');
}

// The person's own words: no quotes of others, form headings or comments, and no
// code unless keepCode is set
function ownWords(text, { keepCode = false } = {}) {
  let own = (text || '').replace(/<!--[\s\S]*?-->/g, '');
  if (!keepCode) own = own.replace(/```[\s\S]*?(?:```|$)/g, '');
  return own.split('\n').filter(l => !/^\s*(?:>|###\s)/.test(l)).join('\n');
}

// A comment without the lines it quotes: those are someone else's words, and were
// checked when that person posted them
const withoutQuotes = text => (text || '').split('\n').filter(l => !/^\s*>/.test(l)).join('\n').trim();

// A contributor who talks to somebody else is helping them. Their steps and questions
// ("can you boot Sequoia?", "how to reset NVRAM") aren't about their own Mac.
function isHelping(thread) {
  const { comment, actor } = thread;
  if (!comment || thread.isPullRequest || thread.actorAssociation !== 'CONTRIBUTOR') return false;
  const mentions = [...(comment.body || '').matchAll(/(?<![\w/`])@([a-z\d](?:[a-z\d-]*[a-z\d])?)/gi)].map(m => m[1].toLowerCase());
  return mentions.some(name => name !== actor.login.toLowerCase());
}

// Everything the person who triggered this wrote in the thread, oldest first, or
// null when the rules that look at each person on their own (panic log, printer)
// don't apply to them
async function personsMessages(thread, core) {
  const { actor, comment, data } = thread;
  if (thread.isPullRequest || !actor || actor.type === 'Bot' || thread.actorIsMaintainer) return null;
  // Contributors commenting on someone else's issue are helping, not reporting (#1113)
  if (comment && !thread.commentByAuthor && thread.actorAssociation === 'CONTRIBUTOR') { core.info('Skipped: contributor helping'); return null; }
  if (data.state && data.state !== 'open') { core.info('Skipped: closed'); return null; }

  const labels = thread.labelNames().map(l => l.toLowerCase());
  const SKIP_LABELS = ['bot-ignore', 'security', 'vulnerability', 'enhancement', 'feature request', 'documentation', 'announcement'];
  if (labels.some(l => SKIP_LABELS.includes(l))) { core.info('Skipped: skip label'); return null; }
  if (isStatusSummary(comment ? (comment.body || '') : `${thread.title}\n${thread.body}`)) return null;
  const report = classifyReport(thread.title, thread.body);
  if (report.isSecurity || (report.usedForm && report.isSuggestion)) { core.info('Skipped: not a problem report'); return null; }

  const all = await thread.comments();
  const messages = all.filter(c => c.user && c.user.login === actor.login).map(c => c.body || '');
  if (data.user && data.user.login === actor.login) messages.unshift(`${thread.title}\n${thread.body}`);
  // Not in the list if it's older than the newest 100
  if (comment && !messages.includes(comment.body || '')) messages.push(comment.body || '');
  return messages;
}

// Asks for the missing details, or removes an earlier request once nothing is missing
async function askOrCleanUp(thread, core, { marker, label, lines, reason }) {
  if (!lines) {
    await thread.remove(marker);
    await thread.removeLabel(label);
    core.info(reason);
    return;
  }
  await thread.upsert(marker, [marker, ...lines].join('\n'));
  if (!thread.labelNames().map(l => l.toLowerCase()).includes(label)) await thread.addLabels([label]);
}

module.exports = {
  askEligible, authorText, ownWords, withoutQuotes, isHelping, personsMessages, askOrCleanUp, language, wordCounts, isStatusSummary,
  MAINTAINER, section, classifyReport, versionsIn, preferredVersion, isOlder, escapeText, makeThread,
  SECURITY_RE, HACKINTOSH_RE, PROBLEM_RE,
};
