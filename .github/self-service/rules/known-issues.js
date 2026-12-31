// Answers known issues and questions from .github/self-service/known-issues.json.
//
// Each entry says when it applies (regular expressions and version checks)
// and what to reply. Adding a known issue only needs a new entry there, no
// new workflow. See README.md in .github/self-service for the format.

const DEFAULT_EVENTS = [
  'issues.opened', 'issues.edited', 'issues.reopened',
  'issue_comment.created', 'issue_comment.edited',
  'discussion.created', 'discussion.edited', 'discussion_comment.created',
];

// Evaluates one condition. `state.version` is set by the version conditions
// so the reply can name the version it found.
function test(cond, texts, lib, state) {
  if (cond.all) return cond.all.every(c => test(c, texts, lib, state));
  if (cond.any) return cond.any.some(c => test(c, texts, lib, state));
  if (cond.not) return !test(cond.not, texts, lib, state);
  if (cond.regex !== undefined) {
    return new RegExp(cond.regex, cond.flags ?? 'i').test(texts[cond.in || 'text'] || '');
  }
  if (cond.version_in) {
    const wanted = new Set(cond.version_in.map(v => v.toLowerCase()));
    const hit = lib.versionsIn(texts[cond.in || 'text']).find(v => wanted.has(v.toLowerCase()));
    if (hit) state.version = hit;
    return !!hit;
  }
  if (cond.version_below) {
    // The version in the triggering text, else the one in the post
    const version = lib.preferredVersion(texts.text) || lib.preferredVersion(texts.post);
    if (!version) return cond.if_unknown ?? false;
    state.version = version;
    return lib.isOlder(version, cond.version_below);
  }
  throw new Error(`Unknown condition: ${JSON.stringify(cond)}`);
}

function fill(template, vars) {
  return template.replace(/\{(\w+)\}/g, (all, key) => (key in vars ? vars[key] : all));
}

// Does a post ask a how-to question? In a long one, "how" and "reset NVRAM" are often far apart
// and have nothing to do with each other, so they also have to be in the same line.
function asks(match, texts, lib) {
  return test(match, texts, lib, {}) && texts.text.split('\n').some(line => test(match, { ...texts, text: line }, lib, {}));
}

module.exports = {
  name: 'Known issues',
  events: DEFAULT_EVENTS,
  // Comments on pull requests reach only entries with "pull_requests": true
  pullRequests: true,
  test,
  async run({ thread, facts, lib, core, event, state: shared }) {
    const entries = (facts.knownIssues && facts.knownIssues.issues) || [];
    const post = `${thread.title}\n${thread.body}`;
    const texts = {
      title: thread.title,
      body: thread.body,
      post,
      // What this event added: the comment, or the whole post
      text: thread.comment ? (thread.comment.body || '') : post,
    };

    for (const entry of entries) {
      if (!(entry.events || DEFAULT_EVENTS).includes(event)) continue;
      if (thread.isDiscussion ? entry.discussions === false : entry.issues === false) continue;
      if (thread.isPullRequest && !entry.pull_requests) continue;
      // "questions" entries (how-to answers) skip only maintainers' comments, like where.js
      const maintainerSkip = entry.questions ? thread.maintainerComment : thread.actorIsMaintainer;
      if ((entry.skip_maintainers ?? true) && maintainerSkip) continue;
      if (thread.actor && thread.actor.type === 'Bot') continue;
      if (thread.comment) {
        const who = entry.comments || 'anyone';
        if (who === 'none' || (who === 'author' && !thread.commentByAuthor)) continue;
      }
      const skipLabels = entry.skip_labels || ['bot-ignore'];
      if (thread.labelNames().some(l => skipLabels.includes(l))) continue;

      // Leave it to a notice that already covers it (e.g. the AppleKeyStore notice has the NVRAM steps)
      if ((entry.unless_notices || []).some(n => facts[n] && facts[n].notify)) continue;

      const state = {};
      if (!test(entry.match, texts, lib, state) || (entry.questions && !asks(entry.match, texts, lib))) continue;

      const login = thread.actor.login;
      const marker = (entry.once === 'person')
        ? `<!-- known-issue:${entry.id}:${login.toLowerCase()} -->`
        : (entry.marker || `<!-- known-issue:${entry.id} -->`);
      const vars = {
        login,
        author: thread.data.user ? thread.data.user.login : login,
        version: state.version || '',
        version_text: state.version ? fill(entry.version_found || '', { version: state.version }) : (entry.version_missing || ''),
        releases: thread.releasesUrl,
        latest: `${thread.releasesUrl}/latest`,
        repo: `https://github.com/${thread.owner}/${thread.repo}`,
        number: thread.number,
      };
      // German reply for German questions, where the entry has one
      const german = lib.language(texts.text) === 'de';
      const reply = (entry.reply_de && german) ? entry.reply_de : entry.reply;
      // A "{pr_note}" line becomes the entry's pr_note lines in pull requests and is dropped elsewhere
      const prNote = thread.isPullRequest ? ((german && entry.pr_note_de) || entry.pr_note || []) : [];
      const lines = reply.flatMap(line => (line === '{pr_note}' ? prNote : [line]));
      const body = [marker, ...lines.map(line => fill(line, vars))].join('\n');
      shared.answered = true;
      // A how-to answer: the PR download rule doesn't answer the same question again
      if (entry.questions) shared.answeredQuestion = true;
      if (!(await thread.postOnce(marker, body))) continue;
      core.info(`Answered known issue "${entry.id}"`);
      if (entry.labels) await thread.addLabels(entry.labels, entry.label_style || {});
      if (entry.close) await thread.close('not_planned');
    }
  },
};
