// Runs the rule ask-for-panic-log.js on issues that are already open. The rule
// itself only sees new posts and edits, so reports from before it existed (or
// before it was changed) were never looked at.
//
// Called by the job "panic-backlog" in .github/workflows/self-service.yml, once
// to find the photos to read (photos) and once to answer (run). Nobody is asked
// twice: the rule's hidden markers are the same as for new posts.

const lib = require('./lib.js');
const rule = require('./rules/ask-for-panic-log.js');

// Everyone who reports a panic in an open issue, as the event their last post would have been
async function reports({ github, context, core }) {
  const { owner, repo } = context.repo;
  const found = [];
  const issues = await github.paginate(github.rest.issues.listForRepo, { owner, repo, state: 'open', per_page: 100 });
  for (const issue of issues) {
    // Trackers opened by a workflow aren't reports
    if (issue.pull_request || !issue.user || issue.user.type === 'Bot') continue;
    const comments = issue.comments
      ? await github.paginate(github.rest.issues.listComments, { owner, repo, issue_number: issue.number, per_page: 100 })
      : [];
    const last = new Map([[issue.user.login, null]]);   // login -> their last comment, null: only the post
    for (const c of comments) if (c.user && c.user.type !== 'Bot') last.set(c.user.login, c);
    for (const [login, comment] of last) {
      const texts = comments.filter(c => c.user && c.user.login === login).map(c => c.body);
      if (login === issue.user.login) texts.unshift(`${issue.title}\n${issue.body || ''}`);
      if (!texts.some(rule.reportsPanic)) continue;
      core.info(`#${issue.number}: ${login} reports a kernel panic`);
      found.push({
        repo: { owner, repo },
        eventName: comment ? 'issue_comment' : 'issues',
        payload: { action: comment ? 'created' : 'opened', issue, ...(comment && { comment }) },
      });
    }
  }
  return found;
}

async function photos({ github, context, core }) {
  const urls = new Set();
  for (const report of await reports({ github, context, core })) {
    for (const url of await rule.photos({ github, context: report, core })) urls.add(url);
  }
  return [...urls];
}

async function run({ github, context, core, panicImages }) {
  let failed = 0;
  for (const report of await reports({ github, context, core })) {
    const thread = lib.makeThread({ github, context: report, core });
    core.startGroup(`#${thread.number}: ${thread.actor.login}`);
    try {
      await rule.run({ thread, facts: { panicImages }, lib, core });
    } catch (e) {
      core.error(`#${thread.number}: ${e.stack || e.message}`);
      failed++;
    }
    core.endGroup();
  }
  if (failed) core.setFailed(`Failed for ${failed} report(s)`);
}

module.exports = { photos, run };
