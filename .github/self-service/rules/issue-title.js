// Asks for a descriptive title when the issue title is empty or generic
// (e.g. "[Bug]: help"), and removes the request once the title is fixed.
// Kept in sync with the template-title check in duplicate-issues.yml.

module.exports = {
  name: 'Issue title check',
  events: ['issues.opened', 'issues.edited', 'issues.reopened'],
  async run({ thread, core }) {
    if (thread.isDiscussion) return;
    const MARKER = '<!-- issue-title-check -->';
    const LABEL = 'needs-title';
    const title = thread.title;

    // Strip template prefixes like "[Bug]:" / "[Bug]" / "[Feature]:" and see what's left
    const rest = title.replace(/^\s*\[[^\]]*\]\s*:?\s*/i, '').trim();
    // Titles that say nothing about the actual problem
    const generic = /^(bug|issue|problem|error|help|crash|not working|doesn'?t work|question|title|n\/?a|-|\.)?$/i;
    const isBad = rest.length < 6 || generic.test(rest);

    if (!isBad) {
      await thread.remove(MARKER);
      await thread.removeLabel(LABEL);
      core.info('Title is fine');
      return;
    }

    const body = [
      MARKER,
      `Hi @${thread.data.user.login}, thanks for the report!`,
      '',
      `Your issue title (\`${title.trim()}\`) doesn't describe the problem yet.`,
      '**Please edit the title** and write there what the issue actually is, for example:',
      '',
      '> `[Bug]: Kernel panic (AppleKeyStore) on boot – macOS 26 Tahoe, Macmini8,1`',
      '',
      '⚠️ Issues with an empty or generic title can\'t be told apart from other reports and are likely to be **closed as a duplicate**.',
      '',
      'Click **Edit** next to the title at the top of this page. This message and the label will be removed automatically once the title is fixed.',
    ].join('\n');

    await thread.postOnce(MARKER, body);
    if (!thread.labelNames().includes(LABEL)) await thread.addLabels([LABEL]);
  },
};
