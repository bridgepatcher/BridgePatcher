// Tells reporters on alpha 18 or older that support for these builds is
// limited and asks them to update first.

module.exports = {
  name: 'Old alpha – limited support notice',
  events: ['issues.opened', 'issues.edited'],
  async run({ thread, core }) {
    if (thread.isDiscussion) return;
    const MAX_OLD_ALPHA = 18;
    const MARKER = '<!-- old-alpha-notice-bot -->';
    const LABEL = 'outdated-version';
    const text = `${thread.title}\n${thread.body}`;

    // Alpha major from a build number like 4.0.0.17000.1 (alpha 17),
    // 4.0.0.18009 (alpha 18.9) or 4.0.0.190008.2 (alpha 19.8.2).
    const alphaFromBuild = n => {
      if (n.length >= 5) return parseInt(n.slice(0, 2), 10);
      if (n.length === 4) return parseInt(n.slice(0, 1), 10);
      return null;
    };
    const majors = [];
    for (const m of text.matchAll(/\b4\.0\.0\.(\d{4,6})(?:\.\d+)?\b/g)) {
      const major = alphaFromBuild(m[1]);
      if (major !== null) majors.push(major);
    }
    // Also catch written forms: "alpha 17", "alpha17.3", "alpha-16"
    for (const m of text.matchAll(/\balpha[\s._-]*(\d{1,2})(?:\.\d+)*\b/gi)) majors.push(parseInt(m[1], 10));
    if (!majors.length) { core.info('No version found'); return; }

    // Use the newest version mentioned, so "updated from alpha 16 to alpha 19" isn't flagged
    const newest = Math.max(...majors);
    if (newest > MAX_OLD_ALPHA) { core.info(`Newest alpha mentioned is ${newest}`); return; }

    const posted = await thread.postOnce(MARKER, [
      MARKER,
      `Hi @${thread.data.user.login}, thanks for the report!`,
      '',
      `It looks like you're using **alpha ${newest}**. Support for alpha ${MAX_OLD_ALPHA} and older is limited, and many issues from these versions have already been fixed.`,
      '',
      `Please consider updating to the latest version from the [Releases page](${thread.releasesUrl}) and check whether the problem still happens.`,
      '',
      'If it does, please reply here with your new version number and the full log.',
    ].join('\n'));
    if (posted) await thread.addLabels([LABEL]);
  },
};
