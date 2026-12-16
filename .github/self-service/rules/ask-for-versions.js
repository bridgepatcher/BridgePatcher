// Asks the reporter for their exact macOS and BridgePatcher versions when an
// issue doesn't contain them (or only says "latest", "new", "N/A", ...).
// Versions in the title or in the reporter's comments count as well.
// Security / malicious-site reports, suggestions, announcements and support
// questions are skipped. The request is removed once the versions are added.

module.exports = {
  name: 'Ask for missing version info',
  events: ['issues.opened', 'issues.edited', 'issues.reopened', 'issue_comment.created', 'issue_comment.edited'],
  async run({ thread, lib, core }) {
    if (!lib.askEligible(thread)) return;
    const MARKER = '<!-- version-check-bot -->';
    const LABEL = 'needs-version-info';
    const { title, body } = thread;
    const labels = thread.labelNames().map(l => l.toLowerCase());
    const skip = reason => lib.askOrCleanUp(thread, core, { marker: MARKER, label: LABEL, reason });

    // ---- 1. Skip security reports and non-bug issues ----------------
    const SKIP_LABELS = ['security', 'vulnerability', 'enhancement', 'feature request', 'question', 'documentation', 'announcement'];
    // Issues opened by maintainers (announcements, notices, tracking issues) never need this info
    if (thread.authorIsMaintainer) return skip('Skipped: opened by a maintainer');
    if (labels.some(l => SKIP_LABELS.includes(l))) return skip('Skipped: issue has a skip label');
    const report = lib.classifyReport(title, body);
    if (report.isSecurity) return skip('Skipped: security / malicious-site report');
    if (report.isSuggestion) return skip('Skipped: suggestion / change request');
    if (report.isAnnouncement) return skip('Skipped: announcement / notice');
    // Support / compatibility questions ("Is my MacBookPro15,1 supported?", "Does Tahoe work on a Mac mini 2018?")
    // and other general questions aren't problem reports, so the installed versions don't matter.
    const SUPPORT_Q_RE = /\b(is (my |the |this |a |an )?[^\n?]{0,60}\bsupported|supported\s*\?|(will|would|does|do|can|could) (oclp|opencore|the patcher|this patcher|it|this|tahoe|sequoia|macos[^\n?]{0,20}) (support|work|run)|(will|would|does|can) (my |a |an |the )?[^\n?]{0,60}\b(work|run|be supported)|support for (my |the |a |an )?(mac|imac|macbook|mac ?mini|mac ?pro)|can i (install|run|use|upgrade|update)|is (it|this|there) (possible|compatible)|compatib\w*|kompatib\w*|unterstützt|wird [^\n?]{0,60} unterstützt|funktioniert [^\n?]{0,60}\?|läuft [^\n?]{0,60}\?|kann ich [^\n?]{0,60}(installieren|nutzen|verwenden))/i;  // branding: keep - what users write
    const QUESTION_TITLE_RE = /\?\s*$|^\s*(\[question\]|question:|frage:|is|are|does|do|can|could|will|would|should|how|what|when|which|why|ist|sind|kann|können|wird|werden|wie|was|wann|welche[rsmn]?|warum|gibt es)\b/i;
    if (!report.isProblem && (SUPPORT_Q_RE.test(report.userText) || (!report.usedForm && QUESTION_TITLE_RE.test(title))))
      return skip('Skipped: support / general question');

    // ---- 2. Version patterns ----------------------------------------
    // macOS: 10.15.7, 13.6, 26.6.1 ... or a build number like 25G76 / 25G5065a
    const MACOS_RE = /(?<![\d.])(?:10\.\d{1,2}|1[1-5]\.\d{1,2}|2[6-9]\.\d{1,2})(?:\.\d{1,2})?(?![\d.])|\b\d{2}[A-Z]\d{2,5}[a-z]?\b/;
    // Patcher: 4.0.0.18009, 2.4.1 ... (macOS majors are never single-digit)
    const PATCHER_RE = /(?<![\d.])[0-4]\.\d+\.\d+(?:\.\d+){0,2}(?![\d.])/;
    // Built from source: a commit hash is fine too (only accepted inside the patcher field)
    const COMMIT_RE = /\b[0-9a-f]{7,40}\b/i;
    // Answers that don't count as a version
    const VAGUE_RE = /^(n\/?a|none|no response|unknown|idk|i don'?t know|not sure|\?+|-+|latest|newest|new|current|recent|the (latest|newest)( one| version)?|up to date|beta|nightly|main|master|development)\.?$/i;

    const authorText = await lib.authorText(thread);
    function hasVersion(headingRe, valueRe, extraRe) {
      const s = lib.section(body, headingRe);
      let found;
      if (s !== null) {
        const v = s.replace(/[`*_>]/g, '').trim();
        found = !!v && !VAGUE_RE.test(v) && (valueRe.test(v) || (extraRe ? extraRe.test(v) : false));
      } else {
        found = valueRe.test(title + '\n' + body);
      }
      // Versions mentioned only in the title count too (e.g. "Panic on 26.1 with 4.0.0.18009"),
      // even when the matching form field was left empty or just says "latest".
      return found || valueRe.test(title) || valueRe.test(authorText);
    }

    const missing = [];
    if (!hasVersion(/macos|os version/i, MACOS_RE)) {
      missing.push('**macOS version**, ideally with the build number (e.g. `26.6.1 (25G76)`). You can find it under  → About This Mac, or by running `sw_vers` in Terminal. <img width="431" height="641" alt="Image" src="https://github.com/user-attachments/assets/e87b151b-aafa-4307-be99-fa9e1203e6b6" />');
    }
    if (!hasVersion(/patcher|oclp|opencore legacy|app version/i, PATCHER_RE, COMMIT_RE)) {  // branding: keep - what users write
      missing.push('**BridgePatcher version** (e.g. `4.0.0.19004.5`), shown in the app\'s main window. If you built from source, the commit hash works too.');
    }
    if (!missing.length) return skip('All versions present');

    await lib.askOrCleanUp(thread, core, {
      marker: MARKER, label: LABEL,
      lines: [
        `Hi @${thread.data.user.login}, thanks for the report! To look into this we need to know exactly which versions you're running. Please edit your issue or reply below with:`,
        '',
        ...missing.map(m => `- ${m}`),
        '',
        '"Latest" or "new" isn\'t enough, since new builds come out often. This comment will go away once the versions are added.',
      ],
    });
  },
};
