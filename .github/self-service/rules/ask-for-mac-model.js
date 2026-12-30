// Asks the reporter which Mac they're using when an issue doesn't say (no
// model picked in the issue form, "not applicable" picked for a real Mac
// problem, or an issue opened without the form). Accepts a model identifier
// (e.g. Macmini8,1) or a name with a year (e.g. "Mac mini 2018").
// Suggestions, security / malicious-site reports, questions about whether a
// website or repository is safe or which macOS can be installed, announcements and
// Hackintosh reports (handled by ask-for-hackintosh-specs.js) are skipped.
// The request is removed once the model is added.

const { isAboutPlace } = require('./site-safety.js');
const macosSupport = require('./macos-support.js');

module.exports = {
  name: 'Ask for Mac model',
  events: ['issues.opened', 'issues.edited', 'issues.reopened', 'issue_comment.created', 'issue_comment.edited'],
  async run({ thread, lib, core }) {
    if (!lib.askEligible(thread)) return;
    const MARKER = '<!-- mac-model-bot -->';
    const LABEL = 'needs-mac-model';
    const { title, body } = thread;
    const labels = thread.labelNames().map(l => l.toLowerCase());
    const skip = reason => lib.askOrCleanUp(thread, core, { marker: MARKER, label: LABEL, reason });

    // ---- 1. Skip reports where the Mac model doesn't matter ---------
    const SKIP_LABELS = ['security', 'vulnerability', 'enhancement', 'feature request', 'question', 'documentation', 'announcement'];
    if (thread.authorIsMaintainer) return skip('Skipped: opened by a maintainer');
    if (labels.some(l => SKIP_LABELS.includes(l))) return skip('Skipped: skip label');
    const report = lib.classifyReport(title, body);
    if (report.isSecurity) return skip('Skipped: security / malicious-site report');
    if (!report.isProblem && isAboutPlace(lib.ownWords(`${title}\n${body}`))) return skip('Skipped: asks whether a site is safe');
    // That answer already asks for the model
    if (!report.isProblem && macosSupport.asked(lib.ownWords(`${title}\n${body}`))) return skip('Skipped: asks which macOS can be installed');
    if (report.isSuggestion) return skip('Skipped: suggestion / change request');
    if (report.isAnnouncement) return skip('Skipped: announcement / notice');
    // Hackintoshes: ask-for-hackintosh-specs.js already asks for the SMBIOS
    if (report.isHackintosh) return skip('Skipped: Hackintosh report');

    // ---- 2. Is a Mac model there? -----------------------------------
    // Model identifiers: Macmini8,1 / MacBookPro16,2 / iMac17,1 / iMacPro1,1 / MacPro7,1
    const ID_RE = /\b(MacBookPro|MacBookAir|MacBook|Macmini|iMacPro|iMac|MacPro|Xserve)\s?\d{1,2}\s?,\s?\d{1,2}\b/i;
    // Names with a year: "Mac mini 2018", "MacBook Pro (16-inch, 2019)", "iMac 27-inch 2020"
    const NAME_RE = /\b(mac\s?mini|macbook(\s?(pro|air))?|imac(\s?pro)?|mac\s?pro)\b[^\n]{0,40}?\b(200\d|201\d|202\d)\b/i;
    const VAGUE_RE = /^(n\/?a|none|no response|unknown|idk|not sure|\?+|-+|not applicable.*|nicht anwendbar.*)$/i;

    const formValue = lib.section(body, /mac model|mac-modell/i, { strip: true });
    const formHasModel = !!formValue && !VAGUE_RE.test(formValue) && !/not applicable|nicht anwendbar/i.test(formValue);
    const allText = `${report.issueText}\n${await lib.authorText(thread)}`;
    if (formHasModel || ID_RE.test(allText) || NAME_RE.test(allText)) return skip('Mac model present');

    // ---- 3. Ask (or update the existing request) --------------------
    await lib.askOrCleanUp(thread, core, {
      marker: MARKER, label: LABEL,
      lines: [
        `Hi @${thread.data.user.login}, thanks for the report! We need to know **which Mac** this is about — the patches BridgePatcher applies depend on the exact model. Please edit your issue or reply below with your **model identifier**. You can get it by running this in Terminal:`,
        '',
        '```sh',
        'sysctl -n hw.model',
        '```',
        '',
        'It prints something like `Macmini8,1` or `MacBookPro16,2`. If you can\'t boot into macOS, the model name with its year works too (e.g. "Mac mini 2018", shown under  → About This Mac).',
        '',
        'This comment will go away once the model is added.',
      ],
    });
  },
};
