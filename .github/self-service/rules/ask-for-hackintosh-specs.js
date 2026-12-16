// When an issue is about root patching on a Hackintosh but doesn't list the
// hardware, asks the reporter for CPU, GPU, motherboard/laptop model and
// SMBIOS. Security reports are skipped. The request is removed once the specs
// are added, or if the issue turns out not to be a Hackintosh root-patching report.

module.exports = {
  name: 'Ask for Hackintosh specs',
  events: ['issues.opened', 'issues.edited', 'issues.reopened', 'issue_comment.created', 'issue_comment.edited'],
  async run({ thread, lib, core }) {
    if (!lib.askEligible(thread)) return;
    const MARKER = '<!-- hackintosh-specs-bot -->';
    const LABEL = 'needs-hardware-specs';
    const issueText = `${thread.title}\n${thread.body}`;
    const labels = thread.labelNames().map(l => l.toLowerCase());
    const skip = reason => lib.askOrCleanUp(thread, core, { marker: MARKER, label: LABEL, reason });

    // ---- 1. Skip security reports and non-bug issues ----------------
    const SKIP_LABELS = ['security', 'vulnerability', 'enhancement', 'feature request', 'question', 'documentation'];
    if (labels.some(l => SKIP_LABELS.includes(l))) return skip('Skipped: skip label');
    if (lib.SECURITY_RE.test(issueText)) return skip('Skipped: security report');

    // ---- 2. Is this a Hackintosh root-patching report? --------------
    const ROOT_PATCH_RE = /\b(root[\s-]*patch\w*|post[\s-]*install(ation)? (root )?patch\w*|sys_patch|patchsets?|revert (root )?patches|unpatch\w*)\b/i;
    if (!lib.HACKINTOSH_RE.test(issueText) || !ROOT_PATCH_RE.test(issueText)) {
      return skip('Not a Hackintosh root-patching report');
    }

    // ---- 3. Which specs are there? ----------------------------------
    const allText = `${issueText}\n${await lib.authorText(thread)}`;
    const CPU_RE = /\b(i[3579][- ]?\d{3,5}[a-z]{0,2}\d?|core\s*(2\s*(duo|quad)|i[3579]|ultra\s*[3579])|ultra\s*[579]\s*\d{3}[a-z]?|xeon|pentium|celeron|ryzen\s*(threadripper\s*)?\d|threadripper|athlon|fx[- ]\d{4}|[a-z]?\d{4,5}(k|kf|ks|f|t|h|hk|hq|u|x|x3d|g|ge)\b)/i;
    const GPU_RE = /\b(radeon|rx\s*\d{3,4}\s*(xt|xtx)?|vega\s*\d*|navi|polaris|firepro|geforce|gtx\s*\d{3,4}|rtx\s*\d{4}|gt\s*\d{3,4}|quadro|nvidia|u?hd\s*(graphics\s*)?\d{3,4}|uhd graphics|iris( xe| plus| pro)?|intel (u?hd|iris))\b/i;
    const BOARD_RE = /\b(motherboard|mainboard|[zbhxq]\d{3}[a-z]?|a[35]\d{2}[a-z]?|asus|rog|tuf|prime|gigabyte|aorus|msi|asrock|biostar|supermicro|dell|optiplex|latitude|precision|xps|inspiron|hp|elitebook|elitedesk|prodesk|probook|lenovo|thinkpad|thinkcentre|ideapad|legion|acer|aspire|surface|intel nuc|nuc\d+)\b/i;
    const SMBIOS_RE = /\b(iMacPro|iMac|MacPro|Macmini|MacBookPro|MacBookAir|MacBook)\d{1,2},\d\b/;

    const missing = [];
    if (!CPU_RE.test(allText)) missing.push('**CPU** – exact model (e.g. `i7-8700K`, `Ryzen 7 5800X`). Run `sysctl -n machdep.cpu.brand_string` in Terminal.');
    if (!GPU_RE.test(allText)) missing.push('**GPU(s)** – every graphics card and the iGPU if enabled (e.g. `RX 580`, `UHD 630`). Run `system_profiler SPDisplaysDataType` in Terminal.');
    if (!BOARD_RE.test(allText)) missing.push('**Motherboard or laptop model** (e.g. `Gigabyte Z390 Aorus Pro`, `Dell Latitude 7490`).');
    if (!SMBIOS_RE.test(allText)) missing.push('**SMBIOS** you\'re using (e.g. `iMac19,1`). Run `sysctl -n hw.model` in Terminal.');
    if (!missing.length) return skip('All specs present');

    // ---- 4. Ask (or update the existing request) --------------------
    await lib.askOrCleanUp(thread, core, {
      marker: MARKER, label: LABEL,
      lines: [
        `Hi @${thread.data.user.login}, since this is about root patching on a Hackintosh, we need to know the hardware — which patches get applied depends on it. Please edit your issue or reply below with:`,
        '',
        ...missing.map(m => `- ${m}`),
        '',
        'This comment will go away once the specs are added.',
      ],
    });
  },
};
