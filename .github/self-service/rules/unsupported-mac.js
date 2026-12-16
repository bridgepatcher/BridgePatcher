// Closes new issues about Macs older than anything BridgePatcher supports.
// The model check itself is .github/scripts/unsupported_mac.py, which reads
// SupportedSMBIOS from the patcher's own model_array.py.

module.exports = {
  name: 'Unsupported (too old) Macs',
  events: ['issues.opened'],
  async run({ thread, facts, context, core }) {
    if (thread.isDiscussion) return;
    // Never auto-close issues opened by the repo owner
    if (thread.data.user.login === context.repo.owner) return;
    const result = facts.unsupportedMac;
    if (!result || !result.close) { core.info('No unsupported model found'); return; }

    const family = result.model.replace(/\d.*$/, '');
    const body = [
      'Hi, thanks for the report!',
      '',
      `It looks like you're using a **${result.model}**. This model is older than anything BridgePatcher supports (the oldest supported ${family} is the **${result.minimum}**), so we unfortunately can't help with it and are closing this issue.`,
      '',
      'Hardware this old lacks CPU and GPU features that modern macOS requires, and it can\'t be patched around reliably. If you want to run current macOS with full security updates, we\'d recommend getting an **Apple silicon (M-series) Mac**. Even an entry-level or refurbished M1 MacBook Air or Mac mini runs macOS 26 natively and is dramatically faster than this machine.',
      '',
      'If the model was detected wrongly (for example, you only mentioned an old Mac in passing), just reply here and a maintainer will reopen the issue.',
    ].join('\n');

    await thread.post(body);
    await thread.addLabels(['unsupported-hardware'], { color: 'B60205', description: 'Mac is too old to be supported' });
    await thread.close('not_planned');
  },
};
