// Replies to issues that ask for macOS 27 "Golden Gate" (or newer) support,
// explains why it is not possible on Intel/T2 Macs and recommends Apple
// silicon (plus Hao-Patcher when the issue names only non-T2 Intel Macs).
//
// - Match in the TITLE      -> comment + label + close as "not planned"
// - Match only in the BODY  -> comment + label, issue stays open
//   (so real Tahoe bug reports that merely mention Golden Gate are not closed)

module.exports = {
  name: 'Golden Gate auto-reply',
  events: ['issues.opened', 'issues.edited', 'issues.reopened'],
  async run({ thread, core, lib }) {
    // Maintainers announce that it isn't supported, they don't ask for it
    if (thread.isDiscussion || thread.data.user.type === 'Bot' || thread.authorIsMaintainer) return;
    if (thread.labelNames().includes('bot-ignore')) return;
    const LABEL = 'macOS 27 - not possible';
    const MARKER = '<!-- golden-gate-auto-reply -->';

    // Golden Gate, macOS 27+, Darwin 26+ (Tahoe = macOS 26 / Darwin 25)
    const pattern = /golden[\s_-]*gate|mac\s*os\s*(?:x\s*)?(?:2[7-9]|[3-9]\d)(?![\d])|darwin\s*(?:2[6-9]|[3-9]\d)(?![\d])/i;
    const { title } = thread;
    // Not from logs: BridgePatcher writes "You're not targeting macOS 27 Golden Gate" there
    const body = lib.ownWords(thread.body).replace(/^.*\bnot targeting macOS\b.*$/gim, '');
    const titleMatch = pattern.test(title);
    if (!titleMatch && !pattern.test(body)) return;
    if (await thread.findMarker(MARKER)) { core.info('Already replied'); return; }

    // Recommend Hao-Patcher only when the issue names Intel Mac model
    // identifiers (e.g. "MacBookPro11,4") and none of them has a T2 chip.
    const T2_MODELS = new Set([
      'macbookpro15,1', 'macbookpro15,2', 'macbookpro15,3', 'macbookpro15,4',
      'macbookpro16,1', 'macbookpro16,2', 'macbookpro16,3', 'macbookpro16,4',
      'macbookair8,1', 'macbookair8,2', 'macbookair9,1',
      'macmini8,1', 'imac20,1', 'imac20,2', 'imacpro1,1', 'macpro7,1',
    ]);
    const modelPattern = /\b(MacBookPro|MacBookAir|MacBook|Macmini|iMacPro|iMac|MacPro)\s*(\d+)\s*,\s*(\d+)\b/gi;
    const models = [...`${title}\n${body}`.matchAll(modelPattern)].map(m => `${m[1]}${m[2]},${m[3]}`.toLowerCase());
    const isNonT2 = models.length > 0 && models.every(id => !T2_MODELS.has(id));

    const haoSection = isNonT2 ? [
      '- Your Mac does not have a T2 chip, so if you want to experiment, you could try [Hao-Patcher](https://github.com/lythka/hao-patcher). It is a separate, independent project that builds Golden Gate for Intel Macs by running its Apple silicon-only programs on the Intel CPU.',
      '  > [!WARNING]',
      '  > Hao-Patcher is a **pre-alpha developer preview** and currently targets 2012–2015 Macs. Installing it **erases the internal disk** and **lowers system security**. Only use it on a spare test Mac. Please report problems on [its issue tracker](https://github.com/lythka/hao-patcher/issues), not here — BridgePatcher cannot help with it.',
    ] : [];

    await thread.post([
      MARKER,
      '### macOS 27 Golden Gate (and newer) cannot be supported',
      '',
      'Thanks for asking! Unfortunately, support for macOS 27 Golden Gate or any later version is **not possible** with this patcher, and it will not be added.',
      '',
      '**Why:**',
      '- Golden Gate is the first macOS release that runs **only on Apple silicon** (M1 and newer). macOS 26 Tahoe is the last version for Intel Macs. Refer to this issue in Dortania\'s official OpenCore Legacy Patcher here: https://github.com/dortania/OpenCore-Legacy-Patcher/issues/1183 ',
      '- Apple no longer ships an Intel (x86_64) build of the operating system: the kernel, kexts, system frameworks and bootloader are Apple silicon (arm64) only.',
      '- BridgePatcher works by booting an existing **Intel** build of macOS and restoring or patching drivers for older hardware. When there is no Intel build at all, there is nothing to patch — making it run would mean recompiling macOS itself, which is not possible.',
      '- The T2 chip does not help here: it is a separate security coprocessor running bridgeOS, not a CPU that can run macOS.',
      '',
      '**What you can do:**',
      '- Keep using **macOS 26 Tahoe** on your Intel/T2 Mac — Apple continues to ship security updates for it for some time.',
      '- If you want Golden Gate, get an **Apple silicon Mac (M-series)**. Every M1 or newer Mac supports it. For the most advanced on-device Apple Intelligence features, an M3 or newer with at least 12 GB of memory is recommended.',
      ...haoSection,
      '',
      titleMatch
        ? '_This issue has been closed automatically. If it is actually about something else (for example a Tahoe bug), please say so and a maintainer will reopen it._'
        : '_If your issue is about something else (for example a Tahoe bug), you can ignore this note — the issue stays open._',
    ].join('\n'));

    await thread.addLabels([LABEL]);
    if (titleMatch) await thread.close('not_planned');
  },
};
