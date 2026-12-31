// Runs every self-service rule that applies to the triggering event.
// Called from .github/workflows/self-service.yml through actions/github-script.
//
// Each rule in rules/ exports { name, events, run(ctx) }. `events` lists the
// "<event>.<action>" pairs it reacts to (e.g. "issues.opened"). One failing
// rule doesn't stop the others; the step fails at the end so it shows up.

const fs = require('fs');
const path = require('path');
const lib = require('./lib.js');
const translate = require('./translate.js');

// Order matters: rules that close an issue run first, so the "please add ..."
// rules don't ask for details on an issue that was just closed.
const RULES = [
  'unsupported-mac',
  'golden-gate',
  'site-safety',
  // Before where, which would explain how to change the serial number
  'mdm',
  // Before pr-download: a how-to answer (e.g. building from source) keeps it quiet
  'known-issues',
  'pr-download',
  'issue-title',
  'ask-for-versions',
  'ask-for-mac-model',
  'ask-for-hackintosh-specs',
  'old-alpha',
  'applekeystore-timeout',
  'safari-cryptex-panic',
  'ask-for-panic-log',
  'printer',
  // After known-issues, which explains how to downgrade
  'macos-support',
  // After known-issues and macos-support, whose answers are more specific than the FAQ
  'troubleshoot',
  // After printer (it explains Windows for firmware updates) and before where
  'windows',
  'where',
];

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

module.exports = async ({ github, context, core }) => {
  const event = `${context.eventName}.${context.payload.action}`;
  // The post in English, when it's in a language the rules don't know
  translate.apply(context, readJson(`${process.env.RUNNER_TEMP}/self-service/translation.json`));
  const thread = lib.makeThread({ github, context, core });

  // Status summaries and trackers list other people's issues; answering them
  // as a report or question only adds noise (discussion #1126)
  const posted = thread.comment ? (thread.comment.body || '') : `${thread.title}\n${thread.body}`;
  if (lib.isStatusSummary(posted)) {
    core.info('Status summary / tracker post (many linked issues) - not answering');
    return;
  }
  if (thread.comment) {
    thread.comment.body = lib.withoutQuotes(thread.comment.body);
    if (!thread.comment.body) { core.info('Only quotes - not answering'); return; }
    // "/where" and "/download" are for them, everything else in there is for someone else
    if (lib.isHelping(thread) && !/^\s*\/(?:where|download)\b/im.test(thread.comment.body)) {
      core.info('Contributor helping someone - not answering');
      return;
    }
  }

  // Results of the Python checks that ran before this step
  const tmp = process.env.RUNNER_TEMP;
  const facts = {
    applekeystore: readJson(`${tmp}/self-service/applekeystore.json`),
    safari: readJson(`${tmp}/self-service/safari.json`),
    unsupportedMac: readJson(`${tmp}/self-service/unsupported-mac.json`),
    panicImages: readJson(`${tmp}/self-service/panic-images.json`),
    noiseVideos: readJson(`${tmp}/self-service/noise-videos.json`),
    index: readJson(`${tmp}/self-service/index.json`),
    knownIssues: readJson(path.join(__dirname, 'known-issues.json')),
    printers: readJson(path.join(__dirname, 'printers.json')),
    windows: readJson(path.join(__dirname, 'windows.json')),
    troubleshooting: readJson(path.join(__dirname, 'troubleshooting.json')),
  };

  // Shared between rules, e.g. known-issues tells where.js that it already answered
  const state = {};
  const failed = [];
  for (const name of RULES) {
    const rule = require(`./rules/${name}.js`);
    if (!rule.events.includes(event)) continue;
    // Comments on pull requests only go to rules made for them
    if (thread.isPullRequest && !rule.pullRequests) continue;
    core.startGroup(`${rule.name} (${name})`);
    try {
      await rule.run({ github, context, core, thread, facts, lib, event, state });
    } catch (e) {
      core.error(`${name}: ${e.stack || e.message}`);
      failed.push(name);
    }
    core.endGroup();
  }
  if (failed.length) core.setFailed(`Rules failed: ${failed.join(', ')}`);
};
