// Answers "how do I download / test this PR?" in pull requests, issues and
// discussions, and `/download [#PR]` from anyone.
//
// Test builds come from "CI - Build BridgePatcher" (build-release.yml), which
// runs on pushes to branches of this repository, not on pull requests. So a
// PR from a branch here has builds, a PR from a fork has none. The rule looks
// up the build for the PR's latest commit and its BridgePatcher.pkg artifact
// and says exactly what is there: a link, still running, failed, expired, or
// no build at all.

const BUILD_WORKFLOW = 'build-release.yml';
const PACKAGE = 'BridgePatcher.pkg';

// "How do I download this PR?", "Where is the build?", "Wie kann ich den PR testen?"
const ASK_RE = /\b(?:how|where|can\s+i|is\s+there|wie|wo|kann\s+(?:ich|man)|gibt\s+es)\b[^?\n]{0,80}?\b(?:download\w*|get|test\w*|try|install\w*|herunterlad\w*|runterlad\w*|lad\w*|testen|ausprobieren|installier\w*|build|artifact|artefakt\w*)\b/i;
// What it is about outside a PR: a PR, a test build or an artifact. A bare
// "build" doesn't count ("how do I install BridgePatcher? the build fails").
const TOPIC_RE = /\b(?:pr|prs|pull[\s-]*requests?|artifacts?|artefakte?|test[\s-]*builds?|pr[\s-]*builds?|nightly|nightlies)\b|#\d+|\/pull\/\d+/i;
const COMMAND_RE = /^\s*\/download(?:\s+#?(\d{1,7}))?\s*$/im;
const PR_REF_RE = /(?:\/pull\/|\bpr\s*#?\s*|\bpull[\s-]*request\s*#?\s*|#)(\d{1,7})\b/i;

const TEXT = {
  en: {
    steps: (link, artifact) => [
      `1. Sign in to GitHub (downloads from Actions need an account).`,
      `2. Open ${link}${artifact ? ` or download **${PACKAGE}** directly: ${artifact}` : ` and scroll down to **Artifacts**, then click **${PACKAGE}**`}.`,
      `3. GitHub downloads it as a .zip file. Unzip it and open **${PACKAGE}** to install that build.`,
    ],
    ready: (pr, date) => `The test build for the latest commit of #${pr} is ready${date ? ` (available until ${date})` : ''}:`,
    readyMain: date => `The latest build of \`main\`, which includes these changes, is ready${date ? ` (available until ${date})` : ''}:`,
    running: (pr, link) => `The test build for the latest commit of #${pr} is still running: ${link}. Once it has finished, the download is at the bottom of that page under **Artifacts**.`,
    failed: (pr, link) => `The test build for the latest commit of #${pr} failed, so there is nothing to download yet: ${link}`,
    expired: (pr, link) => `The test build for the latest commit of #${pr} has expired (GitHub only keeps these downloads for a short time): ${link}. A maintainer can run it again with **Re-run all jobs** on that page.`,
    noPackage: (pr, link) => `The build for the latest commit of #${pr} didn't produce **${PACKAGE}** (for example because the build gate stopped it): ${link}`,
    noRun: pr => `No test build has run for the latest commit of #${pr} yet.`,
    fork: pr => `#${pr} comes from a fork, and test builds only run for branches of this repository, so there is no build to download. Once it is merged, it is part of the next build of \`main\` and the next [release](RELEASES).`,
    merged: pr => `#${pr} is merged.`,
    mergedNoBuild: () => `There is no downloadable build of \`main\` right now. The changes will be in the next [release](RELEASES).`,
    closed: pr => `#${pr} was closed without being merged, so there is no build to download.`,
    general: [
      'Test builds of pull requests are on GitHub Actions, not on the Releases page:',
      '',
      '1. Open the pull request and click the **Checks** tab, or go to **Actions → CI - Build BridgePatcher** and pick the run for the PR\'s branch.',
      '2. Sign in to GitHub, scroll down to **Artifacts** and click **' + PACKAGE + '**.',
      '3. GitHub downloads it as a .zip file. Unzip it and open **' + PACKAGE + '**.',
      '',
      'Pull requests from forks don\'t get test builds, and GitHub only keeps these downloads for a short time. Mention the PR number (e.g. `/download #123`) and I\'ll look up its build.',
    ],
    warning: '> [!WARNING]\n> Test builds haven\'t been through a release yet and can break booting. Only use them if you know how to recover your Mac.',
    footer: '_Answered automatically. `/download #<PR number>` looks up a PR\'s build again._',
  },
  de: {
    steps: (link, artifact) => [
      `1. Bei GitHub anmelden (Downloads aus Actions brauchen ein Konto).`,
      `2. ${link} öffnen${artifact ? ` oder **${PACKAGE}** direkt herunterladen: ${artifact}` : ` und nach unten zu **Artifacts** scrollen, dann auf **${PACKAGE}** klicken`}.`,
      `3. GitHub lädt es als .zip-Datei herunter. Entpacken und **${PACKAGE}** öffnen, um diesen Build zu installieren.`,
    ],
    ready: (pr, date) => `Der Test-Build für den neuesten Commit von #${pr} ist fertig${date ? ` (verfügbar bis ${date})` : ''}:`,
    readyMain: date => `Der neueste Build von \`main\`, der diese Änderungen enthält, ist fertig${date ? ` (verfügbar bis ${date})` : ''}:`,
    running: (pr, link) => `Der Test-Build für den neuesten Commit von #${pr} läuft noch: ${link}. Ist er fertig, liegt der Download unten auf dieser Seite unter **Artifacts**.`,
    failed: (pr, link) => `Der Test-Build für den neuesten Commit von #${pr} ist fehlgeschlagen, es gibt also noch nichts herunterzuladen: ${link}`,
    expired: (pr, link) => `Der Test-Build für den neuesten Commit von #${pr} ist abgelaufen (GitHub hält diese Downloads nur kurze Zeit bereit): ${link}. Ein Maintainer kann ihn dort mit **Re-run all jobs** neu starten.`,
    noPackage: (pr, link) => `Der Build für den neuesten Commit von #${pr} hat kein **${PACKAGE}** erzeugt (z. B. weil das Build Gate ihn gestoppt hat): ${link}`,
    noRun: pr => `Für den neuesten Commit von #${pr} ist noch kein Test-Build gelaufen.`,
    fork: pr => `#${pr} kommt aus einem Fork, und Test-Builds laufen nur für Branches dieses Repositorys, daher gibt es keinen Build zum Herunterladen. Nach dem Merge ist er im nächsten Build von \`main\` und im nächsten [Release](RELEASES) enthalten.`,
    merged: pr => `#${pr} ist gemergt.`,
    mergedNoBuild: () => `Gerade gibt es keinen herunterladbaren Build von \`main\`. Die Änderungen sind im nächsten [Release](RELEASES) enthalten.`,
    closed: pr => `#${pr} wurde ohne Merge geschlossen, daher gibt es keinen Build zum Herunterladen.`,
    general: [
      'Test-Builds von Pull Requests liegen in GitHub Actions, nicht auf der Releases-Seite:',
      '',
      '1. Den Pull Request öffnen und auf den Tab **Checks** klicken, oder zu **Actions → CI - Build BridgePatcher** gehen und den Lauf für den Branch des PRs wählen.',
      '2. Bei GitHub anmelden, nach unten zu **Artifacts** scrollen und auf **' + PACKAGE + '** klicken.',
      '3. GitHub lädt es als .zip-Datei herunter. Entpacken und **' + PACKAGE + '** öffnen.',
      '',
      'Pull Requests aus Forks bekommen keine Test-Builds, und GitHub hält diese Downloads nur kurze Zeit bereit. Mit der PR-Nummer (z. B. `/download #123`) suche ich den Build heraus.',
    ],
    warning: '> [!WARNING]\n> Test-Builds sind noch nicht als Release erschienen und können den Start verhindern. Nur verwenden, wenn Sie wissen, wie Sie Ihren Mac wiederherstellen.',
    footer: '_Automatisch beantwortet. `/download #<PR-Nummer>` sucht den Build eines PRs erneut heraus._',
  },
};

// The newest run of the build workflow for a commit or a branch
async function latestRun(github, owner, repo, query) {
  const { data } = await github.rest.actions.listWorkflowRuns({ owner, repo, workflow_id: BUILD_WORKFLOW, per_page: 10, ...query });
  return data.workflow_runs[0] || null;
}

// What to say about one run: [sentence, steps or null]
async function describeRun(github, owner, repo, run, t, { pr, main }) {
  const link = run.html_url;
  if (run.status !== 'completed') return [t.running(pr, link), null];
  if (run.conclusion !== 'success') return [t.failed(pr, link), null];
  const { data } = await github.rest.actions.listWorkflowRunArtifacts({ owner, repo, run_id: run.id, per_page: 100 });
  const pkg = data.artifacts.find(a => a.name === PACKAGE);
  if (!pkg) return [t.noPackage(pr, link), null];
  if (pkg.expired) return [t.expired(pr, link), null];
  const date = pkg.expires_at ? pkg.expires_at.slice(0, 16).replace('T', ' ') + ' UTC' : '';
  const artifactLink = `https://github.com/${owner}/${repo}/actions/runs/${run.id}/artifacts/${pkg.id}`;
  return [main ? t.readyMain(date) : t.ready(pr, date), t.steps(link, artifactLink)];
}

async function answerFor(github, owner, repo, number, t) {
  let pr;
  try {
    pr = (await github.rest.pulls.get({ owner, repo, pull_number: number })).data;
  } catch (e) {
    if (e.status === 404) return null; // an issue number, not a PR
    throw e;
  }
  const lines = [];
  if (pr.merged_at) {
    lines.push(t.merged(number));
    const run = await latestRun(github, owner, repo, { branch: 'main', event: 'push', status: 'success' });
    // Only a build made after the merge has the changes
    if (!run || new Date(run.created_at) < new Date(pr.merged_at)) return [...lines, '', t.mergedNoBuild()];
    const [sentence, steps] = await describeRun(github, owner, repo, run, t, { pr: number, main: true });
    return steps ? [...lines, '', sentence, '', ...steps] : [...lines, '', t.mergedNoBuild()];
  }
  if (pr.state === 'closed') return [t.closed(number)];
  if (!pr.head.repo || pr.head.repo.full_name.toLowerCase() !== `${owner}/${repo}`.toLowerCase()) return [t.fork(number)];
  const run = await latestRun(github, owner, repo, { head_sha: pr.head.sha });
  if (!run) return [t.noRun(number)];
  const [sentence, steps] = await describeRun(github, owner, repo, run, t, { pr: number, main: false });
  return steps ? [sentence, '', ...steps] : [sentence];
}

module.exports = {
  name: 'How to download a PR build',
  events: ['issues.opened', 'issue_comment.created', 'discussion.created', 'discussion_comment.created'],
  pullRequests: true,
  async run({ github, thread, lib, core, state }) {
    const text = thread.comment ? (thread.comment.body || '') : `${thread.title}\n${thread.body}`;
    const command = text.match(COMMAND_RE);
    if (!command) {
      // Questions asked on their own (not maintainer comments), only about a PR, a build or an artifact
      if (thread.maintainerComment || thread.labelNames().includes('bot-ignore')) return;
      // In the same line: long reports have a "how" and a "#12" somewhere, too
      if (!text.split('\n').some(line => ASK_RE.test(line) && (TOPIC_RE.test(line) || thread.isPullRequest))) return;
      // Already answered by a known-issues how-to entry, e.g. "how do I build this from source?"
      if (state.answeredQuestion) return;
    }

    const lang = lib.language(text);
    const t = TEXT[lang];
    const { owner, repo } = thread;
    // Which PR: the one named in the command or text, else the PR this is in
    const ref = (command && command[1]) || (text.match(PR_REF_RE) || [])[1];
    const number = ref ? parseInt(ref, 10) : (thread.isPullRequest ? thread.number : null);

    let lines = number ? await answerFor(github, owner, repo, number, t) : null;
    if (!lines) {
      if (!command && !TOPIC_RE.test(text.replace(/#\d+/g, ''))) return; // "#12" was an issue, nothing else about builds
      lines = t.general;
    }
    state.answered = true;

    const id = thread.comment ? thread.comment.id : 'post';
    const marker = `<!-- self-service-pr-download:${id} -->`;
    const releases = `${thread.releasesUrl}/latest`;
    // The warning only goes with an actual download
    const download = lines.some(l => /^\d\. /.test(l));
    const body = [marker, ...lines, '', ...(download ? [t.warning, ''] : []), t.footer].join('\n').replace(/\(RELEASES\)/g, `(${releases})`);
    if (await thread.postOnce(marker, body)) core.info(`Answered PR download question${number ? ` for #${number}` : ''}`);
  },
};
