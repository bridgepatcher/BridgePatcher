// Makes room on the macOS runners for a job that shouldn't wait behind a pile of others.
//
// macOS runners are limited and GitHub has no job priority. makeRoom cancels the other runs
// that use macOS runners if they would leave none free, and resume re-runs every run
// cancelled that way once the job is done, unless a newer push replaced it, so no check or
// nightly is lost.
//
// Used by build-release.yml (release builds) and update-venv-packages.yml, through
// actions/github-script. Neither function fails its job because of a single run: a run that
// can't be looked at, cancelled or re-run is only logged.
'use strict';

const BUILD_WORKFLOW = '.github/workflows/build-release.yml';
// Concurrent macOS jobs the account can run at once (GitHub Free and Team: 5).
const MACOS_RUNNER_LIMIT = 5;

const isMac = labels => (labels || []).some(l => /macos/i.test(l));

// Cancels other macOS runs and sets the output "cancelled" (JSON list of run IDs).
// Release builds are never cancelled.
//   purpose          what the room is for, used in the job summary
//   cancelNightlies  cancel every nightly build, even if there's a runner free
//   keepReleaseRuns  leave the checks that a published release started alone, too
//   queuedMinutes    a macOS job waiting this long also counts as "no runner free". Other
//                    repositories of the account use the same runners, but their jobs can't
//                    be seen from here. 0 turns this off.
async function makeRoom({ github, context, core, purpose, cancelNightlies = false, keepReleaseRuns = false, queuedMinutes = 0 }) {
  const { owner, repo } = context.repo;
  core.setOutput('cancelled', '[]');

  // Every other run that hasn't finished yet.
  const runs = new Map();
  for (const status of ['requested', 'waiting', 'pending', 'queued', 'in_progress']) {
    try {
      const list = await github.paginate(github.rest.actions.listWorkflowRunsForRepo,
        { owner, repo, status, per_page: 100 });
      for (const r of list) if (r.id !== context.runId) runs.set(r.id, r);
    } catch (e) { core.warning(`Couldn't list ${status} runs: ${e.message}`); }
  }

  // Does a workflow file use macOS runners? Jobs that wait for other jobs don't
  // exist yet, so their runner can only be seen in the file.
  const fileCache = new Map();
  async function fileUsesMac(r) {
    const key = `${r.path}@${r.head_sha}`;
    if (!fileCache.has(key)) {
      let uses = false;
      try {
        const f = await github.rest.repos.getContent({ owner, repo, path: r.path, ref: r.head_sha });
        uses = /\bmacos-(\d+|latest)\b/.test(Buffer.from(f.data.content || '', 'base64').toString('utf8'));
      } catch (e) { core.warning(`Couldn't read ${r.path} of run ${r.id}: ${e.message}`); }
      fileCache.set(key, uses);
    }
    return fileCache.get(key);
  }

  const nightlies = [], macRuns = [];
  let macJobs = 0, stuckJobs = 0;
  for (const r of runs.values()) {
    const isBuild = r.path === BUILD_WORKFLOW;
    if (r.event === 'release' && (isBuild || keepReleaseRuns)) continue;
    if (isBuild && cancelNightlies) { nightlies.push(r); continue; }
    let jobs = [];
    try {
      jobs = await github.paginate(github.rest.actions.listJobsForWorkflowRun,
        { owner, repo, run_id: r.id, filter: 'latest', per_page: 100 });
    } catch (e) { core.warning(`Couldn't list the jobs of run ${r.id}: ${e.message}`); }
    const openMac = jobs.filter(j => j.status !== 'completed' && isMac(j.labels));
    if (openMac.length) { macJobs += openMac.length; macRuns.push(r); }
    else if (await fileUsesMac(r)) { macJobs += 1; macRuns.push(r); }
    if (queuedMinutes) {
      stuckJobs += openMac.filter(j => j.status === 'queued' &&
        Date.now() - Date.parse(j.created_at) >= queuedMinutes * 60000).length;
    }
  }

  const full = macJobs >= MACOS_RUNNER_LIMIT || stuckJobs > 0;
  const toCancel = full ? [...nightlies, ...macRuns] : nightlies;
  if (cancelNightlies) core.info(`${nightlies.length} nightly build(s) to cancel.`);
  core.info(`${macJobs} macOS job(s) of other runs, limit ${MACOS_RUNNER_LIMIT}` +
    (queuedMinutes ? `, ${stuckJobs} waiting for ${queuedMinutes} minutes or longer` : '') +
    (full ? ': cancelling them.' : ': leaving them running.'));

  const cancelled = [], lines = [];
  for (const r of toCancel) {
    try {
      await github.rest.actions.cancelWorkflowRun({ owner, repo, run_id: r.id });
      cancelled.push(r.id);
      lines.push(`- [${r.name} #${r.run_number}](${r.html_url}) (${r.event}, ${r.status}, ${r.head_branch || r.head_sha.slice(0, 7)})`);
    } catch (e) { core.warning(`Couldn't cancel run ${r.id}: ${e.message}`); }
  }
  core.setOutput('cancelled', JSON.stringify(cancelled));
  core.info(`Cancelled ${cancelled.length} run(s)${cancelled.length ? "; they're re-run afterwards" : ''}.`);
  if (lines.length) {
    await core.summary.addRaw([`### Runs cancelled to make room for ${purpose}`,
      '', 'They are re-run once it is done.', '', ...lines].join('\n')).write();
  }
}

// Has a newer push to the same branch or pull request started this workflow again? Most
// workflows let a newer run cancel the older one, so re-running the old one would cancel
// the newer run instead.
async function superseded({ github, owner, repo, run }) {
  if (!['push', 'pull_request'].includes(run.event) || !run.head_branch) return false;
  const newer = await github.paginate(github.rest.actions.listWorkflowRuns, {
    owner, repo, workflow_id: run.workflow_id, branch: run.head_branch, event: run.event,
    created: `>=${run.created_at}`, per_page: 100 });
  return newer.some(r => r.run_number > run.run_number &&
    r.head_repository?.id === run.head_repository?.id);
}

// Re-runs the runs that makeRoom cancelled. cancelled is its output.
async function resume({ github, context, core, purpose, cancelled }) {
  const { owner, repo } = context.repo;
  let ids = [];
  try { ids = JSON.parse(cancelled || '[]'); } catch (e) { core.warning(`Couldn't read the cancelled runs: ${e.message}`); }
  const sleep = ms => new Promise(res => setTimeout(res, ms));
  const lines = [];
  for (const id of ids.filter(Number.isInteger)) {
    try {
      // A run can only be re-run once it has finished cancelling.
      let run;
      for (let i = 0; i < 12; i++) {
        run = (await github.rest.actions.getWorkflowRun({ owner, repo, run_id: id })).data;
        if (run.status === 'completed') break;
        await sleep(10000);
      }
      if (run.status !== 'completed') { core.warning(`Run ${id} hasn't finished cancelling; not re-run.`); continue; }
      if (run.conclusion !== 'cancelled') { core.info(`Run ${id} finished (${run.conclusion}) before it was cancelled; not re-run.`); continue; }
      if (await superseded({ github, owner, repo, run })) { core.info(`Run ${id} was replaced by a newer run; not re-run.`); continue; }
      await github.rest.actions.reRunWorkflow({ owner, repo, run_id: id });
      lines.push(`- [${run.name} #${run.run_number}](${run.html_url})`);
    } catch (e) { core.warning(`Couldn't re-run run ${id}: ${e.message}`); }
  }
  core.info(`Re-ran ${lines.length} of ${ids.length} run(s).`);
  if (lines.length) await core.summary.addRaw([`### Re-ran the runs cancelled for ${purpose}`, '', ...lines].join('\n')).write();
}

module.exports = { makeRoom, resume };
