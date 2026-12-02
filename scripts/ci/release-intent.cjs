// Keep this entry gate identical across the four release repositories. It runs
// from the trusted workflow checkout before any checkout of workflow_run.head_sha.
const { execFileSync } = require('node:child_process');
const { appendFileSync, readFileSync } = require('node:fs');

const configs = {
  'r11234567/komari-proto': {
    prefix: 'v', checks: { CI: 'protocol.yml' },
    assets: ['contracts.tar.gz', 'SHA256SUMS'],
  },
  'r11234567/komari-agent': {
    checks: { CI: 'build.yml', 'Security / CodeQL': 'codeql.yml' },
    assets: ['komari-agent-linux-amd64.release.json', 'komari-agent-darwin-arm64.release.json',
      'komari-agent-windows-amd64.exe.release.json', 'release-signing-key.json', 'release-pins.json'],
  },
  'r11234567/komari-web': {
    checks: { CI: 'ci.yml', 'Security / CodeQL': 'codeql.yml' },
    assets: ['default-theme.zip', 'dist-release.zip', 'release-pins.json', 'SHA256SUMS'],
  },
  'r11234567/komari': {
    hotfix: true, checks: { CI: 'build.yml', 'Security / CodeQL': 'codeql.yml' },
    assets: ['komari-linux-amd64', 'SHA256SUMS', 'komari-update.json',
      'komari-update.json.sig', 'release-pins.json'],
  },
};

function api(path, projection) {
  const args = ['api', path];
  if (projection) args.push('--jq', projection);
  return JSON.parse(execFileSync('gh', args, { encoding: 'utf8' }));
}

function releaseTag(message, { prefix = '', hotfix = false }) {
  const title = message?.split(/\r?\n/, 1)[0] ?? '';
  if (!title.startsWith('chore(release):')) return null;
  const number = '(?:0|[1-9][0-9]*)';
  const version = prefix + [number, number, number].join('\\.') + (hotfix ? '(?:-fix[1-9][0-9]*)?' : '');
  const match = new RegExp('^chore\\(release\\): (' + version + ')(?: \\(#[1-9][0-9]*\\))?$').exec(title);
  if (!match) throw new Error('Expected a release commit subject of the form chore(release): <stable tag>');
  return match[1];
}

function exactMainPush(run, repo, sha) {
  return run?.event === 'push' && run.head_branch === 'main' &&
    run.head_repository?.full_name === repo && run.head_sha === sha;
}

function latestPush(root, workflow, sha, repo, request) {
  for (let page = 1; page <= 10; page++) {
    // Filter locally: the server-side head_sha filter can miss CodeQL runs.
    const { workflow_runs: runs } = request(
      root + '/actions/workflows/' + workflow + '/runs?per_page=100&page=' + page,
      '{workflow_runs: [.workflow_runs[] | {head_sha, head_branch, event, head_repository: {full_name: .head_repository.full_name}, id, run_attempt, status, conclusion}]}',
    );
    const match = runs.filter(run => exactMainPush(run, repo, sha))
      .sort((a, b) => b.id - a.id || b.run_attempt - a.run_attempt)[0];
    if (match || runs.length < 100) return match;
  }
  return undefined;
}

function selectRelease(repo, event, request = api) {
  const config = Object.hasOwn(configs, repo) && configs[repo];
  const { workflow_run: run } = event;
  const sha = run?.head_sha;
  if (!config || event.action !== 'completed' || event.repository?.full_name !== repo ||
      !/^[a-f0-9]{40}$/.test(sha ?? '') || !exactMainPush(run, repo, sha) ||
      !Object.hasOwn(config.checks, run.name) || run.status !== 'completed' || run.conclusion !== 'success') {
    return { reason: 'Not a successful trusted main push check.' };
  }
  const tag = releaseTag(run.head_commit?.message, config);
  if (!tag) return { reason: 'No release commit.' };
  const root = 'repos/' + repo;
  if (request(root + '/git/ref/heads/main', '{object: {sha: .object.sha}}').object.sha !== sha) {
    return { reason: 'A newer commit is on main.' };
  }
  for (const workflow of Object.values(config.checks)) {
    const result = latestPush(root, workflow, sha, repo, request);
    if (result?.status !== 'completed' || result.conclusion !== 'success') {
      return { reason: workflow + ' has not passed at ' + sha + '; no release started.' };
    }
  }

  const releases = request(root + '/releases?per_page=100',
    'map({tag_name, draft, prerelease, assets: [.assets[] | {name, state, size}]})');
  const previous = releases.find(release => release.tag_name === tag);
  if (previous) {
    if (!previous.draft && !previous.prerelease &&
        request(root + '/commits/' + tag, '{sha}').sha === sha &&
        config.assets.every(name => previous.assets.some(asset =>
          asset.name === name && asset.state === 'uploaded' && asset.size > 0))) {
      return { reason: tag + ' has already been published for ' + sha + '.' };
    }
    throw new Error(tag + ' already exists as a draft, incomplete release, or release for a different SHA; inspect it before retrying.');
  }
  return { tag, sha };
}

if (require.main === module) {
  const result = selectRelease(process.env.GITHUB_REPOSITORY,
    JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8')));
  if (result.tag) appendFileSync(process.env.GITHUB_OUTPUT, 'tag=' + result.tag + '\nsha=' + result.sha + '\n');
  else console.log(result.reason);
}

module.exports = { selectRelease };
