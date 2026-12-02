const test = require('node:test');
const assert = require('node:assert/strict');
const { copyFileSync, readFileSync, mkdtempSync, writeFileSync, mkdirSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { spawnSync } = require('node:child_process');

const workflow = readFileSync(join(__dirname, '../workflows/release.yml'), 'utf8');
function step(name) {
  return workflow.split(`      - name: ${name}\n`)[1].split('        run: |\n')[1]
    .split('\n      - name:')[0].split('\n  build-')[0]
    .split('\n').map(line => line.startsWith('          ') ? line.slice(10) : line).join('\n');
}
function run(name, env, changelog = '## 2.4.8\n\n- Release notes.\n') {
  const dir = mkdtempSync(join(tmpdir(), 'komari-prerelease-'));
  const output = join(dir, 'outputs');
  try {
    mkdirSync(join(dir, 'bin'));
    const stub = (name, body) => writeFileSync(join(dir, 'bin', name), '#!/bin/bash\n' + body + '\n', { mode: 0o755 });
    stub('gh', 'if [ "$STUB_API_FAIL" = true ]; then exit 42; fi\nprintf "%s\\n" "$STUB_PREVIOUS"');
    stub('git', 'printf "%s\\n" "$CHECKOUT_SHA"');
    stub('node', 'test "$REQUIRE_UPDATE_SIGNATURE" = 1 && test "$2" = --check-key');
    mkdirSync(join(dir, 'scripts/release'), { recursive: true });
    writeFileSync(join(dir, 'scripts/release/check-stable.sh'), 'test "$1" = "$STABLE_TAG" && test "$2" = "$CHECKOUT_SHA"\n');
    mkdirSync(join(dir, 'scripts/ci'));
    copyFileSync(join(__dirname, '../../scripts/ci/read-changelog.sh'), join(dir, 'scripts/ci/read-changelog.sh'));
    if (changelog !== null) writeFileSync(join(dir, 'CHANGELOG.md'), changelog);
    writeFileSync(output, '');
    const result = spawnSync(process.env.KOMARI_TEST_BASH || 'bash', ['--noprofile', '--norc', '-c', 'export PATH="$(pwd)/bin:$PATH"\n' + step(name)], {
      cwd: dir, encoding: 'utf8', env: { ...process.env,
        GITHUB_OUTPUT: output, GITHUB_REPOSITORY: 'example/komari', GITHUB_REF: 'refs/heads/main',
        EVENT_NAME: 'release', RELEASE_TAG: '2.4.7-dev.20261103.1',
        RELEASE_BODY: 'komari-version-hash: abc1234', RELEASE_PRERELEASE: 'true',
        STABLE_TAG: '', SOURCE_SHA: 'abc1234' + '0'.repeat(33), CHECKOUT_SHA: 'abc1234' + '0'.repeat(33),
        GITHUB_SHA: 'def5678' + '0'.repeat(33),
        STUB_PREVIOUS: '2.4.7', ...env,
      },
    });
    if (result.error) throw result.error;
    return { ...result, outputs: readFileSync(output, 'utf8') };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

test('dev release retains exact source SHA, version and version hash without consulting latest', () => {
  const result = run('Validate release metadata', { STUB_API_FAIL: 'true' }, null);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.outputs, /source_ref=abc1234[0]{33}/);
  assert.match(result.outputs, /version=2\.4\.7-dev\.20261103\.1/);
  assert.match(result.outputs, /version_hash=abc1234/);
});
test('release events cannot publish stable tags or unmarked dev tags', () => {
  assert.notEqual(run('Validate release metadata', { RELEASE_TAG: '2.4.7' }).status, 0);
  assert.notEqual(run('Validate release metadata', { RELEASE_PRERELEASE: 'false' }).status, 0);
});
test('stable release uses the checked source SHA rather than the workflow SHA and requires a published rollback version', () => {
  const env = { EVENT_NAME: 'workflow_run', STABLE_TAG: '2.4.8' };
  const result = run('Validate release metadata', env);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.outputs, /previous=2\.4\.7/);
  assert.match(result.outputs, /source_ref=abc1234[0]{33}/);
  assert.match(result.outputs, /version_hash=abc1234/);
  for (const change of [{ SOURCE_SHA: 'main' }, { CHECKOUT_SHA: 'def5678' + '0'.repeat(33) }, { STABLE_TAG: '2.4.8-dev.20261103.1' }, { STUB_API_FAIL: 'true' }, { STUB_PREVIOUS: 'null' }]) {
    assert.notEqual(run('Validate release metadata', { ...env, ...change }).status, 0);
  }
});
test('invalid tags and failed or malformed release lookup fail closed', () => {
  for (const RELEASE_TAG of ['main', '2.4.7-dev', '2.4.7;echo bad', '2.4.7-rc.1']) {
    assert.notEqual(run('Validate release metadata', { RELEASE_TAG }).status, 0);
  }
});

test('stable Panel hotfix accepts a prior hotfix as the rollback version', () => {
  const env = { EVENT_NAME: 'workflow_run', STABLE_TAG: '2.4.8-fix2', STUB_PREVIOUS: '2.4.8-fix1' };
  const result = run('Validate release metadata', env, '## 2.4.8-fix2\n\n- Hotfix notes.\n');
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.outputs, /previous=2\.4\.8-fix1/);
  assert.notEqual(run('Validate release metadata', { ...env, STUB_PREVIOUS: '2.4.8-fix0' }).status, 0);
});

test('stable release requires one non-empty changelog section for its tag', () => {
  const env = { EVENT_NAME: 'workflow_run', STABLE_TAG: '2.4.8' };
  for (const changelog of [null, '## 2.4.7\n\n- Previous release.\n', '## 2.4.8\n\n',
    '## 2.4.8\n\n- Notes.\n\n## 2.4.8\n\n- Duplicate.\n']) {
    const result = run('Validate release metadata', env, changelog);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Expected one non-empty changelog section: ## 2\.4\.8/);
  }
});
