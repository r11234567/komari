const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync, mkdtempSync, writeFileSync, mkdirSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { spawnSync } = require('node:child_process');

const workflow = readFileSync(join(__dirname, '../workflows/release.yml'), 'utf8');
function step(name) {
  return workflow.split(`      - name: ${name}\n`)[1].split('        run: |\n')[1]
    .split('\n      - name:')[0].split('\n  build-')[0]
    .split('\n').map(line => line.startsWith('          ') ? line.slice(10) : line).join('\n');
}
function run(name, env) {
  const dir = mkdtempSync(join(tmpdir(), 'komari-prerelease-'));
  const output = join(dir, 'outputs');
  try {
    mkdirSync(join(dir, 'bin'));
    const stub = (name, body) => writeFileSync(join(dir, 'bin', name), '#!/bin/bash\n' + body + '\n', { mode: 0o755 });
    stub('gh', 'if [ "$STUB_API_FAIL" = true ]; then exit 42; fi\nprintf "%s\\n" "$STUB_PREVIOUS"');
    stub('git', 'printf "%s\\n" "$GITHUB_SHA"');
    stub('node', 'test "$REQUIRE_UPDATE_SIGNATURE" = 1 && test "$2" = --check-key');
    mkdirSync(join(dir, 'scripts/release'), { recursive: true });
    writeFileSync(join(dir, 'scripts/release/check-stable.sh'), 'test "$1" = "$INPUT_TAG" && test "$2" = "$GITHUB_SHA"\n');
    writeFileSync(output, '');
    const result = spawnSync(process.env.KOMARI_TEST_BASH || 'bash', ['--noprofile', '--norc', '-c', 'export PATH="$(pwd)/bin:$PATH"\n' + step(name)], {
      cwd: dir, encoding: 'utf8', env: { ...process.env,
        GITHUB_OUTPUT: output, GITHUB_REPOSITORY: 'example/komari', GITHUB_REF: 'refs/heads/main',
        EVENT_NAME: 'release', RELEASE_TAG: '2.4.7-dev.20261103.1',
        RELEASE_BODY: 'komari-version-hash: abc1234', RELEASE_PRERELEASE: 'true',
        INPUT_TAG: '', INPUT_SHA: 'abc1234' + '0'.repeat(33), GITHUB_SHA: 'abc1234' + '0'.repeat(33),
        STUB_PREVIOUS: '2.4.7', ...env,
      },
    });
    if (result.error) throw result.error;
    return { ...result, outputs: readFileSync(output, 'utf8') };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

test('dev release retains exact source SHA, version and version hash without consulting latest', () => {
  const result = run('Validate release metadata', { STUB_API_FAIL: 'true' });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.outputs, /source_ref=abc1234[0]{33}/);
  assert.match(result.outputs, /version=2\.4\.7-dev\.20261103\.1/);
  assert.match(result.outputs, /version_hash=abc1234/);
});
test('release events cannot publish stable tags or unmarked dev tags', () => {
  assert.notEqual(run('Validate release metadata', { RELEASE_TAG: '2.4.7' }).status, 0);
  assert.notEqual(run('Validate release metadata', { RELEASE_PRERELEASE: 'false' }).status, 0);
});
test('stable dispatch requires the reviewed SHA and a published rollback version', () => {
  const env = { EVENT_NAME: 'workflow_dispatch', INPUT_TAG: '2.4.8' };
  const result = run('Validate release metadata', env);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.outputs, /previous=2\.4\.7/);
  for (const change of [{ INPUT_SHA: 'main' }, { GITHUB_REF: 'refs/heads/feature' }, { INPUT_TAG: '2.4.8-dev.20261103.1' }, { STUB_API_FAIL: 'true' }, { STUB_PREVIOUS: 'null' }]) {
    assert.notEqual(run('Validate release metadata', { ...env, ...change }).status, 0);
  }
});
test('invalid tags and failed or malformed release lookup fail closed', () => {
  for (const RELEASE_TAG of ['main', '2.4.7-dev', '2.4.7;echo bad', '2.4.7-rc.1']) {
    assert.notEqual(run('Validate release metadata', { RELEASE_TAG }).status, 0);
  }
});
