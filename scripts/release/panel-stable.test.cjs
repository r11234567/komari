const assert = require('node:assert/strict');
const test = require('node:test');
const { latest, newer, requireNewVersion, versionParts } = require('./panel-stable.cjs');

test('Panel hotfixes are ordered numerically after their base and before the next patch', () => {
  assert(newer('2.4.8-fix1', '2.4.8'));
  assert(newer('2.4.8-fix10', '2.4.8-fix2'));
  assert(newer('2.4.9', '2.4.8-fix10'));
  assert(!newer('2.4.8', '2.4.8-fix1'));
  for (const tag of ['2.4.8-fix0', '2.4.8-fix01', '2.4.8-dev.20261202.1', '2.4.8-rc1']) {
    assert.throws(() => versionParts(tag), /Not a stable version/);
  }
});

test('an older hotfix cannot be released over an already published hotfix', () => {
  const request = (path) => path.includes('/releases?')
    ? [{ tag_name: '2.4.8-fix2', draft: false, prerelease: false }] : [];
  assert.throws(() => requireNewVersion('2.4.8-fix1', request), /must be newer/);
  requireNewVersion('2.4.8-fix3', request);
});

test('latest hotfix must resolve to the reviewed SHA and include the required assets', () => {
  const expected = 'a'.repeat(40);
  const request = (path) => {
    if (path.endsWith('/releases/latest')) return { id: 1, tag_name: '2.4.8-fix1', draft: false, prerelease: false };
    if (path.endsWith('/commits/2.4.8-fix1')) return { sha: expected };
    return [{ name: 'SHA256SUMS', state: 'uploaded', size: 5 }];
  };
  assert.equal(latest(expected, ['SHA256SUMS'], request), '2.4.8-fix1');
  assert.throws(() => latest(expected, ['komari-update.json.sig'], request), /lacks uploaded asset/);
  assert.throws(() => latest('b'.repeat(40), [], request), /resolves to/);
});
