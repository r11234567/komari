const assert = require('node:assert/strict');
const { generateKeyPairSync } = require('node:crypto');
const { mkdtempSync, rmSync, writeFileSync, readFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const script = resolve(__dirname, '../../scripts/release/update-manifest.mjs');
test('stable update rejects missing or mismatched keys and verifies the signed bytes', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'komari-release-signing-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const key = privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
  const trusted = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64');
  const env = { ...process.env, GITHUB_REPOSITORY: 'example/komari', VERSION: '2.4.8', VERSION_HASH: 'abcdef0', REQUIRE_UPDATE_SIGNATURE: '1',
    KOMARI_UPDATE_SIGNING_KEY: key, KOMARI_UPDATE_SIGNING_PUBLIC_KEY: trusted };
  const run = (args, overrides = {}) => spawnSync(process.execPath, [script, ...args], {
    encoding: 'utf8', env: { ...env, ...overrides },
  });
  assert.match(run(['--check-key'], { KOMARI_UPDATE_SIGNING_KEY: '' }).stderr, /requires KOMARI_UPDATE_SIGNING_KEY/);
  assert.match(run(['--check-key'], { KOMARI_UPDATE_SIGNING_PUBLIC_KEY: 'wrong' }).stderr, /to match/);
  const official = { GITHUB_REPOSITORY: 'r11234567/komari' };
  const rejectedOverride = run(['--check-key'], official);
  assert.equal(rejectedOverride.status, 1);
  assert.match(rejectedOverride.stderr, /must match the public key embedded in Komari/);
  const rejectedSigner = run(['--check-key'], { ...official, KOMARI_UPDATE_SIGNING_PUBLIC_KEY: '' });
  assert.equal(rejectedSigner.status, 1);
  assert.match(rejectedSigner.stderr, /requires the independently trusted KOMARI_UPDATE_SIGNING_PUBLIC_KEY to match/);
  const file = join(dir, 'komari-linux-amd64');
  writeFileSync(file, 'verified binary');
  const generate = run([dir]);
  assert.equal(generate.status, 0, generate.stderr);
  assert.equal(readFileSync(join(dir, 'komari-update.json.sig')).length, 64);
  const verified = run(['--verify', dir], { KOMARI_UPDATE_SIGNING_KEY: '' });
  assert.equal(verified.status, 0, verified.stderr);
  writeFileSync(file, 'tampered binary');
  const rejected = run(['--verify', dir]);
  assert.notEqual(rejected.status, 0);
  assert.match(rejected.stderr, /do not match the signed manifest/);
});
