// Panel-only stable tags. Ordinary releases of pinned dependencies still use the Proto gate.
const { execFileSync } = require('node:child_process');
const { statSync } = require('node:fs');
const { basename } = require('node:path');

const revisionPattern = /^[a-f0-9]{40}$/;
const stablePattern = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-fix([1-9]\d*))?$/;
const releaseFields = '{id, tag_name, target_commitish, draft, prerelease}';

function versionParts(tag) {
  const match = stablePattern.exec(tag);
  if (!match) throw new Error(`Not a stable version: ${tag}`);
  return match.slice(1).map((value) => BigInt(value ?? 0));
}

function newer(tag, previous) {
  const nextParts = versionParts(tag);
  const priorParts = versionParts(previous);
  const index = nextParts.findIndex((part, i) => part !== priorParts[i]);
  return index !== -1 && nextParts[index] > priorParts[index];
}

function api(path, projection) {
  // Filter in gh before transferring stdout to Node. Full response pages
  // include release notes, asset metadata and commit data we never inspect.
  return JSON.parse(execFileSync('gh', ['api', path, '--jq', projection], { encoding: 'utf8' }));
}

const repo = 'komari';
const root = 'repos/r11234567/komari';

function releaseAssets(release, request) {
  const result = [];
  for (let page = 1; page <= 10; page++) {
    const assets = request(`${root}/releases/${release.id}/assets?per_page=100&page=${page}`, 'map({name, state, size})');
    result.push(...assets);
    if (assets.length < 100) return result;
  }
  throw new Error(`${repo} ${release.tag_name} has too many release assets to verify`);
}

function latest(expected, assets = [], request = api) {
  if (!revisionPattern.test(expected)) throw new Error(`Invalid pin in ${repo}: ${expected}`);
  const release = request(`${root}/releases/latest`, releaseFields);
  versionParts(release.tag_name);
  if (release.prerelease !== false || release.draft !== false) throw new Error(`${repo} latest is not public and stable`);
  const actual = request(`${root}/commits/${encodeURIComponent(release.tag_name)}`, '{sha}').sha;
  if (actual !== expected) throw new Error(`${repo} latest ${release.tag_name} resolves to ${actual}, pin is ${expected}`);
  const uploaded = assets.length ? releaseAssets(release, request) : [];
  for (const name of assets) {
    if (!uploaded.some((asset) => asset.name === name && asset.state === 'uploaded' && asset.size > 0)) {
      throw new Error(`${repo} ${release.tag_name} lacks uploaded asset ${name}`);
    }
  }
  return release.tag_name;
}

function requireNewVersion(tag, request = api) {
  versionParts(tag);
  const releases = request(`${root}/releases?per_page=100`, `map(${releaseFields})`);
  if (releases.some((r) => r.tag_name === tag)) throw new Error(`${repo} ${tag} already has a release; inspect any failed draft before retrying`);
  if (request(`${root}/git/matching-refs/tags/${encodeURIComponent(tag)}`, 'map({ref})').some((r) => r.ref === `refs/tags/${tag}`)) {
    throw new Error(`${repo} ${tag} already has a tag; release tags are immutable`);
  }
  const stable = releases.filter((r) => !r.draft && !r.prerelease && stablePattern.test(r.tag_name));
  if (stable.some((r) => !newer(tag, r.tag_name))) throw new Error(`${repo} ${tag} must be newer than its published stable versions`);
}

function requireDraft(sha, tag, files, request = api) {
  if (!revisionPattern.test(sha)) throw new Error('Release source must be an exact SHA');
  versionParts(tag);
  const release = request(`${root}/releases?per_page=100`, `map(${releaseFields})`).find((r) => r.tag_name === tag);
  if (release?.draft !== true || release.prerelease !== false || release.target_commitish !== sha) {
    throw new Error(`${repo} ${tag} is not a stable draft targeting ${sha}`);
  }
  const refs = request(`${root}/git/matching-refs/tags/${encodeURIComponent(tag)}`, 'map({ref})');
  if (refs.some((r) => r.ref === `refs/tags/${tag}`) && request(`${root}/commits/${encodeURIComponent(tag)}`, '{sha}').sha !== sha) {
    throw new Error(`${repo} ${tag} already resolves to a different commit`);
  }
  const expected = new Map(files.map((file) => [basename(file), statSync(file).size]));
  const uploaded = releaseAssets(release, request);
  if (expected.size !== files.length || uploaded.length !== expected.size || uploaded.some((asset) =>
    asset.state !== 'uploaded' || asset.size <= 0 || expected.get(asset.name) !== asset.size)) {
    throw new Error(`${repo} ${tag} does not have exactly the expected uploaded files and sizes`);
  }
}

function main([command, value, ...rest]) {
  if (command === 'latest') return console.log(latest(value, rest));
  if (command === 'validate') return versionParts(value);
  if (command === 'new-version') return requireNewVersion(value);
  if (command === 'draft' && rest.length > 1) return requireDraft(value, rest[0], rest.slice(1));
  throw new Error('Usage: panel-stable.cjs validate TAG | latest SHA [ASSET...] | new-version TAG | draft SHA TAG FILE...');
}

if (require.main === module) {
  try { main(process.argv.slice(2)); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}

module.exports = { latest, newer, requireDraft, requireNewVersion, versionParts };
