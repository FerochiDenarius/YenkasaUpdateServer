import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtemp, writeFile, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { setTimeout as wait } from 'node:timers/promises';
import { join } from 'node:path';
import { downloadUpdate } from './download-update.mjs';

const { UPDATE_URL, UPDATE_ADMIN_TOKEN, UPDATE_SIGNING_PRIVATE_KEY, UPDATE_SIGNING_KEY_ID, GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT } = process.env;
const base = new URL(UPDATE_URL);
assert.equal(base.origin, 'https://yenkasa-update-server-staging.enkasa-ontrol-enter.workers.dev');
assert.ok(UPDATE_ADMIN_TOKEN && UPDATE_SIGNING_KEY_ID && UPDATE_SIGNING_PRIVATE_KEY);
const signingKey = createPrivateKey(UPDATE_SIGNING_PRIVATE_KEY);
const publicKey = createPublicKey(signingKey);
const keys = { [UPDATE_SIGNING_KEY_ID]: publicKey.export({ format: 'pem', type: 'spki' }) };
const directory = await mkdtemp(join(tmpdir(), 'yenkasa-staging-'));
const application = 'staging-validation';
const industryName = 'validation-industry';
const health = await fetch(new URL('/health', base), { redirect: 'error' });
assert.ok(health.ok);
assert.deepEqual(await health.json(), { ok: true, environment: 'staging' });

async function admin(path, status, body) {
  for (let attempt = 0; ; attempt++) {
    const response = await fetch(new URL('/v1/admin/' + path, base), {
      method: 'POST', redirect: 'error',
      headers: { Authorization: 'Bearer ' + UPDATE_ADMIN_TOKEN, 'Content-Type': 'application/json' },
      body: body && JSON.stringify(body),
    });
    await response.body?.cancel();
    if (path === 'targets' && response.status === 401 && attempt < 8) {
      await wait(2500);
      continue;
    }
    assert.ok(status.includes(response.status), 'Unexpected admin HTTP status: ' + response.status);
    return;
  }
}

try {
  await admin('targets', [201, 409], { application, name: 'Staging validation only' });
  await admin('targets', [201, 409], { application, industry: industryName, name: 'Staging validation industry' });
  for (const [os, arch, extension, industry] of [
    ['windows', 'x64', '.exe', ''],
    ['macos', 'x64', '.dmg', ''],
    ['macos', 'arm64', '.dmg', ''],
    ['windows', 'x64', '.tar.gz', industryName],
  ]) {
    const releaseVersion = '1.0.' + GITHUB_RUN_ID + '-smoke.' + GITHUB_RUN_ATTEMPT;
    const file = join(directory, 'staging-validation' + extension);
    const contents = Buffer.from('Synthetic staging fixture only. ' + [releaseVersion, os, arch, industry].join(' '));
    await writeFile(file, contents);
    const target = { application, environment: 'staging', version: '0.0.0', channel: 'beta', os, arch };
    if (industry) Object.assign(target, { industry, coreVersion: '2.0.0' });
    const output = execFileSync(process.execPath, ['scripts/publish.mjs', file, application, industry,
      releaseVersion, 'beta', os, arch, industry ? '2.0.0' : ''], { encoding: 'utf8' });
    const id = output.match(/^Published ([a-f0-9]{32})/m)?.[1];
    assert.ok(id);
    try {
      const interruption = new AbortController();
      await assert.rejects(downloadUpdate({
        baseUrl: base.href, target, keys, directory, signal: interruption.signal,
        onProgress: () => interruption.abort(),
      }), { name: 'AbortError' });
      assert.ok(!(await readdir(directory)).some(name => name.endsWith('.partial')));
      const downloaded = await downloadUpdate({ baseUrl: base.href, target, keys, directory });
      assert.equal(downloaded?.manifest.id, id);
      assert.deepEqual(await readFile(downloaded.path), contents);
      const wrongTarget = industry ? { ...target, coreVersion: '1.0.0' } : { ...target, channel: 'stable' };
      assert.equal(await downloadUpdate({ baseUrl: base.href, target: wrongTarget, keys, directory }), null);
    } finally {
      await admin('releases/' + id + (industry ? '/revoke' : '/withdraw'), [200]);
    }
    const withdrawn = await fetch(new URL('/v1/packages/' + id, base), { redirect: 'error' });
    assert.equal(withdrawn.status, 404);
    console.log('Verified publication, interrupted download recovery, compatibility and withdrawal or revocation for ' + [os, arch, industry].join(' ').trim());
  }

  await admin('targets', [201, 409], { application: 'business-suite', name: 'Business Suite' });
  const releaseVersion = '999.0.' + GITHUB_RUN_ID + '-electron-updater.' + GITHUB_RUN_ATTEMPT;
  const filename = 'YenkasaBusinessSuite-' + releaseVersion + '-x64.exe';
  const file = join(directory, filename);
  const contents = Buffer.from('Synthetic Business Suite Electron Updater fixture. ' + releaseVersion);
  await writeFile(file, contents);
  await writeFile(file + '.blockmap', Buffer.from('Synthetic Electron Updater blockmap.'));
  const output = execFileSync(process.execPath, ['scripts/publish.mjs', file, 'business-suite', '',
    releaseVersion, 'beta', 'windows', 'x64', ''], {
    encoding: 'utf8',
    env: { ...process.env, UPDATE_NOTES: 'Electron Updater feed validation fixture' },
  });
  const id = output.match(/^Published ([a-f0-9]{32})/m)?.[1];
  assert.ok(id);
  const feedUrl = new URL('/v1/electron-updater/windows/x64/beta.yml', base);
  const assetUrl = new URL(filename, new URL('/v1/electron-updater/windows/x64/', base));
  try {
    const feedResponse = await fetch(feedUrl, { redirect: 'error' });
    assert.equal(feedResponse.status, 200);
    const feed = await feedResponse.text();
    assert.ok(feed.includes('version: ' + releaseVersion));
    assert.ok(feed.includes('url: ' + filename));
    assert.ok(feed.includes('sha512: ' + createHash('sha512').update(contents).digest('base64')));
    assert.ok(feed.includes('size: ' + contents.length));
    assert.ok(feed.includes('releaseNotes: "Electron Updater feed validation fixture"'));

    const assetResponse = await fetch(assetUrl, { redirect: 'error' });
    assert.equal(assetResponse.status, 200);
    assert.deepEqual(Buffer.from(await assetResponse.arrayBuffer()), contents);
    const rangeResponse = await fetch(assetUrl, { headers: { Range: 'bytes=0-9' }, redirect: 'error' });
    assert.equal(rangeResponse.status, 206);
    assert.deepEqual(Buffer.from(await rangeResponse.arrayBuffer()), contents.subarray(0, 10));
    const multipleRanges = await fetch(assetUrl, {
      headers: { Range: 'bytes=0-1,4-5' }, redirect: 'error',
    });
    assert.equal(multipleRanges.status, 416);
    await multipleRanges.body?.cancel();
    const blockmapResponse = await fetch(assetUrl + '.blockmap', { redirect: 'error' });
    assert.equal(blockmapResponse.status, 200);
    assert.equal(await blockmapResponse.text(), 'Synthetic Electron Updater blockmap.');

    const target = {
      application: 'business-suite', environment: 'staging', version: '0.0.0',
      channel: 'beta', os: 'windows', arch: 'x64',
    };
    const downloaded = await downloadUpdate({ baseUrl: base.href, target, keys, directory });
    assert.equal(downloaded?.manifest.id, id);
    assert.deepEqual(await readFile(downloaded.path), contents);
    console.log('Verified Business Suite Electron Updater feed metadata, SHA-512, ranges, blockmap and signed package.');
  } finally {
    await admin('releases/' + id + '/withdraw', [200]);
    assert.equal((await fetch(assetUrl, { redirect: 'error' })).status, 404);
    assert.equal((await fetch(assetUrl + '.blockmap', { redirect: 'error' })).status, 404);
  }
} finally {
  await rm(directory, { recursive: true, force: true });
}
