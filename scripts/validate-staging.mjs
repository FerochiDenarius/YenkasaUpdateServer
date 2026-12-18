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

  // Electron feed fixtures are tested locally.
  // Never publish synthetic customer installers.

} finally {
  await rm(directory, { recursive: true, force: true });
}
