import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { downloadUpdate } from '../scripts/download-update.mjs';
import { canonicalJson } from '../src/protocol.mjs';

test('client rejects interrupted, corrupt and unauthorized downloads before exposing an installer', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'yenkasa-update-test-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const keys = generateKeyPairSync('ed25519');
  const target = { application: 'builders-stock', environment: 'staging', version: '1.0.0', os: 'macos', arch: 'arm64' };
  const bytes = 'synthetic macOS ARM package';
  const manifest = {
    ...target, version: '1.1.0', schemaVersion: 1, industry: '', id: 'c'.repeat(32), channel: 'stable',
    filename: 'synthetic.dmg', size: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex'),
  };
  const signed = { manifest, signature: {
    algorithm: 'Ed25519', keyId: 'test',
    value: sign(null, Buffer.from(canonicalJson(manifest)), keys.privateKey).toString('base64'),
  } };
  let candidate = signed, packageBody = bytes.slice(1);
  const mock = t.mock.method(globalThis, 'fetch', async url => url.pathname === '/v1/check'
    ? Response.json({ update: candidate })
    : new Response(packageBody));
  const run = () => downloadUpdate({
    baseUrl: 'https://updates.example.test', target, directory,
    keys: { test: keys.publicKey.export({ type: 'spki', format: 'pem' }) },
  });
  await assert.rejects(run(), /checksum mismatch/);
  assert.deepEqual(await readdir(directory), []);
  packageBody = 'x'.repeat(bytes.length);
  await assert.rejects(run(), /checksum mismatch/);
  assert.deepEqual(await readdir(directory), []);
  candidate = { ...signed, manifest: { ...manifest, arch: 'x64' } };
  const calls = mock.mock.callCount();
  await assert.rejects(run(), /Untrusted update signature/);
  assert.equal(mock.mock.callCount(), calls + 1);
  candidate = signed;
  packageBody = bytes;
  const result = await run();
  assert.equal(await readFile(result.path, 'utf8'), bytes);
});
