import { createHash, createPrivateKey, sign } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { basename } from 'node:path';
import { canonicalJson, partSize } from '../src/protocol.mjs';

const [file, application, industry, version, channel, os, arch, minimumCoreVersion] = process.argv.slice(2);
const { UPDATE_URL, UPDATE_ENVIRONMENT, UPDATE_PUBLISH_TOKEN, UPDATE_SIGNING_PRIVATE_KEY,
  UPDATE_SIGNING_KEY_ID, UPDATE_NOTES = '', UPDATE_MANDATORY = 'false' } = process.env;
if (!file || !UPDATE_URL || !UPDATE_ENVIRONMENT || !UPDATE_PUBLISH_TOKEN ||
    !UPDATE_SIGNING_PRIVATE_KEY || !UPDATE_SIGNING_KEY_ID) throw new Error('Missing publishing configuration');
const url = new URL(UPDATE_URL);
if (url.protocol !== 'https:' && !(url.protocol === 'http:' && url.hostname === 'localhost' &&
    UPDATE_ENVIRONMENT === 'local')) throw new Error('Publishing URL must use HTTPS');
if (!['true', 'false'].includes(UPDATE_MANDATORY)) throw new Error('Invalid UPDATE_MANDATORY');

const hash = createHash('sha256');
for await (const chunk of createReadStream(file)) hash.update(chunk);
const manifest = {
  schemaVersion: 1, environment: UPDATE_ENVIRONMENT, application, industry, version, channel, os, arch,
  minimumCoreVersion: minimumCoreVersion || null, mandatorySecurityUpdate: UPDATE_MANDATORY === 'true',
  notes: UPDATE_NOTES, filename: basename(file), size: (await stat(file)).size, sha256: hash.digest('hex'),
};
if (industry === 'water-drinks-manufacturing') {
  const descriptorFile = process.env.UPDATE_BACKEND_DESCRIPTOR_FILE;
  if (!descriptorFile) throw new Error('Beverage backend descriptor required');
  const runtime = JSON.parse(await readFile(descriptorFile, 'utf8'));
  if (runtime.kind !== 'executable-v1' || runtime.platform !== (os === 'windows' ? 'win32' : 'darwin') ||
      runtime.architecture !== arch || runtime.entryPoint !== (os === 'windows' ? 'backend/runtime.exe' : 'backend/runtime') ||
      typeof runtime.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(runtime.sha256)) throw new Error('Invalid backend descriptor');
  manifest.backendRuntime = runtime;
}
manifest.id = createHash('sha256').update(canonicalJson(manifest)).digest('hex').slice(0, 32);
const signature = {
  algorithm: 'Ed25519', keyId: UPDATE_SIGNING_KEY_ID,
  value: sign(null, Buffer.from(canonicalJson(manifest)), createPrivateKey(UPDATE_SIGNING_PRIVATE_KEY)).toString('base64'),
};

async function send(path, method, options = {}) {
  const response = await fetch(new URL('/v1/publish/releases' + path, url), {
    ...options, method, redirect: 'error',
    headers: { ...options.headers, Authorization: 'Bearer ' + UPDATE_PUBLISH_TOKEN },
  });
  if (!response.ok) throw new Error(method + ' ' + path + ' failed with HTTP ' + response.status);
  return response.json();
}

const release = await send('', 'POST', {
  headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ manifest, signature }),
});
if (release.state === 'draft') {
  for (let offset = 0; offset < manifest.size; offset += partSize) {
    const length = Math.min(partSize, manifest.size - offset);
    await send('/' + manifest.id + '/parts/' + offset, 'PUT', {
      headers: { 'Content-Length': String(length) },
      body: createReadStream(file, { start: offset, end: offset + length - 1 }), duplex: 'half',
    });
  }
  await send('/' + manifest.id + '/publish', 'POST');
} else if (release.state !== 'published') {
  throw new Error('Release is ' + release.state + '. Use a new version.');
}
console.log('Published ' + manifest.id);
