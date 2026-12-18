import { createHash, createPrivateKey, sign } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { basename } from 'node:path';
import { canonicalJson, partSize } from '../src/protocol.mjs';

const [file, application, industry, version, channel, os, arch, minimumCoreVersion, backendDescriptor] = process.argv.slice(2);
const { UPDATE_URL, UPDATE_ENVIRONMENT, UPDATE_PUBLISH_TOKEN, UPDATE_SIGNING_PRIVATE_KEY,
  UPDATE_SIGNING_KEY_ID, UPDATE_NOTES = '', UPDATE_MANDATORY = 'false' } = process.env;
if (!file || !UPDATE_URL || !UPDATE_ENVIRONMENT || !UPDATE_PUBLISH_TOKEN ||
    !UPDATE_SIGNING_PRIVATE_KEY || !UPDATE_SIGNING_KEY_ID) throw new Error('Missing publishing configuration');
const url = new URL(UPDATE_URL);
if (url.protocol !== 'https:' && !(url.protocol === 'http:' && url.hostname === 'localhost' &&
    UPDATE_ENVIRONMENT === 'local')) throw new Error('Publishing URL must use HTTPS');
if (!['true', 'false'].includes(UPDATE_MANDATORY)) throw new Error('Invalid UPDATE_MANDATORY');

const hash = createHash('sha256');
const sha512Hash = createHash('sha512');
for await (const chunk of createReadStream(file)) {
  hash.update(chunk);
  sha512Hash.update(chunk);
}
const sha256Hex = hash.digest('hex');
const sha512Base64 = sha512Hash.digest('base64');
const manifest = {
  schemaVersion: 1, environment: UPDATE_ENVIRONMENT, application, industry, version, channel, os, arch,
  minimumCoreVersion: minimumCoreVersion || null, mandatorySecurityUpdate: UPDATE_MANDATORY === 'true',
  notes: UPDATE_NOTES, filename: basename(file), size: (await stat(file)).size,
  sha256: sha256Hex, sha512: sha512Base64,
};
if (['drinks-manufacturing', 'water-drinks-manufacturing'].includes(industry)) {
  if (!backendDescriptor) throw new Error('Beverage backend descriptor required');
  const backend = JSON.parse(await readFile(backendDescriptor, 'utf8'));
  const expectedPlatform = os === 'windows' ? 'win32' : 'darwin';
  if (backend.kind !== 'executable-v1' || backend.platform !== expectedPlatform || backend.architecture !== arch || backend.entryPoint !== (os === 'windows' ? 'backend/runtime.exe' : 'backend/runtime') || !/^[a-f0-9]{64}$/.test(backend.sha256)) throw new Error('Invalid backend descriptor');
  manifest.backendRuntime = backend;
} else if (backendDescriptor) throw new Error('Unexpected backend descriptor');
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
  let blockmap;
  try {
    const data = await readFile(file + '.blockmap');
    if (data.length < 1 || data.length > 8 * 1024 * 1024) throw new Error('Invalid blockmap size');
    blockmap = { data, sha256: createHash('sha256').update(data).digest('hex') };
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  for (let offset = 0; offset < manifest.size; offset += partSize) {
    const length = Math.min(partSize, manifest.size - offset);
    await send('/' + manifest.id + '/parts/' + offset, 'PUT', {
      headers: { 'Content-Length': String(length) },
      body: createReadStream(file, { start: offset, end: offset + length - 1 }), duplex: 'half',
    });
  }
  if (blockmap) {
    await send('/' + manifest.id + '/blockmap', 'PUT', {
      headers: {
        'Content-Length': String(blockmap.data.length),
        'X-Blockmap-SHA256': blockmap.sha256,
      },
      body: blockmap.data,
    });
  }
  await send('/' + manifest.id + '/publish', 'POST');
} else if (release.state !== 'published') {
  throw new Error('Release is ' + release.state + '. Use a new version.');
}
console.log('Published ' + manifest.id);
