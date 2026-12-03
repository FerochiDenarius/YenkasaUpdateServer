import { createHash, createPublicKey, randomUUID, verify } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { rm, rename } from 'node:fs/promises';
import { join } from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { canonicalJson, compare, platform, sha256, version } from '../src/protocol.mjs';

export async function checkUpdate({ baseUrl, target, keys, signal }) {
  const base = new URL(baseUrl);
  if (base.protocol !== 'https:') throw new Error('Update service requires HTTPS');
  const check = new URL('/v1/check', base);
  for (const [key, value] of Object.entries(target)) {
    if (key !== 'environment') check.searchParams.set(key, value);
  }
  const response = await fetch(check, { redirect: 'error', signal });
  if (!response.ok) throw new Error('Update check failed');
  const { update } = await response.json();
  if (update === null) return null;
  const { manifest: m, signature: s } = update;
  if (s?.algorithm !== 'Ed25519' || !Object.hasOwn(keys, s.keyId) ||
      !verify(null, Buffer.from(canonicalJson(m)), createPublicKey(keys[s.keyId]), Buffer.from(s.value, 'base64'))) {
    throw new Error('Untrusted update signature');
  }
  const installed = version(target.version), next = version(m.version);
  const core = version(target.coreVersion), minimum = version(m.minimumCoreVersion);
  if (m.schemaVersion !== 1 || m.environment !== target.environment ||
      m.application !== target.application || m.industry !== (target.industry ?? '') ||
      !platform(m.os, m.arch) || m.os !== target.os || m.arch !== target.arch ||
      (m.channel !== 'stable' && !(target.channel === 'beta' && m.channel === 'beta')) ||
      !installed || !next || compare(next, installed) <= 0 ||
      (m.industry && (!core || !minimum || compare(core, minimum) < 0)) ||
      !/^[a-f0-9]{32}$/.test(m.id) || !sha256.test(m.sha256) ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,139}$/.test(m.filename) ||
      !Number.isSafeInteger(m.size) || m.size < 1) throw new Error('Incompatible update');
  return m;
}

export async function downloadUpdate({ baseUrl, target, keys, directory, signal, onProgress, onVerifying }) {
  const m = await checkUpdate({ baseUrl, target, keys, signal });
  if (!m) return null;
  const packageResponse = await fetch(new URL('/v1/packages/' + m.id, baseUrl), { redirect: 'error', signal });
  if (!packageResponse.ok || !packageResponse.body) throw new Error('Update download failed');
  const finalPath = join(directory, m.id + '-' + m.filename);
  const temporaryPath = finalPath + '.' + randomUUID() + '.partial';
  const hash = createHash('sha256');
  let length = 0;
  const digest = new Transform({
    transform(chunk, _encoding, callback) {
      length += chunk.length;
      if (length > m.size) return callback(new Error('Update exceeds signed size'));
      hash.update(chunk);
      try {
        onProgress?.({ received: length, total: m.size });
      } catch (error) {
        return callback(error);
      }
      callback(null, chunk);
    },
  });
  try {
    await pipeline(Readable.fromWeb(packageResponse.body), digest, createWriteStream(temporaryPath, { flags: 'wx', mode: 0o600 }), { signal });
    onVerifying?.();
    signal?.throwIfAborted();
    if (length !== m.size || hash.digest('hex') !== m.sha256) throw new Error('Update checksum mismatch');
    await rename(temporaryPath, finalPath);
    return { path: finalPath, manifest: m };
  } finally {
    await rm(temporaryPath, { force: true });
  }
}
