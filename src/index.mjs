import { assemble, blockmapKey, objectKey, partKey } from './storage.mjs';
import { canonicalJson, compare, platform, sha256, slug, validSha512, version, maxParts, partSize } from './protocol.mjs';
import { handleEu } from './eu.mjs';

const encoder = new TextEncoder();
const noCache = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
const json = (payload, status = 200) => Response.json(payload, { status, headers: noCache });
const fail = (message, status) => { throw new HttpError(message, status); };
class HttpError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

async function bodyJson(request) {
  const reader = request.body?.getReader();
  if (!reader) fail('JSON body required', 400);
  const decoder = new TextDecoder();
  let size = 0, body = '';
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 32768) {
        await reader.cancel();
        fail('JSON body too large', 413);
      }
      body += decoder.decode(value, { stream: true });
    }
    return JSON.parse(body + decoder.decode());
  } catch (error) {
    if (error instanceof HttpError) throw error;
    fail('Invalid JSON', 400);
  }
}

async function authorize(request, secret) {
  const value = request.headers.get('Authorization') ?? '';
  if (typeof secret !== 'string' || secret.length < 32 || value.length > 1024) fail('Unauthorized', 401);
  const [a, b] = await Promise.all([value, 'Bearer ' + secret].map(text =>
    crypto.subtle.digest('SHA-256', encoder.encode(text))));
  const actual = new Uint8Array(a), expected = new Uint8Array(b);
  let difference = 0;
  for (let i = 0; i < actual.length; i++) difference |= actual[i] ^ expected[i];
  if (difference) fail('Unauthorized', 401);
}

async function validateEnvelope(envelope, env) {
  const m = envelope?.manifest;
  const s = envelope?.signature;
  const parsed = version(m?.version);
  const suffixes = m?.industry ? ['.tar.gz'] : m?.os === 'windows' ? ['.exe'] : ['.dmg', '.pkg'];
  if (!m || m.schemaVersion !== 1 || m.environment !== env.ENVIRONMENT ||
      typeof m.id !== 'string' || !/^[a-f0-9]{32}$/.test(m.id) ||
      typeof m.application !== 'string' || !slug.test(m.application) ||
      typeof m.industry !== 'string' || (m.industry && !slug.test(m.industry)) ||
      !platform(m.os, m.arch) || !parsed || !['stable', 'beta'].includes(m.channel) ||
      (m.channel === 'stable' && parsed.preview.length) ||
      (m.industry ? !version(m.minimumCoreVersion) : m.minimumCoreVersion !== null) ||
      typeof m.mandatorySecurityUpdate !== 'boolean' ||
      typeof m.notes !== 'string' || m.notes.length > 8000 ||
      typeof m.sha256 !== 'string' || !sha256.test(m.sha256) ||
      (m.sha512 !== undefined && !validSha512(m.sha512)) ||
      typeof m.filename !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,139}$/.test(m.filename) ||
      !suffixes.some(suffix => m.filename.endsWith(suffix)) || !Number.isSafeInteger(m.size) || m.size < 1 ||
      m.size > maxParts * partSize || s?.algorithm !== 'Ed25519' ||
      typeof s.keyId !== 'string' || !slug.test(s.keyId) || typeof s.value !== 'string') {
    fail('Invalid release manifest', 400);
  }
  const keys = JSON.parse(env.RELEASE_PUBLIC_KEYS ?? '{}');
  if (!Object.hasOwn(keys, s.keyId)) fail('Unknown signing key', 403);
  let valid = false;
  try {
    const decode = value => Uint8Array.from(atob(value), char => char.charCodeAt(0));
    const key = await crypto.subtle.importKey('spki', decode(keys[s.keyId]), 'Ed25519', false, ['verify']);
    valid = await crypto.subtle.verify('Ed25519', key, decode(s.value), encoder.encode(canonicalJson(m)));
  } catch {
    // Invalid signatures and malformed key material fail closed.
  }
  if (!valid) fail('Invalid release signature', 403);
  return m;
}

const rowEnvelope = row => ({
  manifest: JSON.parse(row.manifest),
  signature: { algorithm: 'Ed25519', keyId: row.key_id, value: row.signature },
});

async function check(url, db) {
  const q = url.searchParams;
  const application = q.get('application') ?? '';
  const industry = q.get('industry') ?? '';
  const os = q.get('os'), arch = q.get('arch');
  const channel = q.get('channel') ?? 'stable';
  const current = version(q.get('version'));
  const core = version(q.get('coreVersion'));
  if (!slug.test(application) || (industry && !slug.test(industry)) ||
      !platform(os, arch) || !current || (industry && !core) || !['stable', 'beta'].includes(channel)) {
    fail('Invalid update query', 400);
  }
  const { results } = await db.prepare(
    "SELECT * FROM releases WHERE application=? AND industry=? AND os=? AND arch=? AND state='published' AND channel IN ('stable',?)"
  ).bind(application, industry, os, arch, channel).all();
  const compatible = results.map(rowEnvelope).filter(({ manifest: m }) =>
    compare(version(m.version), current) > 0 &&
    (!industry || compare(core, version(m.minimumCoreVersion)) >= 0));
  compatible.sort((a, b) => compare(version(b.manifest.version), version(a.manifest.version)) ||
    Number(b.manifest.channel === 'stable') - Number(a.manifest.channel === 'stable'));
  const latest = compatible.find(({ manifest }) => manifest.mandatorySecurityUpdate) ?? compatible[0];
  if (!latest) return json({ update: null });
  return json({
    update: latest,
    mandatory: latest.manifest.mandatorySecurityUpdate,
    packagePath: '/v1/packages/' + latest.manifest.id,
  });
}

async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname, method = request.method, db = env.RELEASES;
  if (method === 'GET' && path === '/health') {
    await db.prepare('SELECT 1').first();
    return json({ ok: true, environment: env.ENVIRONMENT });
  }
  if (method === 'GET' && path === '/v1/check') return check(url, db);
  const electronUpdater = await handleEu(request, url, db, env);
  if (electronUpdater) return electronUpdater;
  if (method === 'POST' && path === '/v1/admin/targets') {
    await authorize(request, env.ADMIN_TOKEN);
    const target = await bodyJson(request);
    const { application, industry = '', name } = target ?? {};
    if (typeof application !== 'string' || !slug.test(application) || typeof industry !== 'string' ||
        (industry && !slug.test(industry)) || typeof name !== 'string' || !name.trim() || name.length > 120) {
      fail('Invalid target', 400);
    }
    const created = await db.prepare(
      "INSERT INTO targets (application,industry,name) SELECT ?,?,? WHERE ?='' OR EXISTS (SELECT 1 FROM targets WHERE application=? AND industry='') ON CONFLICT DO NOTHING"
    ).bind(application, industry, name.trim(), industry, application).run();
    if (!created.meta.changes) fail('Target exists or product is missing', 409);
    return json({ application, industry, name: name.trim() }, 201);
  }
  if (method === 'POST' && path === '/v1/publish/releases') {
    await authorize(request, env.PUBLISH_TOKEN);
    const envelope = await bodyJson(request);
    const m = await validateEnvelope(envelope, env);
    const { keyId, value } = envelope.signature;
    const now = new Date().toISOString();
    const created = await db.prepare(
        "INSERT INTO releases (id,application,industry,version,channel,os,arch,manifest,key_id,signature,sha512,released_at,state_changed_at,actor) SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,'publisher' WHERE EXISTS (SELECT 1 FROM targets WHERE application=? AND industry=?) ON CONFLICT DO NOTHING"
    ).bind(m.id, m.application, m.industry, m.version, m.channel, m.os, m.arch,
        canonicalJson(m), keyId, value, m.sha512 ?? null, now, now, m.application, m.industry).run();
    if (!created.meta.changes) {
      const existing = await db.prepare('SELECT * FROM releases WHERE id=?').bind(m.id).first();
      if (existing?.manifest === canonicalJson(m) && existing.key_id === keyId && existing.signature === value) {
        return json({ id: m.id, state: existing.state });
      }
      fail('Release already exists or target is missing', 409);
    }
    return json({ id: m.id, state: 'draft' }, 201);
  }
  const download = /^\/v1\/packages\/([a-f0-9]{32})$/.exec(path);
  const publishing = /^\/v1\/publish\/releases\/([a-f0-9]{32})\/(package|publish|blockmap|parts\/([0-9]{1,9}))$/.exec(path);
  const admin = /^\/v1\/admin\/releases\/([a-f0-9]{32})\/(withdraw|revoke)$/.exec(path);
  const operation = publishing ?? admin;
  if (download && ['GET', 'HEAD'].includes(method)) {
    const row = await db.prepare("SELECT * FROM releases WHERE id=? AND state='published'").bind(download[1]).first();
    if (!row) fail('Package not available', 404);
    const { manifest } = rowEnvelope(row);
    const item = await env.PACKAGES.get(objectKey(manifest));
    if (!item) fail('Package not available', 404);
    if (method === 'HEAD') await item.body.cancel();
    return new Response(method === 'HEAD' ? null : item.body, { headers: {
      ...noCache, 'Content-Type': 'application/octet-stream', 'Content-Length': String(item.size),
      'Content-Disposition': 'attachment; filename="' + manifest.filename + '"',
    } });
  }
  if (!operation || method !== ((operation[2] === 'package' || operation[2] === 'blockmap' || operation[3]) ? 'PUT' : 'POST')) fail('Not found', 404);
  await authorize(request, admin ? env.ADMIN_TOKEN : env.PUBLISH_TOKEN);
  const [, id, action] = operation;
  const row = await db.prepare('SELECT * FROM releases WHERE id=?').bind(id).first();
  if (!row) fail('Unknown release', 404);
  const { manifest } = rowEnvelope(row);
  if (operation[3]) {
    const offset = Number(operation[3]);
    if (row.state !== 'draft') fail('Release is not a draft', 409);
    if (offset % partSize || offset >= manifest.size || !request.body ||
        request.headers.get('Content-Length') !== String(Math.min(partSize, manifest.size - offset))) {
      fail('Invalid package part', 400);
    }
    await env.PACKAGES.put(partKey(objectKey(manifest), offset), request.body);
    return json({ id, offset });
  }
  if (action === 'package') {
    if (row.state !== 'draft') fail('Release is not a draft', 409);
    if (!request.body || request.headers.get('Content-Length') !== String(manifest.size)) {
      fail('Package length does not match manifest', 400);
    }
    await env.PACKAGES.put(objectKey(manifest), request.body, {
      sha256: manifest.sha256,
      onlyIf: new Headers({ 'If-None-Match': '*' }),
    });
    return json({ id });
  }
  if (action === 'blockmap') {
    if (row.state !== 'draft') fail('Release is not a draft', 409);
    const size = Number(request.headers.get('Content-Length'));
    const digest = request.headers.get('X-Blockmap-SHA256') ?? '';
    if (!request.body || !Number.isSafeInteger(size) || size < 1 || size > 8 * 1024 * 1024 ||
        !sha256.test(digest)) fail('Invalid blockmap', 400);
    const key = blockmapKey(manifest);
    const existing = await env.PACKAGES.head(key);
    if (existing) {
      if (existing.size === size && existing.customMetadata?.sha256 === digest) return json({ id });
      fail('Blockmap already exists', 409);
    }
    const uploaded = await env.PACKAGES.put(key, request.body, {
      customMetadata: { sha256: digest },
      onlyIf: new Headers({ 'If-None-Match': '*' }),
    });
    if (!uploaded) {
      const current = await env.PACKAGES.head(key);
      if (current?.size === size && current.customMetadata?.sha256 === digest) return json({ id });
      fail('Blockmap already exists', 409);
    }
    return json({ id });
  }
  const state = { publish: 'published', withdraw: 'withdrawn', revoke: 'revoked' }[action];
  if (row.state === state) return json({ id, state });
  if (!({ publish: ['draft'], withdraw: ['published'], revoke: ['draft', 'published', 'withdrawn'] }[action]).includes(row.state)) {
    fail('Invalid release state transition', 409);
  }
  if (action === 'publish') {
    await validateEnvelope(rowEnvelope(row), env);
    if (manifest.sha512 !== undefined && row.sha512 !== manifest.sha512) fail('Release SHA-512 does not match its signed manifest', 409);
    const item = await assemble(env.PACKAGES, objectKey(manifest), manifest);
    const digest = item?.checksums.sha256;
    const hex = digest && Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
    if (item?.size !== manifest.size || hex !== manifest.sha256) fail('Verified package is missing', 409);
  }
  const updated = await db.prepare('UPDATE releases SET state=?,state_changed_at=?,actor=? WHERE id=? AND state=?')
    .bind(state, new Date().toISOString(), admin ? 'administrator' : 'publisher', id, row.state).run();
  if (!updated.meta.changes) fail('Release changed concurrently', 409);
  return json({ id, state });
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (error) {
      if (error instanceof HttpError) return json({ error: error.message }, error.status);
      console.error('Update request failed', error?.name);
      return json({ error: 'Update service unavailable' }, 503);
    }
  },
};
