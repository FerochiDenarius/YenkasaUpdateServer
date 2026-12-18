import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import worker from '../src/index.mjs';
import { canonicalJson, compare, version } from '../src/protocol.mjs';

test('SemVer ordering covers prerelease ordering and stable precedence', () => {
  assert.equal(compare(version('1.2.0-beta.10'), version('1.2.0-beta.2')), 1);
  assert.equal(compare(version('1.2.0'), version('1.2.0-beta.10')), 1);
  assert.equal(version('1.02.0'), null);
  assert.equal(version('1.2.0-beta.02'), null);
});

test('signed release lifecycle, compatibility, isolation and interrupted upload recovery', async () => {
  const db = new DatabaseSync(':memory:');
  for (const file of ['0001_releases.sql', '0002_developer_console.sql', '0003_electron_updater.sql']) {
    db.exec(readFileSync(new URL('../migrations/' + file, import.meta.url), 'utf8'));
  }
  const objects = new Map();
  globalThis.FixedLengthStream = class extends TransformStream { constructor() { super(); } };
  const keys = generateKeyPairSync('ed25519');
  const env = {
    ENVIRONMENT: 'staging', PUBLISH_TOKEN: 'p'.repeat(40), ADMIN_TOKEN: 'a'.repeat(40),
    RELEASE_PUBLIC_KEYS: JSON.stringify({ test: keys.publicKey.export({ format: 'der', type: 'spki' }).toString('base64') }),
    RELEASES: {
      prepare(sql) {
        const statement = db.prepare(sql);
        const bind = (...args) => ({
          first: () => statement.get(...args),
          all: () => ({ results: statement.all(...args) }),
          run: () => ({ meta: statement.run(...args) }),
        });
        return { bind, ...bind() };
      },
    },
    PACKAGES: {
      async put(key, stream, options = {}) {
        if (options.onlyIf && objects.has(key)) return null;
        const bytes = await new Response(stream).arrayBuffer();
        const digest = createHash('sha256').update(Buffer.from(bytes)).digest('hex');
        if (options.sha256 && options.sha256 !== digest) throw new Error('Checksum mismatch');
        const stored = {
          bytes, size: bytes.byteLength, checksums: { sha256: Buffer.from(digest, 'hex') },
          customMetadata: options.customMetadata,
        };
        objects.set(key, stored);
        return stored;
      },
      async head(key) { return objects.get(key); },
      async get(key, options = {}) {
        const item = objects.get(key);
        if (!item) return null;
        const bytes = options.range
          ? item.bytes.slice(options.range.offset, options.range.offset + options.range.length)
          : item.bytes;
        return { ...item, body: new Response(bytes).body };
      },
    },
  };
  const call = (path, method = 'GET', body, token, headers = {}) => worker.fetch(new Request('https://example.test' + path, {
    method, body, headers: { ...headers, ...(token ? { Authorization: 'Bearer ' + token } : {}) },
  }), env);
  const bytes = 'synthetic package';
  const manifest = {
    schemaVersion: 1, id: 'a'.repeat(32), environment: 'staging', application: 'business-suite',
    industry: 'school-management', version: '2.0.0', channel: 'stable', os: 'windows', arch: 'x64',
    minimumCoreVersion: '1.5.0', mandatorySecurityUpdate: true, notes: 'Synthetic test',
    filename: 'school.tar.gz', size: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex'),
  };
  const envelope = { manifest, signature: { algorithm: 'Ed25519', keyId: 'test',
    value: sign(null, Buffer.from(canonicalJson(manifest)), keys.privateKey).toString('base64') } };
  const root = '/v1/publish/releases';
  assert.equal((await call(root, 'POST', JSON.stringify(envelope))).status, 401);
  assert.equal((await call(root, 'POST', JSON.stringify({
    ...envelope, manifest: { ...manifest, notes: 'altered' },
  }), env.PUBLISH_TOKEN)).status, 403);
  assert.equal((await call(root, 'POST', JSON.stringify(envelope), env.PUBLISH_TOKEN)).status, 201);
  const download = '/v1/packages/' + manifest.id;
  assert.equal((await call(download)).status, 404);
  const release = root + '/' + manifest.id;
  assert.equal((await call(release + '/publish', 'POST', undefined, env.PUBLISH_TOKEN)).status, 409);
  const upload = data => call(release + '/parts/0', 'PUT', data, env.PUBLISH_TOKEN, { 'Content-Length': String(data.length) });
  assert.equal((await upload('x'.repeat(bytes.length))).status, 200);
  assert.equal((await call(release + '/publish', 'POST', undefined, env.PUBLISH_TOKEN)).status, 409);
  assert.equal((await upload(bytes)).status, 200);
  assert.equal((await call(release + '/publish', 'POST', undefined, env.PUBLISH_TOKEN)).status, 200);
  const query = '/v1/check?application=business-suite&os=windows&arch=x64&version=1.0.0';
  assert.equal((await (await call(query)).json()).update, null);
  assert.equal((await (await call(query + '&industry=school-management&coreVersion=1.4.0')).json()).update, null);
  const result = await (await call(query + '&industry=school-management&coreVersion=1.5.0')).json();
  assert.deepEqual(result.update, envelope);
  assert.equal(result.mandatory, true);
  assert.equal(await (await call(download)).text(), bytes);
  assert.equal((await call('/v1/admin/releases/' + manifest.id + '/withdraw', 'POST', undefined, env.PUBLISH_TOKEN)).status, 401);
  assert.equal((await call('/v1/admin/releases/' + manifest.id + '/withdraw', 'POST', undefined, env.ADMIN_TOKEN)).status, 200);
  assert.equal((await call(download)).status, 404);
  assert.deepEqual(db.prepare('SELECT new_state FROM release_audit ORDER BY id').all().map(row => row.new_state),
    ['draft', 'published', 'withdrawn']);

  // Core release packages must match their signed platform and architecture.
  const variants = [
    ['b', 'macos', 'x64', 'suite.pkg', 201],
    ['c', 'macos', 'arm64', 'suite.pkg', 201],
    ['d', 'macos', 'x64', 'suite.dmg', 201],
    ['e', 'windows', 'x64', 'suite.exe', 201],
    ['f', 'windows', 'x64', 'suite.pkg', 400],
    ['1', 'macos', 'x64', 'suite.exe', 400],
    ['2', 'macos', 'x64', 'suite.zip', 400],
    ['3', 'macos', 'x64', 'suite.tar.gz', 400],
  ];
  for (const [id, os, arch, filename, status] of variants) {
    const m = { ...manifest, id: id.repeat(32), industry: '', minimumCoreVersion: null,
      mandatorySecurityUpdate: false, os, arch, filename,
      version: filename === 'suite.dmg' ? '2.0.1' : manifest.version };
    const signed = { manifest: m, signature: { ...envelope.signature,
      value: sign(null, Buffer.from(canonicalJson(m)), keys.privateKey).toString('base64') } };
    assert.equal((await call(root, 'POST', JSON.stringify(signed), env.PUBLISH_TOKEN)).status, status, filename + ' ' + os + ' ' + arch);
    if (status !== 201 || filename !== 'suite.pkg') continue;
    const base = root + '/' + m.id;
    assert.equal((await call(base + '/parts/0', 'PUT', bytes, env.PUBLISH_TOKEN,
      { 'Content-Length': String(bytes.length) })).status, 200);
    assert.equal((await call(base + '/publish', 'POST', undefined, env.PUBLISH_TOKEN)).status, 200);
    const macQuery = '/v1/check?application=business-suite&os=macos&arch=' + arch + '&version=1.0.0';
    assert.deepEqual((await (await call(macQuery)).json()).update, signed);
    assert.equal((await (await call(query)).json()).update, null);
    assert.equal(await (await call('/v1/packages/' + m.id)).text(), bytes);
  }

  const coreBytes = Buffer.from('synthetic signed Windows installer');
  const coreManifest = {
    schemaVersion: 1, id: '9'.repeat(32), environment: 'staging', application: 'business-suite',
    industry: '', version: '3.0.0', channel: 'beta', os: 'windows', arch: 'x64',
    minimumCoreVersion: null, mandatorySecurityUpdate: false, notes: 'Synthetic feed notes',
    filename: 'YenkasaBusinessSuite-3.0.0-x64.exe', size: coreBytes.length,
    sha256: createHash('sha256').update(coreBytes).digest('hex'),
    sha512: createHash('sha512').update(coreBytes).digest('base64'),
  };
  const coreEnvelopeFor = value => ({
    manifest: value,
    signature: { algorithm: 'Ed25519', keyId: 'test',
      value: sign(null, Buffer.from(canonicalJson(value)), keys.privateKey).toString('base64') },
  });
  assert.equal((await call(root, 'POST', JSON.stringify(coreEnvelopeFor({
    ...coreManifest, sha512: 'not-base64',
  })), env.PUBLISH_TOKEN)).status, 400);
  const coreEnvelope = coreEnvelopeFor(coreManifest);
  assert.equal((await call(root, 'POST', JSON.stringify(coreEnvelope), env.PUBLISH_TOKEN)).status, 201);
  const coreRelease = root + '/' + coreManifest.id;
  assert.equal((await call(coreRelease + '/parts/0', 'PUT', coreBytes, env.PUBLISH_TOKEN,
    { 'Content-Length': String(coreBytes.length) })).status, 200);
  const blockmap = Buffer.from('synthetic blockmap');
  const blockmapSha256 = createHash('sha256').update(blockmap).digest('hex');
  assert.equal((await call(coreRelease + '/blockmap', 'PUT', blockmap, env.PUBLISH_TOKEN, {
    'Content-Length': String(blockmap.length), 'X-Blockmap-SHA256': blockmapSha256,
  })).status, 200);
  assert.equal((await call(coreRelease + '/publish', 'POST', undefined, env.PUBLISH_TOKEN)).status, 200);
  assert.equal(db.prepare('SELECT sha512 FROM releases WHERE id=?').get(coreManifest.id).sha512, coreManifest.sha512);

  const feedPath = '/v1/electron-updater/windows/x64/beta.yml';
  const feedResponse = await call(feedPath);
  assert.equal(feedResponse.status, 200);
  assert.match(feedResponse.headers.get('Content-Type'), /application\/x-yaml/);
  const feed = await feedResponse.text();
  const headFeed = await call(feedPath, 'HEAD');
  assert.equal(headFeed.status, 200);
  assert.ok(Number(headFeed.headers.get('Content-Length')) > 0);
  assert.equal(await headFeed.text(), '');
  assert.equal((await call(feedPath, 'POST')).status, 404);
  assert.ok(feed.includes('version: ' + coreManifest.version));
  assert.ok(feed.includes('url: ' + coreManifest.filename));
  assert.ok(feed.includes('sha512: ' + coreManifest.sha512));
  assert.ok(feed.includes('releaseNotes: ' + JSON.stringify(coreManifest.notes)));

  const assetPath = '/v1/electron-updater/windows/x64/' + coreManifest.filename;
  assert.equal(await (await call(assetPath)).text(), coreBytes.toString());
  const range = await call(assetPath, 'GET', undefined, undefined, { Range: 'bytes=2-8' });
  assert.equal(range.status, 206);
  assert.equal(range.headers.get('Content-Range'), `bytes 2-8/${coreBytes.length}`);
  assert.equal(await range.text(), coreBytes.subarray(2, 9).toString());
  const multi = await call(assetPath, 'GET', undefined, undefined, { Range: 'bytes=0-1,4-5' });
  assert.equal(multi.status, 206);
  const boundary = /^multipart\/byteranges; boundary=(.+)$/.exec(multi.headers.get('Content-Type'))[1];
  const expected = [ [0, 1], [4, 5] ].map(([start, end]) =>
    '--' + boundary + '\r\nContent-Type: application/octet-stream\r\n' +
    'Content-Range: bytes ' + start + '-' + end + '/' + coreBytes.length + '\r\n\r\n' +
    coreBytes.subarray(start, end + 1).toString() + '\r\n'
  ).join('') + '--' + boundary + '--\r\n';
  assert.equal(Number(multi.headers.get('Content-Length')), Buffer.byteLength(expected));
  assert.equal(await multi.text(), expected);
  for (const invalid of ['bytes=0-1,999-1000', 'bytes=4-2', 'bytes=0-1,', 'bytes=0-1,abc']) {
    const rejected = await call(assetPath, 'GET', undefined, undefined, { Range: invalid });
    assert.equal(rejected.status, 416);
    assert.equal(rejected.headers.get('Content-Range'), 'bytes */' + coreBytes.length);
  }
  const suffix = await call(assetPath, 'GET', undefined, undefined, { Range: 'bytes=-3' });
  assert.equal(suffix.status, 206);
  assert.equal(await suffix.text(), coreBytes.subarray(-3).toString());
  assert.equal(await (await call(assetPath + '.blockmap')).text(), blockmap.toString());

  const coreCheck = await (await call(
    '/v1/check?application=business-suite&os=windows&arch=x64&version=2.0.0&channel=beta',
  )).json();
  assert.equal(coreCheck.update.manifest.sha512, coreManifest.sha512);
  assert.equal((await call('/v1/admin/releases/' + coreManifest.id + '/withdraw',
    'POST', undefined, env.ADMIN_TOKEN)).status, 200);
  assert.equal((await call(feedPath)).status, 404);
  assert.equal((await call(assetPath)).status, 404);
});
