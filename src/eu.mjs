import { validSha512, compare, version } from './protocol.mjs';
import { blockmapKey, objectKey } from './storage.mjs';

const feedPath = '/v1/electron-updater/windows/x64/';
const yamlString = value => {
  if (/^[A-Za-z0-9_.+/=-][A-Za-z0-9_.+/= -]*$/.test(value) &&
      !['true', 'false', 'null', '~'].includes(value)) return value;
  return JSON.stringify(value);
};

function renderYaml(manifest, releasedAt) {
  const file = manifest.filename;
  return [
    'version: ' + yamlString(manifest.version),
    'files:',
    '  - url: ' + yamlString(file),
    '    sha512: ' + yamlString(manifest.sha512),
    '    size: ' + manifest.size,
    'path: ' + yamlString(file),
    'sha512: ' + yamlString(manifest.sha512),
    'releaseDate: ' + yamlString(releasedAt),
    'releaseNotes: ' + JSON.stringify(manifest.notes),
    '',
  ].join('\n');
}

function noCacheHeaders(extra = {}) {
  return {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extra,
  };
}

function notFound() {
  return new Response('', { status: 404, headers: noCacheHeaders() });
}

function parseRange(value, size) {
  if (!value || value.includes(',')) return null;
  const match = /^bytes=(\d*)-(\d*)$/.exec(value.trim());
  if (!match || (!match[1] && !match[2])) return null;
  let start, end;
  if (!match[1]) {
    const suffix = Number(match[2]);
    if (!Number.isSafeInteger(suffix) || suffix < 1) return null;
    start = Math.max(0, size - suffix);
    end = size - 1;
  } else {
    start = Number(match[1]);
    end = match[2] ? Number(match[2]) : size - 1;
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start >= size || start > end) {
      return null;
    }
    end = Math.min(end, size - 1);
  }
  return { start, end, length: end - start + 1 };
}

function compatibleManifest(row) {
  const manifest = JSON.parse(row.manifest);
  return manifest.application === 'business-suite' && manifest.industry === '' &&
    manifest.os === 'windows' && manifest.arch === 'x64' &&
    ['stable', 'beta'].includes(manifest.channel) &&
    manifest.version === row.version && manifest.sha512 === row.sha512 &&
    validSha512(manifest.sha512) && /^[a-f0-9]{64}$/.test(manifest.sha256) &&
    /^[A-Za-z0-9][A-Za-z0-9._-]{0,135}\.exe$/i.test(manifest.filename) &&
    Number.isSafeInteger(manifest.size) && manifest.size > 0;
}

async function serveObject(request, env, key, filename, expectedSize) {
  const head = await env.PACKAGES.head(key);
  if (!head || head.size !== expectedSize) return notFound();

  const headers = noCacheHeaders({
    'Accept-Ranges': 'bytes',
    'Content-Type': 'application/octet-stream',
    'Content-Disposition': 'attachment; filename="' + filename + '"',
  });
  if (request.method === 'HEAD') {
    headers['Content-Length'] = String(head.size);
    return new Response(null, { headers });
  }

  const rangeHeader = request.headers.get('Range');
  if (rangeHeader !== null) {
    const range = parseRange(rangeHeader, head.size);
    if (!range) {
      return new Response(null, {
        status: 416,
        headers: noCacheHeaders({
          'Accept-Ranges': 'bytes',
          'Content-Range': 'bytes */' + head.size,
        }),
      });
    }
    const item = await env.PACKAGES.get(key, {
      range: { offset: range.start, length: range.length },
    });
    if (!item) return notFound();
    headers['Content-Length'] = String(range.length);
    headers['Content-Range'] = `bytes ${range.start}-${range.end}/${head.size}`;
    return new Response(item.body, { status: 206, headers });
  }

  const item = await env.PACKAGES.get(key);
  if (!item) return notFound();
  headers['Content-Length'] = String(head.size);
  return new Response(item.body, { headers });
}

async function serveFeed(request, path, db) {
  if (!['GET', 'HEAD'].includes(request.method)) return null;
  const match = /^\/v1\/electron-updater\/windows\/x64\/(beta|latest)\.yml$/.exec(path);
  if (!match) return null;
  const dbChannel = match[1] === 'latest' ? 'stable' : 'beta';
  const { results } = await db.prepare(
    "SELECT id,version,channel,released_at,sha512,manifest FROM releases " +
    "WHERE application='business-suite' AND industry='' AND os='windows' AND arch='x64' " +
    "AND state='published' AND channel IN ('stable',?) AND sha512 IS NOT NULL"
  ).bind(dbChannel).all();
  const releases = results.filter(row => compatibleManifest(row));
  releases.sort((a, b) => compare(version(b.version), version(a.version)) ||
    Number(b.channel === 'stable') - Number(a.channel === 'stable'));
  const row = releases[0];
  if (!row) return notFound();

  const manifest = JSON.parse(row.manifest);
  const body = renderYaml(manifest, row.released_at);
  return new Response(request.method === 'HEAD' ? null : body, {
    headers: noCacheHeaders({
      'Content-Type': 'application/x-yaml; charset=utf-8',
      'Content-Length': String(new TextEncoder().encode(body).length),
    }),
  });
}

async function serveAsset(request, path, db, env) {
  if (!['GET', 'HEAD'].includes(request.method)) return null;
  const match = /^\/v1\/electron-updater\/windows\/x64\/([A-Za-z0-9][A-Za-z0-9._-]{0,135}\.exe)(\.blockmap)?$/i.exec(path);
  if (!match) return null;
  const [, filename, blockmapSuffix] = match;
  const { results } = await db.prepare(
    "SELECT id,version,sha512,manifest FROM releases WHERE application='business-suite' " +
    "AND industry='' AND os='windows' AND arch='x64' AND state='published' AND sha512 IS NOT NULL"
  ).all();
  const rows = results.filter(row => compatibleManifest(row) &&
    JSON.parse(row.manifest).filename === filename);
  if (rows.length !== 1) return notFound();
  const manifest = JSON.parse(rows[0].manifest);

  if (blockmapSuffix) {
    const key = blockmapKey(manifest);
    const item = await env.PACKAGES.head(key);
    if (!item || !/^[a-f0-9]{64}$/.test(item.customMetadata?.sha256 ?? '') ||
        !Number.isSafeInteger(item.size) || item.size < 1 || item.size > 8 * 1024 * 1024) {
      return notFound();
    }
    return serveObject(request, env, key, filename + '.blockmap', item.size);
  }
  return serveObject(request, env, objectKey(manifest), filename, manifest.size);
}

export async function handleEu(request, url, db, env) {
  const feed = await serveFeed(request, url.pathname, db);
  if (feed) return feed;
  return serveAsset(request, url.pathname, db, env);
}
