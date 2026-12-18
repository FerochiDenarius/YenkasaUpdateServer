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

// Electron Updater batches up to 1000 operations per request. Bound both
// the number of ranges and their total payload; stream one R2 read at a time.
function parseRanges(value, size) {
  if (value.length > 32768 || !value.startsWith('bytes=')) return null;
  const parts = value.slice(6).split(',');
  if (parts.length > 1000) return null;
  const ranges = parts.map(part => parseRange('bytes=' + part.trim(), size));
  if (ranges.some(range => !range)) return null;
  if (ranges.reduce((sum, range) => sum + range.length, 0) > size) return null;
  return ranges;
}

function multipartResponse(bucket, key, ranges, size, headers) {
  const boundary = 'yenkasa-' + crypto.randomUUID();
  const encoder = new TextEncoder();
  const prefixes = ranges.map(range => encoder.encode(
    '--' + boundary + '\r\nContent-Type: application/octet-stream\r\n' +
    'Content-Range: bytes ' + range.start + '-' + range.end + '/' + size + '\r\n\r\n'
  ));
  const separator = encoder.encode('\r\n');
  const ending = encoder.encode('--' + boundary + '--\r\n');
  const length = ranges.reduce((sum, range, i) =>
    sum + prefixes[i].length + range.length + separator.length, ending.length);
  // FixedLengthStream supplies an authoritative Content-Length on Workers.
  const { readable, writable } = new FixedLengthStream(length);
  const writer = writable.getWriter();
  const pump = async () => {
    try {
      for (let i = 0; i < ranges.length; i++) {
        const range = ranges[i];
        const item = await bucket.get(key, {
          range: { offset: range.start, length: range.length },
        });
        if (!item) throw new Error('Missing range object');
        const reader = item.body.getReader();
        let received = 0;
        try {
          await writer.write(prefixes[i]);
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            received += value.byteLength;
            if (received > range.length) throw new Error('Range length mismatch');
            await writer.write(value);
          }
          if (received !== range.length) throw new Error('Range length mismatch');
        } finally {
          await reader.cancel().catch(() => {});
          reader.releaseLock();
        }
        await writer.write(separator);
      }
      await writer.write(ending);
      await writer.close();
    } catch (error) {
      await writer.abort(error).catch(() => {});
    }
  };
  void pump();
  return new Response(readable, { status: 206, headers: {
    ...headers, 'Content-Type': 'multipart/byteranges; boundary=' + boundary,
    'Content-Length': String(length),
  } });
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
    const ranges = parseRanges(rangeHeader, head.size);
    if (!ranges) {
      return new Response(null, {
        status: 416,
        headers: noCacheHeaders({
          'Accept-Ranges': 'bytes',
          'Content-Range': 'bytes */' + head.size,
        }),
      });
    }
    if (ranges.length > 1) return multipartResponse(env.PACKAGES, key, ranges, head.size, headers);
    const [range] = ranges;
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
