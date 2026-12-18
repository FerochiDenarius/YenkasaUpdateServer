import assert from 'node:assert/strict';
const base = 'https://yenkasa-update-server-staging.enkasa-ontrol-enter.workers.dev';
const url = base + '/v1/electron-updater/windows/x64/YenkasaBusinessSuite-0.1.10-x64.exe';
const size = 119858040;
const get = (range, method = 'GET') => fetch(url, {
  method, redirect: 'error', signal: AbortSignal.timeout(30000),
  headers: range ? { Range: range } : {},
});
const head = await get(null, 'HEAD');
assert.equal(head.status, 200);
assert.equal(Number(head.headers.get('content-length')), size);
const ranges = [[0, 31], [4096, 4159], [size - 32, size - 1]];
const expected = [];
for (const [start, end] of ranges) {
  const response = await get('bytes=' + start + '-' + end);
  assert.equal(response.status, 206);
  assert.equal(response.headers.get('content-range'), 'bytes ' + start + '-' + end + '/' + size);
  const bytes = Buffer.from(await response.arrayBuffer());
  assert.equal(bytes.length, end - start + 1);
  expected.push(bytes);
}
const response = await get('bytes=' + ranges.map(r => r.join('-')).join(','));
assert.equal(response.status, 206);
const boundary = /^multipart\/byteranges; boundary=(.+)$/.exec(response.headers.get('content-type'))?.[1];
assert.ok(boundary);
const parts = ranges.flatMap(([start, end], i) => [
  Buffer.from('--' + boundary + '\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes ' + start + '-' + end + '/' + size + '\r\n\r\n'),
  expected[i], Buffer.from('\r\n'),
]);
parts.push(Buffer.from('--' + boundary + '--\r\n'));
const body = Buffer.from(await response.arrayBuffer());
assert.deepEqual(body, Buffer.concat(parts));
assert.equal(Number(response.headers.get('content-length')), body.length);
const invalid = await get('bytes=' + size + '-');
assert.equal(invalid.status, 416);
assert.equal(invalid.headers.get('content-range'), 'bytes */' + size);
await invalid.body?.cancel();
console.log('PASS: staging installer HEAD, single ranges, multipart bytes and invalid range rejection');
