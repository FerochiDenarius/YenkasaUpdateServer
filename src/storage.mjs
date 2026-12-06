import { maxParts, partSize } from './protocol.mjs';

export function objectKey(manifest) {
  return 'releases/' + manifest.id + '/' + manifest.sha256;
}

export function blockmapKey(manifest) {
  return objectKey(manifest) + '.blockmap';
}

export function partKey(objectKey, offset) {
  return 'upload-parts/' + objectKey + '/' + offset;
}

export async function assemble(bucket, key, manifest) {
  const { size, sha256 } = manifest;
  if (!await bucket.head(key)) {
    const count = Math.ceil(size / partSize);
    if (count > maxParts) return null;
    const { readable, writable } = new FixedLengthStream(size);
    const write = async () => {
      for (let offset = 0; offset < size; offset += partSize) {
        const part = await bucket.get(partKey(key, offset));
        if (!part) throw new Error('Missing upload part');
        await part.body.pipeTo(writable, { preventClose: true });
      }
      await writable.close();
    };
    try {
      await Promise.all([
        write().catch(async error => {
          await writable.abort(error).catch(() => {});
          throw error;
        }),
        bucket.put(key, readable, { sha256, onlyIf: new Headers({ 'If-None-Match': '*' }) }),
      ]);
    } catch {
      return null;
    }
  }
  return bucket.head(key);
}
