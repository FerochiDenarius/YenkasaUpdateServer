import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

test('Recover existing SHA-512 without changing signed manifests', () => {
  const db = new DatabaseSync(':memory:');

  db.exec(`
    CREATE TABLE releases (
      id TEXT PRIMARY KEY,
      manifest TEXT NOT NULL,
      signature TEXT NOT NULL
    );
  `);

  const digest = createHash('sha512')
    .update('existing installer')
    .digest('base64');

  const manifest = JSON.stringify({
    version: '0.1.13',
    sha512: digest
  });

  const insert = db.prepare(
    'INSERT INTO releases VALUES (?, ?, ?)'
  );

  insert.run('existing', manifest, 'original-signature');
  insert.run('legacy', '{"version":"0.1.8"}', 'legacy-signature');

  for (const file of [
    '0003_electron_updater.sql',
    '0004_electron_sha512_backfill.sql'
  ]) {
    db.exec(readFileSync(
      new URL('../migrations/' + file, import.meta.url),
      'utf8'
    ));
  }

  const recovered = db.prepare(
    'SELECT * FROM releases WHERE id=?'
  ).get('existing');

  assert.equal(recovered.sha512, digest);
  assert.equal(recovered.manifest, manifest);
  assert.equal(recovered.signature, 'original-signature');

  const legacy = db.prepare(
    'SELECT * FROM releases WHERE id=?'
  ).get('legacy');

  assert.equal(legacy.sha512, null);

  db.close();
});
