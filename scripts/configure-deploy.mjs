import { readFile, writeFile } from 'node:fs/promises';

const environment = process.argv[2];
const { UPDATE_D1_ID, UPDATE_D1_NAME, UPDATE_R2_BUCKET, UPDATE_PUBLIC_KEYS } = process.env;
if (!['staging', 'production'].includes(environment) ||
    !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(UPDATE_D1_ID ?? '') ||
    UPDATE_D1_ID.startsWith('00000000-') ||
    !UPDATE_D1_NAME?.startsWith('yenkasa-updates-') ||
    !UPDATE_R2_BUCKET?.startsWith('yenkasa-updates-') || !UPDATE_PUBLIC_KEYS) {
  throw new Error('Set verified Update Server bindings and signing public keys for this environment.');
}
const publicKeys = JSON.parse(UPDATE_PUBLIC_KEYS);
if (!Object.keys(publicKeys).length) throw new Error('At least one trusted release public key is required');
const config = JSON.parse(await readFile('wrangler.jsonc', 'utf8'));
const target = config.env[environment];
Object.assign(target.d1_databases[0], { database_id: UPDATE_D1_ID, database_name: UPDATE_D1_NAME });
target.r2_buckets[0].bucket_name = UPDATE_R2_BUCKET;
target.vars.RELEASE_PUBLIC_KEYS = JSON.stringify(publicKeys);
await writeFile('wrangler.deploy.json', JSON.stringify(config, null, 2) + '\n');
