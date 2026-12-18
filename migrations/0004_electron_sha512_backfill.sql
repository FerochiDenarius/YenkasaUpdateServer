-- Recover SHA-512 from existing signed release manifests.
-- Preserve original manifests, signatures and package objects.
UPDATE releases
SET sha512 = json_extract(manifest, '$.sha512')
WHERE sha512 IS NULL
  AND json_valid(manifest)
  AND json_type(manifest, '$.sha512') = 'text'
  AND length(json_extract(manifest, '$.sha512')) = 88;
