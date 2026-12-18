# Yenkasa Update Server

A Cloudflare Worker distributes signed releases for Yenkasa Business Suite, Builders Stock, and Developer Console. Business Suite core and each industry have separate release histories. The update API does not query the Control Center or enforce subscription status.

## Release API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | /health | Check Worker and D1 connectivity |
| GET | /v1/check | Query by application, industry (optional), version, coreVersion (required for industries), channel, os, and arch |
| GET / HEAD | /v1/packages/{id} | Stream or inspect a published package |
| GET | /v1/electron-updater/windows/x64/{channel}.yml | Electron Updater feed for Business Suite core Windows x64 (`beta` or `latest`) |
| GET / HEAD | /v1/electron-updater/windows/x64/{filename}[.blockmap] | Published installer and optional adjacent blockmap; supports single byte ranges |
| POST | /v1/admin/targets | Register a product or an industry under a registered product |
| POST | /v1/publish/releases | Create a draft from an Ed25519-signed manifest |
| PUT | /v1/publish/releases/{id}/package | Upload a whole package within the account's request limit |
| PUT | /v1/publish/releases/{id}/parts/{offset} | Upload a 16 MiB part, or the final shorter part |
| PUT | /v1/publish/releases/{id}/blockmap | Upload an optional electron-builder blockmap while the release is a draft |
| POST | /v1/publish/releases/{id}/publish | Verify final SHA-256 and publish |
| POST | /v1/admin/releases/{id}/withdraw | Stop serving the release |
| POST | /v1/admin/releases/{id}/revoke | Permanently revoke the release |

Use windows/x64, macos/x64 or macos/arm64. Stable clients see stable releases. Beta clients can see both channels. A compatible signed mandatory release is offered before an optional newer release. Versions use SemVer precedence with optional prereleases. Keep installers under 512 MiB for this publisher.

The signing format matches Business Suite's sorted-key canonical JSON and Ed25519 envelope. Centralized release manifests have their own schema and signed environment. Existing signed industry manifests remain necessary when invoking Business Suite's package manager. Pin approved keys in clients and use separate staging and production trust roots. The Worker stores public SPKI keys as a JSON map of key IDs to base64 DER. Private keys stay in the release workflow's secret store. Use independently generated administrator and publisher bearer secrets of at least 32 characters and scope access to their respective GitHub environments.

`scripts/publish.mjs` includes the final installer SHA-256 and base64 SHA-512 in each newly signed manifest. Migration `0003_electron_updater.sql` stores the SHA-512 separately for feed lookup; older releases remain available to `/v1/check` but are not emitted in Electron Updater metadata. If an adjacent `.blockmap` is present, the publisher uploads it immutably before publishing. The generic feed uses relative versioned filenames under `/v1/electron-updater/windows/x64/`, matching the Business Suite client allowlist. The signed `/v1/check` manifest remains authoritative; the Worker does not need a release private key.

## Staging setup

1. With an authenticated Cloudflare account, inventory existing resources with Wrangler's whoami, deployments list, d1 list, and r2 bucket list commands. Record the Update Server resources and their environment ownership. Leave the Control Center bindings untouched.
2. If Update Server resources do not exist, create only the missing staging Worker resources. Confirm R2 is available before use. Obtain approval before enabling a paid service.
3. Keep the R2 staging bucket private. Configure a lifecycle policy on the upload-parts/ prefix to remove incomplete uploads after seven days. Keep final release objects outside that prefix.
4. In the GitHub staging environment, set CLOUDFLARE_ACCOUNT_ID, UPDATE_D1_ID, UPDATE_D1_NAME, UPDATE_R2_BUCKET, UPDATE_PUBLIC_KEYS, UPDATE_URL, and UPDATE_SIGNING_KEY_ID. Store CLOUDFLARE_API_TOKEN, UPDATE_PUBLISH_TOKEN, and UPDATE_SIGNING_PRIVATE_KEY as secrets. Store ADMIN_TOKEN and PUBLISH_TOKEN as Worker secrets. PUBLISH_TOKEN must match UPDATE_PUBLISH_TOKEN. Use a scoped Cloudflare token for this environment's deployment.
5. Run Deploy Update Server staging. It applies pending D1 migrations, adds Developer Console to the catalog, and deploys the Worker using real environment bindings. The checked-in IDs are local placeholders. The deployment script requires verified remote IDs.
6. Call the reusable publish-staging workflow from a release job after packaging and uploading an artifact. Pin both the workflow and update_server_ref to the same reviewed commit. The GitHub caller supplies its artifact name, relative file path within that artifact, product, industry, version, channel, OS, architecture, and minimum core version. The producer workflow can also invoke scripts/publish.mjs directly with the same parameters.
7. Publish a synthetic beta for each supported triplet and an independent industry update. Check it with both compatible and incompatible core versions. Withdraw test releases afterward. Use a clean desktop profile with synthetic local data and licenses to validate installation and restart before connecting production release workflows.

## Electron Updater feed

The Business Suite beta feed is `GET /v1/electron-updater/windows/x64/beta.yml`; the stable-only feed is `GET /v1/electron-updater/windows/x64/latest.yml`. A published core release is emitted in the standard generic-provider shape:

```yaml
version: 0.1.5
files:
  - url: YenkasaBusinessSuite-0.1.5-x64.exe
    sha512: <base64 SHA-512 digest>
    size: <installer size in bytes>
path: YenkasaBusinessSuite-0.1.5-x64.exe
sha512: <base64 SHA-512 digest>
releaseDate: <ISO-8601 timestamp>
releaseNotes: <signed release notes>
```

The versioned installer URL resolves relative to the feed directory. The adjacent `.blockmap` is optional and is served from the same directory; single byte ranges are supported for differential downloads, while unsupported or multiple ranges receive `416` so the client can fall back to a full download. New release manifests sign both SHA-256 and SHA-512; SHA-512 is standard base64 of the 64-byte digest, not hex or base64url. The Worker does not sign feed YAML. The client must authenticate `/v1/check` with its pinned Ed25519 key, require the feed version, filename, size, and SHA-512 to match that signed manifest, then verify the downloaded hashes and Authenticode publisher.

## Desktop integration

The Node adapter in scripts/download-update.mjs verifies a pinned Ed25519 signature, environment, target, architecture, channel, upgrade version, industry compatibility, signed length, and SHA-256 before handing a file to an installer. Run it in a trusted main process, write into a private application cache, and retry a failed transfer from the start. It removes incomplete files on handled failures. A hard kill can leave a partial file for startup cleanup. Withdrawal prevents subsequent server downloads. Client-side installation still needs a fresh check before applying cached files.

For Business Suite industries, use the existing signed package registry and package manager to install and roll back; the outer release manifest does not replace package-manager verification. For core applications, invoke the platform's signed installer or existing updater from a trusted process. Keep application data, SQLite files, Electron user data, device enrollment, licenses, sync state, and settings outside the installation target. Validate restart health before marking an update successful. Emit sanitized success or failure via the existing Developer Console SDK with the same enrolled installation identity. The reference adapter does not invoke an installer or send telemetry.

Run npm test with Node 24. The test suite uses SQLite and an in-memory R2 double. Live Cloudflare validation and application installation require staging credentials, provisioned bindings, and application-specific integration.
