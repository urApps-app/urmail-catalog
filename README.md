# urMail Official Extension Catalog

Signed extension catalog (`index.json` + `index.json.sig`) for [urMail.cn](https://github.com/urApps-app/urmail).

## Contents

- `index.json`: Signed catalog index of official `.urplug` plugins and `.urtheme` themes.
- `index.json.sig`: Ed25519 signature over `index.json`, verified by `urmail` using its built-in `OfficialPublicKeyB64`.
- `scripts/build-catalog.py`: Generates `index.json` from built extension archives and signs it with `urmailctl plugin catalog sign`.
- `tests/test_build_catalog.py`: Unit tests for the build script (`python3 -m unittest discover -s tests -v`, also run by CI before every signing).
- `.github/workflows/update-catalog.yml`: Receives `extension-released` dispatches from the extension repositories (and a monthly refresh) and republishes the signed index.

## Index format (hardened)

```jsonc
{
  "schema_version": 1,
  "sequence": 12,                      // strictly increasing integer, bumped on every publication
  "generated_at": "2026-12-10T12:00:00Z",
  "expires_at": "2027-06-08T12:00:00Z", // generated_at + 180 days
  "publisher": "urmail-official",
  "plugins": [ { "id": "...", "releases": [ { "version": "...", "digest": "sha256:<64 hex>", ... } ] } ],
  "themes":  [ ... ]
}
```

`sequence`, `generated_at` and `expires_at` are part of the signed bytes. The urMail core refuses an index whose
`sequence` is lower than the highest one it has accepted for that source (rollback), whose `expires_at` has passed,
or which contains a release without a `digest`. There is **no** bypass switch for expiry.

New releases carry `manifest_schema` and the archive's compatibility ranges. Plugin Manifest v5 releases also
carry the signed package's Provider declarations for upgrade permission comparison. The index retains previous
release metadata so that compatible cores can keep resolving older packages.

### Build-time guarantees (`build-catalog.py`)

- `digest` is mandatory (`sha256:<64 hex>`, computed from the archive); a missing/malformed digest fails the build.
- An existing `(id, version)` can never be re-published with a different digest (also enforced for
  `--no-merge-existing` rebuilds). Re-publishing the same digest is an idempotent no-op that keeps the original
  `published_at`. Consequence: **re-running a release workflow for an already-cataloged tag fails** because the
  archive is rebuilt with a different digest; cut a new version instead.
- `sequence` always continues from the on-disk index (a legacy index without it counts as 0), so it never goes backwards.
- `--tag` must be exactly `v<manifest.version>`; `--repo` must match `urApps-app/urmail-(plugin|theme)-[a-z0-9-]+` and
  agree with `--kind`; the asset name must be `[A-Za-z0-9._-]+.(urplug|urtheme)`.
- The index and signature are written to temporary files, signed and verified, then atomically moved into place.

## Rebuild & Sign

```bash
# full rebuild from local dist/ directories
python3 scripts/build-catalog.py \
  --urmailctl ../urmail/bin/urmailctl \
  --key ~/.urmail/official-signing.key

# single archive upsert (what CI does)
python3 scripts/build-catalog.py --urmailctl ../urmail/bin/urmailctl --key <key> \
  --upsert-archive /path/to/urmail-ai.urplug --repo urApps-app/urmail-plugin-ai --tag v3.1.0

# re-sign without changing releases (bumps sequence, generated_at, expires_at)
python3 scripts/build-catalog.py --urmailctl ../urmail/bin/urmailctl --key <key> --refresh
```

## Restore a previous release set

Select the main-branch Catalog commit that contains the previously verified `index.json` and
`index.json.sig`. In **Update urmail-catalog → Run workflow**, enter the full SHA in
`restore_commit`. The workflow verifies the old signature and publishes the previous release set
with a new expiry at the latest sequence plus one. It keeps the digests of releases no longer
offered during the rollback, so a later publication of the same version must use the original package.

To verify the result, check that a core which accepted the superseded Catalog sequence can sync the
new index and resolve the intended compatible package versions.

## CI workflow & injection protection

`update-catalog.yml` is triggered by `repository_dispatch` (`extension-released`), manual `workflow_dispatch`, and a
monthly `schedule` that runs `--refresh` so the 180-day `expires_at` window never lapses.

- Untrusted values (`client_payload.*`, `inputs.*`) are **never** interpolated into `run:` scripts. They are passed via
  `env:` and validated in bash before use. Any violation fails the job immediately:
  - repository: `^urApps-app/urmail-(plugin|theme)-[a-z0-9]+(-[a-z0-9]+)*$` (organization allow-list; arbitrary repos are rejected),
  - tag: `^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$` without `..`,
  - asset: `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(urplug|urtheme)$`, whose extension must match the repository kind,
  - control characters/newlines are rejected outright.
- The kind is derived from the repository name (an optional `kind` must agree with it). Extension workflows send only
  `repo`, `tag` and `asset` in the dispatch payload.
- `urmailctl` is built from the core repository at the immutable commit in `URMAILCTL_REF` (core `v2.12.0`).
  The core repo must carry that tag before the first run.
- All third-party actions are pinned to full commit SHAs. The workflow token is `contents: read` except for the single job
  that pushes the index.

## Known risks

- **Single signing key**: one Ed25519 key (`URMAIL_OFFICIAL_SIGNING_KEY`) is shared by the five extension/catalog
  repositories and signs both packages and the catalog index. Compromise of any of these repositories' secrets would allow
  forging both. Splitting/rotating keys is intentionally out of scope for now (decision D9).
- Scheduled workflows are disabled by GitHub after 60 days without repository activity. The monthly refresh commit
  normally keeps the repository active, but check the Actions tab at least every ~5 months. If the schedule was disabled,
  re-enable it or run the workflow manually with `refresh = true`; otherwise clients start rejecting the expired index.
- `CATALOG_DISPATCH_TOKEN` in the extension repositories should be a fine-grained PAT restricted to this repository
  (Contents: read/write is what `repository_dispatch` requires).

## Core client rollout / migration

The core is deployed **before** this repository publishes its first hardened index:

1. Deploy the core with the hardened catalog client. The live `index.json` still has no `sequence`/`expires_at`; the core
   accepts it (recorded as `sequence=0`, warning in the log) so nothing breaks.
2. Verify that the reviewed core commit in `URMAILCTL_REF` is available upstream, then merge the catalog workflow changes.
3. Publish the first hardened index: cut any extension release, or run `update-catalog` manually with `refresh = true`.
   It carries `sequence >= 1`. Every core that syncs it enters strict mode: unsequenced/older/expired indexes are rejected
   (error in the log and in the source's `last_error`; the previously cached index stays untouched).
4. Cores that have not synced yet simply accept the hardened index as their first strict one.
