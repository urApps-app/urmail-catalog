# urMail Official Application Catalog

This repository maintains signed application snapshots for [urMail](https://github.com/urApps-app/urmail). One publication creates two independent Ed25519 signatures at the same increasing sequence. Both index files and their signatures are committed together.

| File | Purpose |
| --- | --- |
| `apps/<id>/app.json` | Current profile, owner, provenance, icon reference, category, English and Simplified Chinese metadata |
| `apps/<id>/releases/<version>.json` | Immutable package identity, URL, digest, signature, compatibility, declarations and versioned notes |
| `apps/<id>/status.json` | Exceptions keyed by version, with reason and UTC timestamp |
| `legacy/themes/frost/archive.json` | Frozen records from signed sequence 50 for older clients |
| `v2/index.json` and `.sig` | Applications only, including unavailable releases for history and warnings |
| `index.json` and `.sig` | Original reader format, available releases plus the frozen theme archive |

Use the source files for reviewed profile or status changes. Generated snapshots must come from the publisher. Publishing or installing external themes is retired.

## Verification and migration

The publisher verifies the raw bytes of the previous snapshots before reading them. A signature covers the UTF-8 string `sha256:<lowercase hex of the file>`. Index and package verification are separate. The package signature covers the canonical archive content digest, while each catalog release's `digest` binds the exact downloadable bytes.

1. The only permitted single-index migration starts from the original signed sequence 50 and the reviewed import. The script checks both hashes, ownership and every release identity. Run **Actions → Update urmail-catalog → Run workflow → main → refresh** to publish the first pair.
2. Each subsequent refresh, registration or restore checks both previous signatures and their shared generation. A missing or mismatched snapshot fails closed. Refresh can renew an expired but correctly signed generation. Clients still enforce expiry and their highest accepted sequence.
3. Verify both detached signatures and confirm equal sequence, publisher, generation and expiration. For each published application compare repository, ID, version, package URL, digest and signature in both projections. A completed GitHub release by itself does not establish registration.
4. Clients can migrate to the v2 path using the same publisher and sequence floor. Keep the previous unexpired verified generation through brief propagation gaps. Server rollout and runtime checks are tracked separately.

The initial import retains 88 application versions. Of these, 52 passed package parsing and signature verification with urMail 2.14.1. Their permission snapshots are produced by `Manifest.PermissionSnapshot()`. Another 30 matched their recorded file hashes but used historical package formats. Missing metadata or a missing permission snapshot must never be interpreted as an empty permission set. Six mismatches are quarantined, preserving both recorded and observed digests. No active client needs a theme package.

## Publishing and retrying

The four registered application repositories publish `<id>.urplug` at tag `v<version>`. Commit a `catalog-release.json` at the repository root in that tag:

```json
{
  "version": "4.6.2",
  "release_notes": {
    "en": {"summary": "Improve delivery feedback.", "upgrade_steps": "None"},
    "zh-CN": {"summary": "改进投递结果提示。", "upgrade_steps": "无需额外操作"}
  },
  "requires_manual_action": false
}
```

The release workflow sends `repository_dispatch` type `extension-released` with `client_payload.repo`, `tag`, `asset`, `kind` (plugin), and `digest` (sha256: followed by 64 lowercase hex digits). The catalog checks GitHub release metadata, reads the notes from the tag, downloads the asset over HTTPS with bounded retries and verifies the archive against the pinned core's official public key. The package must match the repository, publisher, ID, tag, filename, requested digest and release metadata. New releases require both languages and an explicit manual-action policy. Older versions cannot overwrite the current profile.

If registration fails, keep the original asset. In **Actions → Update urmail-catalog → Run workflow**, select main and enter the repository, tag and exact asset name. Leave refresh and restore empty. Manual retries use the GitHub asset's recorded digest. Replaying an identical registration verifies the package again without consuming another sequence. Changed bytes, notes or package claims for an existing version require a new version. Check the upstream release's dual-index receipt before marking it complete.

Concurrent registrations re-read the newest signed records on a non-fast-forward push. Each attempt uses a separate staging directory and Git index. Changes to tools, workflows or frozen history abort the stale writer. Start a new run after reviewing the changes. There is no shared pending queue that can cancel unrelated registrations.

## Withdrawal and recovery

Absent status means available. For an ordinary withdrawal, add a reviewed entry to the application's status file, merge it, then run refresh and check both projections:

```json
{
  "4.6.2": {
    "status": "withdrawn",
    "status_reason": "regression",
    "status_changed_at": "2026-12-18T11:00:00Z",
    "replacement_version": "4.6.1"
  }
}
```

- `withdrawn` blocks new selection and preserves existing installations. Remove a reviewed withdrawal entry to restore availability.
- `quarantined` isolates a package integrity concern. The original digest stays reserved. Ordinary publication and historical restore cannot release it.
- `revoked` is a separate security action. Do not treat an ordinary withdrawal as a security incident. Revocation cannot be undone by a routine refresh or restore.
- Unavailable entries have no v2 download link. The legacy output omits them and reserves each identity in `retired_release_digests`.
- To limit distribution to a previous release set, set **restore_commit** to the full 40-character SHA of a signed, sequenced main-branch snapshot. The publisher intersects that release set with current availability, marking later additions withdrawn. It preserves current quarantines, withdrawals, revocations, digest reservations and frozen history. It advances the sequence. Never republish old signed files at their old sequence.

## Offline checks

Use Python 3.11+, Git, OpenSSL, Bash and the pinned urMail source revision from the workflow. The read-only PR workflow builds the verifier and runs these checks without publication credentials.

```sh
URMAILCTL=/path/to/urmailctl python3 -m unittest discover -s tests -v
python3 scripts/build-catalog.py --check --urmailctl /path/to/urmailctl
shellcheck scripts/publish.sh
actionlint .github/workflows/*.yml
```

The signature round trip uses a disposable local test key. The race test runs in a temporary repository with no remote and simulates the push through local reference updates.

## Operations

The main-only workflow uses the existing `URMAIL_OFFICIAL_SIGNING_KEY` secret and a repository-scoped writable job token. Catalog and package signing share a key under decision D9. Compromise of that key would affect both. Restrict access, pin tools and review all code that executes during signing. The application repositories require a fine-grained `CATALOG_DISPATCH_TOKEN` restricted to the catalog repository with the contents permission needed for dispatch.

The monthly refresh renews the 180-day validity period. Monitor the latest successful publication and its expiry. If scheduled runs become inactive, run a manual refresh before expiry.
