#!/usr/bin/env python3
"""Generate, merge, and sign index.json from built .urplug and .urtheme archives.

Supply-chain guarantees enforced here (see README.md):

* every release entry MUST carry a ``sha256:<64 hex>`` digest (computed from the archive);
* an existing (id, version) can never be re-published with a different digest;
* an archive's manifest.id and publisher must match the source repository that
  owns that catalog entry (no cross-repository id hijacking);
* every written index carries a strictly increasing integer ``sequence`` plus
  ``generated_at`` / ``expires_at`` (all covered by the Ed25519 signature) so that
  clients can reject rolled-back or stale indexes;
* repo / tag / asset inputs are validated against strict allow-lists before use.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile
from typing import Any

# ---------------------------------------------------------------------------
# Input validation (defence in depth: the workflow validates these as well)
# ---------------------------------------------------------------------------

REPO_RE = re.compile(r"^urApps-app/urmail-(plugin|theme)-[a-z0-9]+(?:-[a-z0-9]+)*$")
TAG_RE = re.compile(r"^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$")
ASSET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(urplug|urtheme)$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

DEFAULT_TTL_DAYS = 180
INDEX_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
OFFICIAL_PUBLISHER = "urmail-official"

# The single catalog id each known extension repository may publish. Most ids
# equal the repo suffix after `urmail-(plugin|theme)-`; legacy ids that do not
# are registered explicitly so a different repository can never claim them.
REGISTERED_EXTENSION_IDS: dict[str, str] = {
    "urApps-app/urmail-plugin-ai": "urmail-ai",
    "urApps-app/urmail-plugin-external-mail": "external-mail",
    "urApps-app/urmail-plugin-telegram-bot": "telegram-bot",
    "urApps-app/urmail-plugin-mcp": "urmail-mcp",
    "urApps-app/urmail-theme-frost": "frost",
}
_EXTENSION_ID_OWNERS = {ext_id: repo for repo, ext_id in REGISTERED_EXTENSION_IDS.items()}


class CatalogError(Exception):
    """Raised for any condition that must fail the catalog build."""


def validate_repo(repo: str) -> str:
    if not isinstance(repo, str) or not REPO_RE.fullmatch(repo):
        raise CatalogError(
            f"invalid repo {repo!r}: must match urApps-app/urmail-(plugin|theme)-[a-z0-9-]+"
        )
    return repo


def validate_tag(tag: str) -> str:
    if not isinstance(tag, str) or not TAG_RE.fullmatch(tag) or ".." in tag:
        raise CatalogError(f"invalid tag {tag!r}: must match v?X.Y.Z[-prerelease]")
    return tag


def validate_asset(asset: str) -> str:
    if (
        not isinstance(asset, str)
        or not ASSET_RE.fullmatch(asset)
        or ".." in asset
    ):
        raise CatalogError(
            f"invalid asset name {asset!r}: allowed [A-Za-z0-9._-] ending with .urplug/.urtheme"
        )
    return asset


def kind_from_repo(repo: str) -> str:
    return validate_repo(repo).split("/", 1)[1].split("-", 2)[1]


def expected_extension_id(repo: str) -> str:
    """Return the only catalog id ``repo`` is allowed to publish.

    Registered repositories use their explicit id; any other allow-listed repo
    may use its suffix as its id only when that id is not owned by another repo.
    """
    validate_repo(repo)
    registered = REGISTERED_EXTENSION_IDS.get(repo)
    if registered is not None:
        return registered
    slug = repo.split("/", 1)[1]
    if slug.startswith("urmail-plugin-"):
        slug = slug[len("urmail-plugin-"):]
    else:
        slug = slug[len("urmail-theme-"):]
    owner = _EXTENSION_ID_OWNERS.get(slug)
    if owner is not None and owner != repo:
        raise CatalogError(f"repo {repo!r} would claim extension id {slug!r} owned by {owner!r}")
    return slug


def validate_digest(digest: Any, where: str) -> str:
    if not isinstance(digest, str) or not digest.strip():
        raise CatalogError(f"{where}: digest is required")
    if not DIGEST_RE.fullmatch(digest):
        raise CatalogError(f"{where}: digest {digest!r} must match sha256:<64 hex>")
    return digest


# ---------------------------------------------------------------------------
# Archive / manifest handling
# ---------------------------------------------------------------------------


def parse_semver(version: str) -> tuple[int, int, int, int, tuple[tuple[int, Any], ...]]:
    """Parse a SemVer string for sorting newest first."""
    v = version.lstrip("v")
    main_part, _, pre_part = v.partition("-")
    pre_part = pre_part.split("+", 1)[0]
    main_part = main_part.split("+", 1)[0]
    nums = main_part.split(".")
    major = int(nums[0]) if len(nums) > 0 and nums[0].isdigit() else 0
    minor = int(nums[1]) if len(nums) > 1 and nums[1].isdigit() else 0
    patch = int(nums[2]) if len(nums) > 2 and nums[2].isdigit() else 0

    if not pre_part:
        # Stable release sorts higher than any prerelease of the same version
        return (major, minor, patch, 1, ())

    pre_tokens: list[tuple[int, Any]] = []
    for tok in re.split(r"[.\-]", pre_part):
        if tok.isdigit():
            pre_tokens.append((0, int(tok)))
        else:
            pre_tokens.append((1, tok))
    return (major, minor, patch, 0, tuple(pre_tokens))


MAX_MANIFEST_BYTES = 1024 * 1024  # manifest.json must stay under 1 MiB
MAX_SIGNATURE_BYTES = 64 * 1024  # signature must stay under 64 KiB


def _read_bounded(tf: tarfile.TarFile, name: str, limit: int) -> bytes:
    """Read a single archive member, refusing any entry beyond ``limit`` bytes.

    ``TarInfo.size`` is attacker-controlled, so the hard guarantee comes from
    reading at most ``limit + 1`` bytes through the decompressor: a gzip bomb
    can never expand past that window on the runner.
    """
    member = tf.getmember(name)
    if member.size > limit:
        raise CatalogError(
            f"{name} is {member.size} bytes; the limit is {limit} bytes"
        )
    fobj = tf.extractfile(member)
    if fobj is None:
        raise CatalogError(f"archive lacks {name}")
    data = fobj.read(limit + 1)
    if len(data) > limit:
        raise CatalogError(
            f"{name} exceeds the {limit}-byte limit (declared size {member.size})"
        )
    return data


def inspect_archive(path: pathlib.Path) -> tuple[dict[str, Any], str, str]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise CatalogError(f"cannot read archive {path}: {exc}") from exc
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    try:
        with tarfile.open(path, "r:gz") as tf:
            manifest_raw = _read_bounded(tf, "manifest.json", MAX_MANIFEST_BYTES)
            sig_raw = _read_bounded(tf, "signature", MAX_SIGNATURE_BYTES)
            manifest = json.loads(manifest_raw.decode("utf-8"))
            sig = sig_raw.decode("utf-8").strip()
    except (tarfile.TarError, KeyError, ValueError) as exc:
        raise CatalogError(f"{path.name}: cannot read archive: {exc}") from exc
    if not isinstance(manifest, dict):
        raise CatalogError(f"{path.name}: manifest.json is not an object")
    if not sig:
        raise CatalogError(f"{path.name}: empty signature")
    return manifest, digest, sig


def _route_path(route: Any) -> str:
    if isinstance(route, dict):
        return route.get("path") or ""
    return str(route)


def _summarize_backend_hooks(hooks: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for hook in hooks or []:
        if not isinstance(hook, dict):
            continue
        item: dict[str, Any] = {
            "hook": hook.get("hook", ""),
            "type": hook.get("type", ""),
            "priority": hook.get("priority", 0),
            "security_critical": bool(hook.get("security_critical", False)),
        }
        # Only mirror optional fields that the manifest really declares so that the
        # catalog never invents host-side defaults.
        for key in ("fail_policy", "timeout_ms"):
            if key in hook:
                item[key] = hook[key]
        out.append(item)
    return out


def _ui_summary(manifest: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    frontend = manifest.get("frontend")
    if not isinstance(frontend, dict):
        return None, None
    ui: dict[str, Any] = {}
    if frontend.get("entry"):
        ui["entry"] = frontend["entry"]
    if frontend.get("stylesheets"):
        ui["stylesheets"] = list(frontend["stylesheets"])
    render_mode = frontend.get("render_mode") or None
    return (ui or None), render_mode


def build_release_entry(
    kind: str,
    manifest: dict[str, Any],
    digest: str,
    sig: str,
    download_url: str,
    published_at: str,
) -> dict[str, Any]:
    version = manifest.get("version")
    if not isinstance(version, str) or not version:
        raise CatalogError("manifest.version is required")
    where = f"{manifest.get('id', '?')}@{version}"
    validate_digest(digest, where)

    entry: dict[str, Any] = {
        "version": version,
        "digest": digest,
        "download_url": download_url,
        "signature": sig,
        "published_at": published_at,
        "compatibility": manifest.get("compatibility", {}),
    }
    schema = manifest.get("schema_version")
    if type(schema) is int and schema > 0:
        entry["manifest_schema"] = schema
    ui, render_mode = _ui_summary(manifest)
    if kind == "plugin":
        entry.update(
            {
                "host_capabilities": manifest.get("host_capabilities", []),
                "scopes": manifest.get("scopes", []),
                "delegated_scopes": manifest.get("delegated_scopes", []),
                "allowed_hosts": manifest.get("allowed_hosts", []),
                "events": manifest.get("events", []),
                "hooks": manifest.get("hooks", []),
                "backend_hooks": _summarize_backend_hooks(manifest.get("backend_hooks")),
                "routes": [_route_path(r) for r in manifest.get("routes", [])],
            }
        )
        if schema == 5 and isinstance(manifest.get("providers"), dict):
            entry["providers"] = manifest["providers"]
    if render_mode:
        entry["render_mode"] = render_mode
    if ui:
        entry["ui"] = ui
    return entry


# ---------------------------------------------------------------------------
# Merge logic
# ---------------------------------------------------------------------------


def _release_without_published_at(rel: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in rel.items() if k != "published_at"}


def merge_releases(
    existing_releases: list[dict[str, Any]],
    new_releases: list[dict[str, Any]],
    ext_id: str = "?",
) -> list[dict[str, Any]]:
    """Merge releases keyed by version.

    * same version + same digest  -> idempotent; metadata is refreshed but the original
      ``published_at`` is preserved;
    * same version + different digest -> :class:`CatalogError` (never overwrite).
    """
    by_version: dict[str, dict[str, Any]] = {}
    for rel in existing_releases:
        ver = rel.get("version")
        if ver:
            by_version[ver] = rel
    for rel in new_releases:
        ver = rel.get("version")
        if not ver:
            continue
        validate_digest(rel.get("digest"), f"{ext_id}@{ver}")
        old = by_version.get(ver)
        if old is not None:
            old_digest = old.get("digest")
            if old_digest != rel["digest"]:
                raise CatalogError(
                    f"refusing to overwrite {ext_id}@{ver}: existing digest {old_digest!r} "
                    f"differs from new digest {rel['digest']!r}; publish a new version instead"
                )
            refreshed = dict(rel)
            if old.get("published_at"):
                refreshed["published_at"] = old["published_at"]
            by_version[ver] = refreshed
            continue
        by_version[ver] = rel
    return sorted(
        by_version.values(),
        key=lambda r: parse_semver(r.get("version", "0.0.0")),
        reverse=True,
    )


def upsert_extension(
    items: list[dict[str, Any]],
    kind: str,
    archive_path: pathlib.Path,
    gh_repo: str,
    now: str,
    merge_existing: bool = True,
    tag: str | None = None,
) -> list[dict[str, Any]]:
    validate_repo(gh_repo)
    if kind_from_repo(gh_repo) != kind:
        raise CatalogError(f"repo {gh_repo!r} does not match kind {kind!r}")
    validate_asset(archive_path.name)
    expected_ext = ".urplug" if kind == "plugin" else ".urtheme"
    if not archive_path.name.endswith(expected_ext):
        raise CatalogError(f"{archive_path.name}: kind {kind!r} requires a {expected_ext} archive")
    expected_id = expected_extension_id(gh_repo)

    m, digest, sig = inspect_archive(archive_path)
    ext_id = m.get("id")
    if not isinstance(ext_id, str) or not ext_id:
        raise CatalogError(f"{archive_path.name}: manifest.id is required")
    if ext_id != expected_id:
        raise CatalogError(
            f"{archive_path.name}: manifest.id {ext_id!r} is not bound to repository {gh_repo!r} "
            f"(expected {expected_id!r})"
        )
    version = m.get("version")
    if not isinstance(version, str) or not version:
        raise CatalogError(f"{archive_path.name}: manifest.version is required")
    publisher = m.get("publisher", OFFICIAL_PUBLISHER)
    if publisher != OFFICIAL_PUBLISHER:
        raise CatalogError(
            f"{archive_path.name}: manifest.publisher {publisher!r} is not {OFFICIAL_PUBLISHER!r}"
        )
    if m.get("kind") and m["kind"] != kind:
        raise CatalogError(f"{archive_path.name}: manifest kind {m['kind']!r} != {kind!r}")
    if tag is not None:
        validate_tag(tag)
        # download_url is always built as releases/download/v<version>/..., so the tag must be exactly that.
        if tag != f"v{version}":
            raise CatalogError(f"tag {tag!r} does not match manifest version {version!r} (expected v{version})")
    download_url = f"https://github.com/{gh_repo}/releases/download/v{version}/{archive_path.name}"
    new_release = build_release_entry(kind, m, digest, sig, download_url, now)

    existing_entry: dict[str, Any] | None = None
    for item in items:
        if item.get("id") == ext_id:
            existing_entry = item
            break

    if existing_entry is not None:
        recorded_repo = existing_entry.get("source_repo")
        if recorded_repo is not None and recorded_repo != gh_repo:
            raise CatalogError(
                f"refusing to update {ext_id!r}: catalog entry is owned by repository "
                f"{recorded_repo!r}, not {gh_repo!r}"
            )
        # Legacy entries predate source_repo. The manifest.id binding above is
        # the ownership check for them; record the bound repo on this update.

    existing_releases = existing_entry.get("releases", []) if (existing_entry and merge_existing) else []
    merged_releases = merge_releases(existing_releases, [new_release], ext_id)

    entry: dict[str, Any] = {
        "id": ext_id,
        "name": m.get("name", ext_id),
        "kind": kind,
        "source_repo": gh_repo,
    }
    if kind == "theme":
        entry["theme_type"] = m.get("theme_type", "skin")
        if isinstance(m.get("class"), str) and m["class"]:
            entry["class"] = m["class"]
    # Never let an archive change the publisher recorded for an existing entry;
    # new entries are official-publisher-only (validated above).
    if existing_entry is not None and existing_entry.get("publisher"):
        entry["publisher"] = existing_entry["publisher"]
    else:
        entry["publisher"] = OFFICIAL_PUBLISHER
    entry["description"] = m.get("description", "")
    if isinstance(m.get("i18n"), dict) and m["i18n"]:
        entry["i18n"] = m["i18n"]
    elif existing_entry and isinstance(existing_entry.get("i18n"), dict) and existing_entry["i18n"]:
        entry["i18n"] = existing_entry["i18n"]
    entry["releases"] = merged_releases

    if existing_entry is not None:
        # Preserve original ordering in items
        return [entry if item.get("id") == ext_id else item for item in items]
    return [*items, entry]


# ---------------------------------------------------------------------------
# Index assembly
# ---------------------------------------------------------------------------


def load_existing_index(index_path: pathlib.Path) -> dict[str, Any]:
    if index_path.exists():
        return json.loads(index_path.read_text(encoding="utf-8"))
    return {
        "schema_version": 1,
        "publisher": "urmail-official",
        "plugins": [],
        "themes": [],
    }


def current_sequence(existing: dict[str, Any] | None) -> int:
    """Return the sequence of ``existing`` (0 for legacy indexes that lack it)."""
    if not existing:
        return 0
    seq = existing.get("sequence", 0)
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise CatalogError(f"existing index has invalid sequence {seq!r}")
    return seq


def format_time(ts: datetime.datetime) -> str:
    return ts.astimezone(datetime.timezone.utc).replace(microsecond=0).strftime(INDEX_TIME_FORMAT)


def build_index(
    existing: dict[str, Any] | None,
    plugins: list[dict[str, Any]],
    themes: list[dict[str, Any]],
    now: datetime.datetime,
    ttl_days: int = DEFAULT_TTL_DAYS,
) -> dict[str, Any]:
    if ttl_days <= 0:
        raise CatalogError("ttl-days must be positive")
    generated = now.astimezone(datetime.timezone.utc).replace(microsecond=0)
    expires = generated + datetime.timedelta(days=ttl_days)
    index = {
        "schema_version": (existing or {}).get("schema_version", 1),
        "sequence": current_sequence(existing) + 1,
        "generated_at": format_time(generated),
        "expires_at": format_time(expires),
        "publisher": (existing or {}).get("publisher", "urmail-official"),
        "plugins": plugins,
        "themes": themes,
    }
    active = release_digests(index)
    retired = [
        {"section": section, "id": ext_id, "version": version, "digest": digest}
        for (section, ext_id, version), digest in sorted(release_digests(existing or {}).items())
        if (section, ext_id, version) not in active
    ]
    if retired:
        index["retired_release_digests"] = retired
    return index


def release_digests(index: dict[str, Any]) -> dict[tuple[str, str, str], str]:
    digests = {
        (entry["section"], entry["id"], entry["version"]): entry["digest"]
        for entry in index.get("retired_release_digests", [])
    }
    for section in ("plugins", "themes"):
        for item in index.get(section, []):
            for release in item.get("releases", []):
                digests[(section, item["id"], release["version"])] = release["digest"]
    return digests


def assert_no_digest_conflicts(
    existing: dict[str, Any] | None,
    plugins: list[dict[str, Any]],
    themes: list[dict[str, Any]],
) -> None:
    """Fail if any (kind, id, version) already published now carries a different digest.

    This also protects ``--no-merge-existing`` rebuilds, which drop release history.
    """
    if not existing:
        return
    old_digests = release_digests(existing)
    for key, digest in release_digests({"plugins": plugins, "themes": themes}).items():
        old = old_digests.get(key)
        if old is not None and old != digest:
            _, ext_id, version = key
            raise CatalogError(f"refusing to change digest of {ext_id}@{version}: {old!r} -> {digest!r}")


def validate_index(index_obj: dict[str, Any]) -> None:
    """Final sanity check on the structure we are about to sign."""
    seq = index_obj.get("sequence")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise CatalogError("index.sequence must be a positive integer")
    gen = datetime.datetime.strptime(index_obj["generated_at"], INDEX_TIME_FORMAT)
    exp = datetime.datetime.strptime(index_obj["expires_at"], INDEX_TIME_FORMAT)
    if exp <= gen:
        raise CatalogError("index.expires_at must be after generated_at")
    for section in ("plugins", "themes"):
        for item in index_obj.get(section, []):
            for rel in item.get("releases", []):
                validate_digest(rel.get("digest"), f"{item.get('id')}@{rel.get('version')}")


def _sign_and_publish(
    index_obj: dict[str, Any],
    index_path: pathlib.Path,
    sig_path: pathlib.Path,
    urmailctl: str,
    key: str,
    pubkey: str,
) -> None:
    validate_index(index_obj)
    payload = json.dumps(index_obj, indent=2, ensure_ascii=False) + "\n"
    if not key:
        index_path.write_text(payload, encoding="utf-8")
        print(f"wrote {index_path} (unsigned)")
        return

    tmp_index = index_path.with_name(index_path.name + ".tmp")
    tmp_sig = sig_path.with_name(sig_path.name + ".tmp")
    try:
        tmp_index.write_text(payload, encoding="utf-8")
        subprocess.run(
            [urmailctl, "plugin", "catalog", "sign", "--index", str(tmp_index), "--key", key, "--out", str(tmp_sig)],
            check=True,
        )
        subprocess.run(
            [urmailctl, "plugin", "catalog", "verify", "--index", str(tmp_index), "--sig", str(tmp_sig), "--pubkey", pubkey],
            check=True,
        )
        os.replace(tmp_index, index_path)
        os.replace(tmp_sig, sig_path)
    finally:
        for p in (tmp_index, tmp_sig):
            if p.exists():
                p.unlink()
    print(f"wrote {index_path} (sequence={index_obj['sequence']}, expires_at={index_obj['expires_at']})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default="..", help="Parent directory containing plugins/ and themes/")
    parser.add_argument("--out-dir", default=".", help="Output directory for index.json and index.json.sig")
    parser.add_argument("--urmailctl", default="../urmail/bin/urmailctl", help="Path to urmailctl binary")
    parser.add_argument("--key", default="", help="Ed25519 private key path or base64")
    parser.add_argument("--pubkey", default="RqJggYE8qjuWH+U+s2BDbM/njdu+53cYUXcSOEdssTg=", help="Public key for verify")
    parser.add_argument(
        "--merge-existing",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Preserve existing releases[] history in index.json, deduplicating by version and sorting newest SemVer first",
    )
    parser.add_argument("--upsert-archive", default="", help="Path to a single .urplug or .urtheme archive to upsert")
    parser.add_argument("--repo", default="", help="GitHub repository (urApps-app/urmail-(plugin|theme)-*) for --upsert-archive")
    parser.add_argument("--kind", choices=["plugin", "theme"], default="", help="Extension kind for --upsert-archive (derived from --repo when omitted)")
    parser.add_argument("--tag", default="", help="Release tag for --upsert-archive; must equal v<manifest.version>")
    parser.add_argument("--refresh", action="store_true", help="Re-sign the current index with a new sequence/expiry without changing releases")
    parser.add_argument("--restore-index", default="", help="Publish the releases from this previously signed index at the next sequence")
    parser.add_argument("--restore-signature", default="", help="Detached signature for --restore-index")
    parser.add_argument("--ttl-days", type=int, default=DEFAULT_TTL_DAYS, help="Index validity period in days (default: 180)")
    args = parser.parse_args(argv)

    try:
        return _run(args, parser)
    except CatalogError as exc:
        print(f"build-catalog: error: {exc}", file=sys.stderr)
        return 1


def _run(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    out_dir = pathlib.Path(args.out_dir).resolve()
    index_path = out_dir / "index.json"
    sig_path = out_dir / "index.json.sig"
    now_dt = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    now = format_time(now_dt)

    existing_on_disk: dict[str, Any] | None = load_existing_index(index_path) if index_path.exists() else None

    if args.restore_index:
        if args.refresh or args.upsert_archive or not args.restore_signature or not args.key:
            parser.error("--restore-index requires --restore-signature and --key and is a separate publishing operation")
        if existing_on_disk is None:
            raise CatalogError("--restore-index requires the current index to preserve its sequence")
        try:
            subprocess.run(
                [args.urmailctl, "plugin", "catalog", "verify", "--index", args.restore_index,
                 "--sig", args.restore_signature, "--pubkey", args.pubkey],
                check=True,
            )
        except (OSError, subprocess.CalledProcessError) as exc:
            raise CatalogError("could not verify the historical index signature") from exc
        historical = load_existing_index(pathlib.Path(args.restore_index))
        if current_sequence(historical) > current_sequence(existing_on_disk):
            raise CatalogError("the historical index cannot have a higher sequence than the current index")
        plugins, themes = historical.get("plugins", []), historical.get("themes", [])
        assert_no_digest_conflicts(existing_on_disk, plugins, themes)
        index_obj = build_index(existing_on_disk, plugins, themes, now_dt, args.ttl_days)
        _sign_and_publish(index_obj, index_path, sig_path, args.urmailctl, args.key, args.pubkey)
        return 0
    if args.restore_signature:
        parser.error("--restore-signature requires --restore-index")

    if args.refresh:
        if args.upsert_archive:
            parser.error("--refresh cannot be combined with --upsert-archive")
        if existing_on_disk is None:
            raise CatalogError("--refresh requires an existing index.json")
        plugins = list(existing_on_disk.get("plugins", []))
        themes = list(existing_on_disk.get("themes", []))
        index_obj = build_index(existing_on_disk, plugins, themes, now_dt, args.ttl_days)
        _sign_and_publish(index_obj, index_path, sig_path, args.urmailctl, args.key, args.pubkey)
        return 0

    if args.upsert_archive:
        if not args.repo:
            parser.error("--upsert-archive requires --repo")
        validate_repo(args.repo)
        kind = args.kind or kind_from_repo(args.repo)
        if kind != kind_from_repo(args.repo):
            raise CatalogError(f"--kind {kind!r} does not match repo {args.repo!r}")
        if args.tag:
            validate_tag(args.tag)
        archive_path = pathlib.Path(args.upsert_archive).resolve()
        existing = existing_on_disk if existing_on_disk is not None else load_existing_index(index_path)
        plugins = list(existing.get("plugins", []))
        themes = list(existing.get("themes", []))
        if kind == "plugin":
            plugins = upsert_extension(plugins, "plugin", archive_path, args.repo, now, merge_existing=True, tag=args.tag or None)
        else:
            themes = upsert_extension(themes, "theme", archive_path, args.repo, now, merge_existing=True, tag=args.tag or None)
        if (
            index_path.exists()
            and (not args.key or sig_path.exists())
            and plugins == existing.get("plugins", [])
            and themes == existing.get("themes", [])
        ):
            print(f"no changes to {index_path}")
            return 0
        assert_no_digest_conflicts(existing, plugins, themes)
        index_obj = build_index(existing, plugins, themes, now_dt, args.ttl_days)
    else:
        root = pathlib.Path(args.root).resolve()
        plugin_specs = [
            (root / "plugins/urmail-ai/dist/urmail-ai.urplug", "urApps-app/urmail-plugin-ai"),
            (root / "plugins/external-mail/dist/external-mail.urplug", "urApps-app/urmail-plugin-external-mail"),
            (root / "plugins/telegram-bot/dist/telegram-bot.urplug", "urApps-app/urmail-plugin-telegram-bot"),
        ]
        theme_specs = [
            (root / "themes/frost/dist/frost.urtheme", "urApps-app/urmail-theme-frost"),
        ]

        if args.merge_existing and existing_on_disk is not None:
            plugins = list(existing_on_disk.get("plugins", []))
            themes = list(existing_on_disk.get("themes", []))
        else:
            plugins = []
            themes = []

        for archive_path, gh_repo in plugin_specs:
            plugins = upsert_extension(plugins, "plugin", archive_path, gh_repo, now, merge_existing=args.merge_existing)
        for archive_path, gh_repo in theme_specs:
            themes = upsert_extension(themes, "theme", archive_path, gh_repo, now, merge_existing=args.merge_existing)

        if (
            existing_on_disk is not None
            and index_path.exists()
            and (not args.key or sig_path.exists())
            and plugins == existing_on_disk.get("plugins", [])
            and themes == existing_on_disk.get("themes", [])
        ):
            print(f"no changes to {index_path}")
            return 0
        # The sequence continues from the on-disk index even for a from-scratch rebuild
        # (--no-merge-existing) so that clients never observe it going backwards.
        assert_no_digest_conflicts(existing_on_disk, plugins, themes)
        index_obj = build_index(existing_on_disk, plugins, themes, now_dt, args.ttl_days)

    _sign_and_publish(index_obj, index_path, sig_path, args.urmailctl, args.key, args.pubkey)
    return 0


if __name__ == "__main__":
    sys.exit(main())
