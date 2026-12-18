#!/usr/bin/env python3
"""Verify the previous snapshot and publish both projections of the application records.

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
import tempfile
from typing import Any

# ---------------------------------------------------------------------------
# Input validation (defence in depth: the workflow validates these as well)
# ---------------------------------------------------------------------------

REPO_RE = re.compile(r"^urApps-app/urmail-plugin-[a-z0-9]+(?:-[a-z0-9]+)*$")
TAG_RE = re.compile(r"^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$")
ASSET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.urplug$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

DEFAULT_TTL_DAYS = 180
INDEX_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
OFFICIAL_PUBLISHER = "urmail-official"

# The single catalog id each known extension repository may publish. Most ids
# equal the repo suffix after `urmail-plugin-`; legacy ids that do not
# are registered explicitly so a different repository can never claim them.
REGISTERED_EXTENSION_IDS: dict[str, str] = {
    "urApps-app/urmail-plugin-ai": "urmail-ai",
    "urApps-app/urmail-plugin-external-mail": "external-mail",
    "urApps-app/urmail-plugin-telegram-bot": "telegram-bot",
    "urApps-app/urmail-plugin-mcp": "urmail-mcp",
}
_EXTENSION_ID_OWNERS = {ext_id: repo for repo, ext_id in REGISTERED_EXTENSION_IDS.items()}


class CatalogError(Exception):
    """Raised for any condition that must fail the catalog build."""


def validate_repo(repo: str) -> str:
    if not isinstance(repo, str) or not REPO_RE.fullmatch(repo):
        raise CatalogError(
            f"invalid repo {repo!r}: must match urApps-app/urmail-plugin-[a-z0-9-]+"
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
            f"invalid asset name {asset!r}: allowed [A-Za-z0-9._-] ending with .urplug"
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
    slug = repo.split("urmail-plugin-", 1)[1]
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
    if kind != "plugin":
        raise CatalogError("external themes are retired")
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
    verified: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    validate_repo(gh_repo)
    if kind_from_repo(gh_repo) != kind:
        raise CatalogError(f"repo {gh_repo!r} does not match kind {kind!r}")
    validate_asset(archive_path.name)
    expected_id = expected_extension_id(gh_repo)

    if verified is None:
        m, digest, sig = inspect_archive(archive_path)
    else:
        m, digest, sig = verified["manifest"], verified["digest"], verified["signature"]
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
    publisher = m.get("publisher")
    if publisher != OFFICIAL_PUBLISHER:
        raise CatalogError(
            f"{archive_path.name}: manifest.publisher {publisher!r} is not {OFFICIAL_PUBLISHER!r}"
        )
    if m.get("kind") != kind:
        raise CatalogError(f"{archive_path.name}: manifest kind {m.get('kind')!r} != {kind!r}")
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
    if existing_entry is not None and merged_releases[0]["version"] != version:
        entry = dict(existing_entry)
        entry["releases"] = merged_releases
        return [entry if item.get("id") == ext_id else item for item in items]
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


PUBLIC_KEY = "RqJggYE8qjuWH+U+s2BDbM/njdu+53cYUXcSOEdssTg="
BASELINE_HASH = "37b8460967fe972bce0376ebf5776c117a445e6ffde791c54074b7e7faa2dedf"
# The reviewed import adds publication dates, localized notes, and verified snapshots.
IMPORT_HASH = "be903b36d5f5523a82b1bd8ed146d7a42c63c8215f7394cc491a3dbe16dbac6e"
FROST_HASH = "27778c99aed4c0464a1cb96123e4783666c53e60a20b96f1313ec0c6a731ffec"
STATUS_KEYS = {"status", "status_reason", "status_changed_at", "observed_digest", "replacement_version"}
V2_KEYS = STATUS_KEYS | {"release_notes", "requires_manual_action", "registered_at", "permission_snapshot"}
LOCALES = ("zh-CN", "en")


def read_json(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8 << 20:
        raise CatalogError(f"expected a regular file up to 8 MiB: {path}")
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise CatalogError(f"{path} must be an object")
    return obj


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def signed_index(path, ctl, pubkey, signature=None):
    subprocess.run([ctl, "plugin", "catalog", "verify", "--index", str(path),
                    "--sig", str(signature or str(path)+".sig"), "--pubkey", pubkey], check=True)
    result = read_json(path)
    validate_index(result)
    if result["publisher"] != OFFICIAL_PUBLISHER:
        raise CatalogError("unexpected signed publisher")
    return result


def load_previous(root, ctl, pubkey):
    legacy = signed_index(root/"index.json", ctl, pubkey)
    if legacy["schema_version"] != 1:
        raise CatalogError("invalid legacy schema")
    if not (root/"v2/index.json").exists():
        if hashlib.sha256((root/"index.json").read_bytes()).hexdigest() != BASELINE_HASH:
            raise CatalogError("missing signed v2 index outside the reviewed migration")
        return legacy, None
    current = signed_index(root/"v2/index.json", ctl, pubkey)
    if current["schema_version"] != 2 or "themes" in current or any(
        legacy[field] != current[field] for field in ("sequence", "generated_at", "expires_at")
    ):
        raise CatalogError("signed projections belong to different generations")
    return legacy, current


def require_text(value, limit=2048):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise CatalogError(f"expected nonempty text of at most {limit} characters")


def check_notes(record):
    if type(record.get("requires_manual_action")) is not bool:
        raise CatalogError("requires_manual_action must be a boolean")
    if set(record["release_notes"]) != set(LOCALES):
        raise CatalogError("release_notes requires zh-CN and en")
    for locale in LOCALES:
        note = record["release_notes"][locale]
        if set(note) != {"summary", "upgrade_steps"}:
            raise CatalogError("each locale must declare summary and upgrade_steps")
        require_text(note["summary"], 512)
        require_text(note["upgrade_steps"])


def check_profile(app):
    for locale in LOCALES:
        info = app["i18n"][locale]
        require_text(info["name"], 128)
        require_text(info["description"])
        if "readme" in info:
            require_text(info["readme"], 32768)
    require_text(app["category"], 64)
    if not re.fullmatch(r"assets/[a-zA-Z0-9_-]+\.(?:svg|png|webp)", app["icon"]):
        raise CatalogError("unsupported icon path")


def read_sources(root, legacy, current):
    """Check package facts against the previous signed snapshot, including tombstones."""
    frost = root/"legacy/themes/frost/archive.json"
    if (hashlib.sha256(frost.read_bytes()).hexdigest() != FROST_HASH
            or [read_json(frost)] != legacy["themes"]):
        raise CatalogError("legacy Frost history is frozen")
    folders = sorted((root/"apps").iterdir())
    if {p.name for p in folders} != set(REGISTERED_EXTENSION_IDS.values()):
        raise CatalogError("source folders do not match the application registry")
    if current is None:
        rows = [read_json(f) for f in sorted((root/"apps").rglob("*.json"))]
        canonical = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()
        if hashlib.sha256(canonical).hexdigest() != IMPORT_HASH:
            raise CatalogError("reviewed import changed before first publication")
    previous = {(a["id"], r["version"]): r for a in (current or legacy)["plugins"] for r in a["releases"]}
    apps = []
    for folder in folders:
        app = read_json(folder/"app.json")
        ident = folder.name
        repo = app["source_repo"]
        if (folder.is_symlink() or (folder/"releases").is_symlink()
                or app["id"] != ident or REGISTERED_EXTENSION_IDS.get(repo) != ident
                or app["publisher"] != OFFICIAL_PUBLISHER or app["kind"] != "plugin"):
            raise CatalogError(f"application identity mismatch for {ident}")
        check_profile(app)
        states = read_json(folder/"status.json")
        releases = []
        for path in sorted((folder/"releases").glob("*.json")):
            r = read_json(path)
            version = r["version"]
            validate_tag("v" + version)
            old = previous.pop((ident, version), None)
            if path.stem != version or old is None or STATUS_KEYS.intersection(r):
                raise CatalogError(f"unsigned or duplicate release: {path}")
            expected_url = f"https://github.com/{repo}/releases/download/v{version}/{ident}.urplug"
            if r["download_url"] != expected_url:
                raise CatalogError(f"unexpected archive URL: {path}")
            if current is None:
                if r["digest"] != old["digest"] or r["signature"] != old["signature"]:
                    raise CatalogError(f"import does not match original release: {path}")
            else:
                expected = {k: v for k, v in old.items() if k not in STATUS_KEYS}
                expected.setdefault("download_url", expected_url)
                if r != expected:
                    raise CatalogError(f"published release is immutable: {path}")
            if version == app["source_version"] or "release_notes" in r:
                check_notes(r)
            state = states.pop(version, {"status": "available"})
            if set(state) - STATUS_KEYS or state["status"] not in ("available", "quarantined", "withdrawn", "revoked"):
                raise CatalogError(f"invalid status for {ident}@{version}")
            if state["status"] != "available":
                require_text(state["status_reason"])
                datetime.datetime.strptime(state["status_changed_at"], INDEX_TIME_FORMAT)
            if old.get("status") in ("quarantined", "revoked") and state["status"] not in (old["status"], "revoked"):
                raise CatalogError(f"cannot restore a quarantined or revoked release: {path}")
            if "observed_digest" in state:
                validate_digest(state["observed_digest"], str(path))
            releases.append({**r, **state})
        if states or app["source_version"] not in {r["version"] for r in releases}:
            raise CatalogError(f"unknown release in profile or status for {ident}")
        app["releases"] = sorted(releases, key=lambda r: parse_semver(r["version"]), reverse=True)
        apps.append(app)
    if previous:
        raise CatalogError("source tree dropped published versions")
    return apps


def register(apps, args, timestamp):
    """Verify the exact GitHub asset even on retries. Return changed source files only."""
    repo = validate_repo(args.repo)
    tag = validate_tag(args.tag)
    ident = REGISTERED_EXTENSION_IDS.get(repo)
    path = pathlib.Path(args.upsert_archive)
    if not ident or path.name != f"{ident}.urplug" or args.kind != "plugin":
        raise CatalogError("unregistered repository, kind, or asset")
    validate_digest(args.digest, "dispatch")
    datetime.datetime.strptime(args.published_at, INDEX_TIME_FORMAT)
    notes = read_json(pathlib.Path(args.notes))
    if set(notes) != {"version", "release_notes", "requires_manual_action"} or tag != "v"+notes["version"]:
        raise CatalogError("invalid versioned release notes")
    check_notes(notes)
    verified = json.loads(subprocess.check_output([args.verifier, str(path)]))
    manifest = verified["manifest"]
    if verified["digest"] != args.digest or not isinstance(verified["permission_snapshot"], dict):
        raise CatalogError("asset digest or permissions do not match")
    app = next(a for a in apps if a["id"] == ident)
    entry = upsert_extension([], "plugin", path, repo, args.published_at, tag=tag, verified=verified)[0]
    rel = entry.pop("releases")[0]
    rel.update(notes, registered_at=timestamp, permission_snapshot=verified["permission_snapshot"])
    folder = pathlib.Path("apps")/ident
    changed = {}
    for prev in app["releases"]:
        if prev["version"] == rel["version"]:
            if prev["status"] != "available" or any(
                rel[k] != prev.get(k) for k in rel if k != "registered_at"
            ):
                raise CatalogError("existing release differs or is unavailable; publish a new version")
            return changed
    changed[folder/"releases"/(rel["version"]+".json")] = rel
    if parse_semver(rel["version"]) > parse_semver(app["source_version"]) and "-" not in rel["version"]:
        labels = verified["i18n"]
        entry["i18n"] = {**manifest.get("i18n", {}), **{lang: labels[lang] for lang in LOCALES}}
        entry.update(category=app["category"], icon=manifest["icon"], source_version=rel["version"])
        check_profile(entry)
        changed[folder/"app.json"] = entry
        app.update(entry)
    app["releases"].append(dict(rel, status="available"))
    app["releases"].sort(key=lambda r: parse_semver(r["version"]), reverse=True)
    return changed


def restore(apps, legacy, target, timestamp):
    """Intersect with signed legacy history, never reconstruct payloads from old files."""
    if target["schema_version"] != 1 or current_sequence(target) > current_sequence(legacy):
        raise CatalogError("expected a historical legacy index")
    assert_no_digest_conflicts(legacy, target["plugins"], [])
    wanted = {(a["id"], r["version"]) for a in target["plugins"] for r in a["releases"]}
    changed = {}
    for app in apps:
        states = {}
        for r in app["releases"]:
            if (app["id"], r["version"]) not in wanted and r["status"] == "available":
                r.update(status="withdrawn", status_reason="catalog_restore", status_changed_at=timestamp)
            if r["status"] != "available":
                states[r["version"]] = {k: v for k, v in r.items() if k in STATUS_KEYS}
        changed[pathlib.Path("apps")/app["id"]/"status.json"] = states
    return changed


def project(legacy, apps, now, ttl_days):
    """Project both formats at the same sequence from one immutable set of facts."""
    v1, v2 = [], []
    for app in apps:
        current = {**app, "releases": []}
        old = {k: app[k] for k in ("id", "name", "kind", "source_repo", "publisher", "description")}
        old["i18n"] = {k: v for k, v in app["i18n"].items() if k in ("textdomain", "locales_dir")}
        old["releases"] = []
        for r in app["releases"]:
            if r["status"] == "available":
                # The original timestamp in v1 meant registration time.
                fields = {k: v for k, v in r.items() if k not in V2_KEYS}
                fields["published_at"] = r["registered_at"]
                old["releases"].append(fields)
                current["releases"].append(r)
            else:
                current["releases"].append({k: v for k, v in r.items() if k != "download_url"})
        if old["releases"]:
            v1.append(old)
        v2.append(current)
    assert_no_digest_conflicts(legacy, v2, legacy["themes"])
    compat = build_index(legacy, v1, legacy["themes"], now, ttl_days)
    modern = {k: v for k, v in compat.items() if k not in ("themes", "retired_release_digests")}
    modern.update(schema_version=2, plugins=v2)
    for idx in (compat, modern):
        validate_index(idx)
        if len(encode(idx).encode()) > 8 << 20:
            raise CatalogError("catalog exceeds client size limit")
    return compat, modern


def write_pair(args, root, records, pair):
    """Both signatures must verify before any tracked file is updated."""
    with tempfile.TemporaryDirectory(dir=root) as stage:
        staged = pathlib.Path(stage)
        for rel, obj in records.items():
            path = staged/rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(encode(obj), encoding="utf-8")
        for rel, obj in zip(("index.json", "v2/index.json"), pair):
            path = staged/rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(encode(obj), encoding="utf-8")
            subprocess.run([args.urmailctl, "plugin", "catalog", "sign", "--index", str(path),
                            "--key", args.key, "--out", str(path)+".sig"], check=True)
            signed_index(path, args.urmailctl, args.pubkey)
        for path in sorted(staged.rglob("*")):
            if path.is_file():
                dest = root/path.relative_to(staged)
                dest.parent.mkdir(parents=True, exist_ok=True)
                os.replace(path, dest)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", default=".", help="Catalog checkout containing both data and projections")
    parser.add_argument("--urmailctl", default="urmailctl")
    parser.add_argument("--verifier", default="verify-package")
    parser.add_argument("--key", default="", help="Signing key file path")
    parser.add_argument("--pubkey", default=PUBLIC_KEY)
    parser.add_argument("--ttl-days", type=int, default=DEFAULT_TTL_DAYS)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Verify and render both projections in memory only")
    mode.add_argument("--refresh", action="store_true")
    mode.add_argument("--upsert-archive", default="")
    mode.add_argument("--restore-index", default="")
    parser.add_argument("--repo", default="")
    parser.add_argument("--kind", default="plugin")
    parser.add_argument("--tag", default="")
    parser.add_argument("--digest", default="")
    parser.add_argument("--notes", default="")
    parser.add_argument("--published-at", default="")
    parser.add_argument("--restore-signature", default="")
    args = parser.parse_args(argv)
    try:
        root = pathlib.Path(args.out_dir).resolve()
        if not args.check and not args.key:
            raise CatalogError("publishing requires a signing key; use --check for offline validation")
        if (root/"apps").is_symlink() or (root/"v2").is_symlink():
            raise CatalogError("catalog directories must not be symlinks")
        legacy, current = load_previous(root, args.urmailctl, args.pubkey)
        apps = read_sources(root, legacy, current)
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        records = {}
        if args.restore_index:
            target = signed_index(pathlib.Path(args.restore_index), args.urmailctl, args.pubkey,
                                  args.restore_signature)
            records = restore(apps, legacy, target, format_time(now))
        if args.upsert_archive:
            records = register(apps, args, format_time(now))
        pair = project(legacy, apps, now, args.ttl_days)
        if (args.upsert_archive and not records and current is not None
                and current["plugins"] == pair[1]["plugins"] and legacy["plugins"] == pair[0]["plugins"]
                and current["expires_at"] > format_time(now)):
            print("Verified previously published release in both snapshots")
            return 0
        print(f"sequence={pair[0]['sequence']} plugins={len(apps)} "
              f"published={sum(len(a['releases']) for a in pair[0]['plugins'])} "
              f"history={sum(len(a['releases']) for a in pair[1]['plugins'])}")
        if not args.check:
            write_pair(args, root, records, pair)
        return 0
    except (CatalogError, OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        print(f"build-catalog: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
