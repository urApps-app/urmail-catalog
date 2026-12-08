#!/usr/bin/env python3
"""Generate, merge, and sign index.json from built .urplug and .urtheme archives."""

import argparse
import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import tarfile
from typing import Any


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


def inspect_archive(path: pathlib.Path) -> tuple[dict[str, Any], str, str]:
    raw = path.read_bytes()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    with tarfile.open(path, "r:gz") as tf:
        manifest = json.loads(tf.extractfile("manifest.json").read().decode("utf-8"))
        sig = tf.extractfile("signature").read().decode("utf-8").strip()
    return manifest, digest, sig


def build_release_entry(
    kind: str,
    manifest: dict[str, Any],
    digest: str,
    sig: str,
    download_url: str,
    published_at: str,
) -> dict[str, Any]:
    if kind == "plugin":
        return {
            "version": manifest["version"],
            "digest": digest,
            "download_url": download_url,
            "signature": sig,
            "published_at": published_at,
            "compatibility": manifest.get("compatibility", {}),
            "host_capabilities": manifest.get("host_capabilities", []),
            "scopes": manifest.get("scopes", []),
            "delegated_scopes": manifest.get("delegated_scopes", []),
            "allowed_hosts": manifest.get("allowed_hosts", []),
            "hooks": manifest.get("hooks", []),
            "routes": [
                r["path_prefix"] if isinstance(r, dict) else r
                for r in manifest.get("routes", [])
            ],
        }
    return {
        "version": manifest["version"],
        "digest": digest,
        "download_url": download_url,
        "signature": sig,
        "published_at": published_at,
        "compatibility": manifest.get("compatibility", {}),
    }


def _release_without_published_at(rel: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in rel.items() if k != "published_at"}


def merge_releases(
    existing_releases: list[dict[str, Any]],
    new_releases: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    by_version: dict[str, dict[str, Any]] = {}
    for rel in existing_releases:
        ver = rel.get("version")
        if ver:
            by_version[ver] = rel
    for rel in new_releases:
        ver = rel.get("version")
        if ver:
            if ver in by_version and _release_without_published_at(by_version[ver]) == _release_without_published_at(rel):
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
) -> list[dict[str, Any]]:
    m, digest, sig = inspect_archive(archive_path)
    ext_id = m["id"]
    download_url = f"https://github.com/{gh_repo}/releases/download/v{m['version']}/{archive_path.name}"
    new_release = build_release_entry(kind, m, digest, sig, download_url, now)

    existing_entry: dict[str, Any] | None = None
    result: list[dict[str, Any]] = []
    for item in items:
        if item.get("id") == ext_id:
            existing_entry = item
        else:
            result.append(item)

    existing_releases = existing_entry.get("releases", []) if (existing_entry and merge_existing) else []
    merged_releases = merge_releases(existing_releases, [new_release])

    entry: dict[str, Any] = {
        "id": ext_id,
        "name": m.get("name", ext_id),
        "kind": kind,
    }
    if kind == "theme":
        entry["theme_type"] = m.get("theme_type", "skin")
    entry["publisher"] = m.get("publisher", "urmail-official")
    entry["description"] = m.get("description", "")
    if isinstance(m.get("i18n"), dict) and m["i18n"]:
        entry["i18n"] = m["i18n"]
    elif existing_entry and isinstance(existing_entry.get("i18n"), dict) and existing_entry["i18n"]:
        entry["i18n"] = existing_entry["i18n"]
    entry["releases"] = merged_releases

    if existing_entry is not None:
        # Preserve original ordering in items
        updated: list[dict[str, Any]] = []
        for item in items:
            if item.get("id") == ext_id:
                updated.append(entry)
            else:
                updated.append(item)
        return updated

    result.append(entry)
    return result


def load_existing_index(index_path: pathlib.Path) -> dict[str, Any]:
    if index_path.exists():
        return json.loads(index_path.read_text(encoding="utf-8"))
    return {
        "schema_version": 1,
        "publisher": "urmail-official",
        "plugins": [],
        "themes": [],
    }


def main() -> None:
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
    parser.add_argument("--repo", default="", help="GitHub repository (owner/repo) for --upsert-archive")
    parser.add_argument("--kind", choices=["plugin", "theme"], default="", help="Extension kind for --upsert-archive")
    args = parser.parse_args()

    out_dir = pathlib.Path(args.out_dir).resolve()
    index_path = out_dir / "index.json"
    sig_path = out_dir / "index.json.sig"
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    existing_on_disk: dict[str, Any] | None = load_existing_index(index_path) if index_path.exists() else None

    if args.upsert_archive:
        if not args.repo or not args.kind:
            parser.error("--upsert-archive requires --repo and --kind")
        archive_path = pathlib.Path(args.upsert_archive).resolve()
        existing = existing_on_disk if existing_on_disk is not None else load_existing_index(index_path)
        plugins = list(existing.get("plugins", []))
        themes = list(existing.get("themes", []))
        if args.kind == "plugin":
            plugins = upsert_extension(plugins, "plugin", archive_path, args.repo, now, merge_existing=True)
        else:
            themes = upsert_extension(themes, "theme", archive_path, args.repo, now, merge_existing=True)
        if (
            index_path.exists()
            and (not args.key or sig_path.exists())
            and plugins == existing.get("plugins", [])
            and themes == existing.get("themes", [])
        ):
            print(f"no changes to {index_path}")
            return
        index_obj = {
            "schema_version": existing.get("schema_version", 1),
            "generated_at": now,
            "publisher": existing.get("publisher", "urmail-official"),
            "plugins": plugins,
            "themes": themes,
        }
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
            existing = existing_on_disk
            plugins = list(existing.get("plugins", []))
            themes = list(existing.get("themes", []))
        else:
            existing = existing_on_disk
            plugins = []
            themes = []

        for archive_path, gh_repo in plugin_specs:
            plugins = upsert_extension(plugins, "plugin", archive_path, gh_repo, now, merge_existing=args.merge_existing)
        for archive_path, gh_repo in theme_specs:
            themes = upsert_extension(themes, "theme", archive_path, gh_repo, now, merge_existing=args.merge_existing)

        if (
            existing is not None
            and index_path.exists()
            and (not args.key or sig_path.exists())
            and plugins == existing.get("plugins", [])
            and themes == existing.get("themes", [])
        ):
            print(f"no changes to {index_path}")
            return

        index_obj = {
            "schema_version": 1,
            "generated_at": now,
            "publisher": "urmail-official",
            "plugins": plugins,
            "themes": themes,
        }

    index_path.write_text(json.dumps(index_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {index_path}")

    if args.key:
        subprocess.run(
            [args.urmailctl, "plugin", "catalog", "sign", "--index", str(index_path), "--key", args.key, "--out", str(sig_path)],
            check=True,
        )
        subprocess.run(
            [args.urmailctl, "plugin", "catalog", "verify", "--index", str(index_path), "--sig", str(sig_path), "--pubkey", args.pubkey],
            check=True,
        )


if __name__ == "__main__":
    main()
