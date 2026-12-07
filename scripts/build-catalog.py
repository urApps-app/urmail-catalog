#!/usr/bin/env python3
"""Generate and sign index.json from built .urplug and .urtheme archives."""

import argparse
import datetime
import hashlib
import json
import pathlib
import subprocess
import tarfile


def inspect_archive(path: pathlib.Path) -> tuple[dict, str, str]:
    raw = path.read_bytes()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    with tarfile.open(path, "r:gz") as tf:
        manifest = json.loads(tf.extractfile("manifest.json").read().decode("utf-8"))
        sig = tf.extractfile("signature").read().decode("utf-8").strip()
    return manifest, digest, sig


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default="..", help="Parent directory containing plugins/ and themes/")
    parser.add_argument("--out-dir", default=".", help="Output directory for index.json and index.json.sig")
    parser.add_argument("--urmailctl", default="../urmail/bin/urmailctl", help="Path to urmailctl binary")
    parser.add_argument("--key", default="", help="Ed25519 private key path or base64")
    parser.add_argument("--pubkey", default="RqJggYE8qjuWH+U+s2BDbM/njdu+53cYUXcSOEdssTg=", help="Public key for verify")
    args = parser.parse_args()

    root = pathlib.Path(args.root).resolve()
    out_dir = pathlib.Path(args.out_dir).resolve()
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    plugin_specs = [
        (root / "plugins/urmail-ai/dist/urmail-ai.urplug", "urApps-app/urmail-plugin-ai"),
        (root / "plugins/external-mail/dist/external-mail.urplug", "urApps-app/urmail-plugin-external-mail"),
        (root / "plugins/telegram-bot/dist/telegram-bot.urplug", "urApps-app/urmail-plugin-telegram-bot"),
    ]
    theme_specs = [
        (root / "themes/frost/dist/frost.urtheme", "urApps-app/urmail-theme-frost"),
    ]

    plugins = []
    for archive_path, gh_repo in plugin_specs:
        m, digest, sig = inspect_archive(archive_path)
        download_url = f"https://github.com/{gh_repo}/releases/download/v{m['version']}/{archive_path.name}"
        plugins.append({
            "id": m["id"],
            "name": m.get("name", m["id"]),
            "kind": "plugin",
            "publisher": m.get("publisher", "urmail-official"),
            "description": m.get("description", ""),
            "releases": [{
                "version": m["version"],
                "digest": digest,
                "download_url": download_url,
                "signature": sig,
                "published_at": now,
                "compatibility": m.get("compatibility", {}),
                "host_capabilities": m.get("host_capabilities", []),
                "scopes": m.get("scopes", []),
                "delegated_scopes": m.get("delegated_scopes", []),
                "allowed_hosts": m.get("allowed_hosts", []),
                "hooks": m.get("hooks", []),
                "routes": [
                    r["path_prefix"] if isinstance(r, dict) else r
                    for r in m.get("routes", [])
                ],
            }],
        })

    themes = []
    for archive_path, gh_repo in theme_specs:
        m, digest, sig = inspect_archive(archive_path)
        download_url = f"https://github.com/{gh_repo}/releases/download/v{m['version']}/{archive_path.name}"
        themes.append({
            "id": m["id"],
            "name": m.get("name", m["id"]),
            "kind": "theme",
            "theme_type": m.get("theme_type", "skin"),
            "publisher": m.get("publisher", "urmail-official"),
            "description": m.get("description", ""),
            "releases": [{
                "version": m["version"],
                "digest": digest,
                "download_url": download_url,
                "signature": sig,
                "published_at": now,
                "compatibility": m.get("compatibility", {}),
            }],
        })

    index_obj = {
        "schema_version": 1,
        "generated_at": now,
        "publisher": "urmail-official",
        "plugins": plugins,
        "themes": themes,
    }

    index_path = out_dir / "index.json"
    sig_path = out_dir / "index.json.sig"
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
