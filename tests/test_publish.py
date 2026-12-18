"""Exercise the actual publisher with two concurrent registrations, entirely offline."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from test_build_catalog import bc

ROOT = Path(__file__).resolve().parents[1]


def executable(path, source):
    path.write_text(source)
    path.chmod(0o700)


class PublisherRetryTests(unittest.TestCase):
    def test_stale_writer_reloads_only_signed_data(self):
        # No remote is configured. A second registration wins the first local
        # compare-and-swap. The first registration must re-read and include it.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ("apps", "legacy", "scripts", "v2"):
                if (ROOT / name).exists():
                    shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
            for name in ("index.json", "index.json.sig"):
                shutil.copyfile(ROOT / name, root / name)
            original = bc.read_json(root / "index.json")
            git = shutil.which("git")
            env = dict(os.environ, GIT_AUTHOR_NAME="Fixture", GIT_COMMITTER_NAME="Fixture",
                       GIT_AUTHOR_EMAIL="fixture@example.invalid", GIT_COMMITTER_EMAIL="fixture@example.invalid")
            for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
                env.pop(k, None)
            def local(*args):
                return subprocess.check_output([git, *args], cwd=root, env=env, text=True).strip()
            local("init", "-q", "-b", "main")
            local("add", ".")
            local("-c", "commit.gpgsign=false", "commit", "-qm", "Initial data")
            bins = root / "bin"
            bins.mkdir()
            executable(bins / "git", """#!/usr/bin/env bash
set -eu
case "$1" in
  fetch) "$REAL_GIT" rev-parse main > .git/FETCH_HEAD ;;
  push)
    next="${3%%:*}"
    if [ "$ROLE" = first ] && [ ! -f .git/injected ]; then
      touch .git/injected
      ROLE=second URMAIL_OFFICIAL_SIGNING_KEY=fixture RUNNER_TEMP="$PWD/second" REPO=urApps-app/urmail-plugin-mcp ASSET=urmail-mcp.urplug \
        bash scripts/publish.sh
    fi
    "$REAL_GIT" update-ref refs/heads/main "$next" "$("$REAL_GIT" rev-parse "$next^")" ;;
  *) exec "$REAL_GIT" "$@" ;;
esac
""")
            executable(bins / "sleep", "#!/bin/sh\nexit 0\n")
            for role, ident in (("first", "telegram-bot"), ("second", "urmail-mcp")):
                base = root / role
                (base / "dl").mkdir(parents=True)
                profile = bc.read_json(root / "apps" / ident / "app.json")
                release = bc.read_json(root / "apps" / ident / "releases" / (profile["source_version"]+".json"))
                (base / "dl/notes.json").write_text(json.dumps({
                    "version": "999.1.0", "requires_manual_action": False, "release_notes": release["release_notes"]
                }))
                # Cryptographic validation is tested separately against urmailctl.
                executable(base / "urmailctl", """#!/bin/sh
if [ "$3" = sign ]; then echo fixture > "$9"; fi
""")
                package = dict(digest="sha256:" + "a"*64, signature="fixture", i18n=profile["i18n"],
                               permission_snapshot={}, manifest=dict(profile, version="999.1.0", schema_version=5))
                executable(base / "verify-package", "#!/bin/sh\ncat <<'END'\n"+json.dumps(package)+"\nEND\n")
            env.update(PATH=str(bins)+os.pathsep+env["PATH"], GITHUB_SHA=local("rev-parse", "main"),
                       REAL_GIT=git, RUNNER_TEMP=str(root/"first"), ROLE="first",
                       URMAIL_OFFICIAL_SIGNING_KEY="fixture", MODE="upsert", TAG="v999.1.0",
                       REPO="urApps-app/urmail-plugin-telegram-bot", ASSET="telegram-bot.urplug",
                       DIGEST="sha256:"+"a"*64, PUBLISHED_AT="2026-12-18T11:00:00Z")
            proc = subprocess.run(["bash", "scripts/publish.sh"], cwd=root, env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, timeout=45)
            self.assertEqual(proc.returncode, 0, proc.stdout)
            self.assertIn("attempt 2", proc.stdout)
            for path in ("index.json", "v2/index.json"):
                index = json.loads(local("show", "main:"+path))
                self.assertEqual(index["sequence"], original["sequence"]+2)
                self.assertEqual({a["id"] for a in index["plugins"] if a["releases"][0]["version"] == "999.1.0"},
                                 {"telegram-bot", "urmail-mcp"})
            self.assertEqual(bc.read_json(root / "index.json"), original)
