"""Unit tests for scripts/build-catalog.py (run: python3 -m pytest tests  or  python3 -m unittest discover tests)."""

from __future__ import annotations

import datetime
import importlib.util
import io
import json
import pathlib
import re
import tarfile
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "build-catalog.py"
_spec = importlib.util.spec_from_file_location("build_catalog", SCRIPT)
bc = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(bc)  # type: ignore[union-attr]

NOW = datetime.datetime(2026, 12, 10, 12, 0, 0, tzinfo=datetime.timezone.utc)
PLUGIN_REPO = "urApps-app/urmail-plugin-demo"
THEME_REPO = "urApps-app/urmail-theme-demo"


def make_archive(
    dir_: pathlib.Path,
    name: str,
    manifest: dict,
    signature: str = "c2ln",
    extra: bytes = b"",
) -> pathlib.Path:
    path = dir_ / name
    with tarfile.open(path, "w:gz") as tf:
        for fname, data in (
            ("manifest.json", json.dumps(manifest).encode()),
            ("signature", signature.encode()),
            ("payload.bin", extra),
        ):
            info = tarfile.TarInfo(fname)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return path


def plugin_manifest(version: str = "1.0.0", **over) -> dict:
    m = {
        "schema_version": 4,
        "kind": "plugin",
        "id": "demo",
        "name": "Demo",
        "version": version,
        "publisher": "urmail-official",
        "compatibility": {
            "host_abi": "^2.0.0",
            "core_sdk": "^2.0.0",
            "ui_contract": 1,
        },
        "frontend": {"entry": "dist/index.mjs", "stylesheets": ["a.css"], "render_mode": "esm"},
        "events": ["message.received.v1"],
        "routes": [{"path": "/hooks/x"}, {"path": "/other"}],
        "backend_hooks": [
            {
                "hook": "smtp.inbound@1",
                "type": "filter",
                "priority": 5,
                "fail_policy": "fail_closed",
                "security_critical": True,
                "timeout_ms": 800,
            },
            {"hook": "mail.message.render_meta", "type": "filter", "priority": 20},
        ],
    }
    m.update(over)
    return m


class ValidationTests(unittest.TestCase):
    def test_repo_allowlist(self):
        for ok in (PLUGIN_REPO, THEME_REPO, "urApps-app/urmail-plugin-telegram-bot"):
            self.assertEqual(bc.validate_repo(ok), ok)
        for bad in (
            "evil/urmail-plugin-x",
            "urApps-app/other",
            "urApps-app/urmail-plugin-",
            "urApps-app/urmail-plugin-X",
            "urApps-app/urmail-plugin-a b",
            "urApps-app/urmail-plugin-a;rm -rf /",
            "urApps-app/urmail-plugin-a$(id)",
            "urApps-app/urmail-plugin-a\nx",
            "urApps-app/urmail-plugin-a/../b",
            "urApps-app/urmail-app-a",
            "",
        ):
            with self.assertRaises(bc.CatalogError, msg=bad):
                bc.validate_repo(bad)

    def test_tag_validation(self):
        for ok in ("v1.2.3", "1.2.3", "v1.2.3-rc.1", "v10.0.0-beta-2"):
            bc.validate_tag(ok)
        for bad in ("v1.2", "latest", "v1.2.3; id", "v1.2.3\n", "v1.2.3$(id)", "v1.2.3-`x`", "v1.2.3 ", "../v1.2.3", ""):
            with self.assertRaises(bc.CatalogError, msg=bad):
                bc.validate_tag(bad)

    def test_asset_validation(self):
        bc.validate_asset("urmail-ai.urplug")
        bc.validate_asset("frost.urtheme")
        for bad in ("../x.urplug", "a/b.urplug", "a b.urplug", "a;b.urplug", "x.sh", "$(id).urplug", ".hidden.urplug", "a..b.urplug", ""):
            with self.assertRaises(bc.CatalogError, msg=bad):
                bc.validate_asset(bad)

    def test_kind_from_repo(self):
        self.assertEqual(bc.kind_from_repo(PLUGIN_REPO), "plugin")
        self.assertEqual(bc.kind_from_repo(THEME_REPO), "theme")

    def test_cli_rejects_injected_repo(self):
        with tempfile.TemporaryDirectory() as d:
            a = make_archive(pathlib.Path(d), "demo.urplug", plugin_manifest())
            rc = bc.main(
                [
                    "--out-dir", d,
                    "--upsert-archive", str(a),
                    "--repo", "urApps-app/urmail-plugin-x$(touch /tmp/pwn)",
                    "--tag", "v1.0.0",
                ]
            )
            self.assertEqual(rc, 1)
            self.assertFalse((pathlib.Path(d) / "index.json").exists())

    def test_cli_rejects_injected_tag(self):
        with tempfile.TemporaryDirectory() as d:
            a = make_archive(pathlib.Path(d), "demo.urplug", plugin_manifest())
            rc = bc.main(["--out-dir", d, "--upsert-archive", str(a), "--repo", PLUGIN_REPO, "--tag", "v1.0.0;id"])
            self.assertEqual(rc, 1)


class ArchiveReadLimitTests(unittest.TestCase):
    """Regression test for the gzip-decompression-bomb finding (F-8043aba94c):
    manifest.json and signature reads from release archives must be bounded.
    """

    def test_oversized_manifest_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            m = plugin_manifest()
            m["pad"] = "A" * (bc.MAX_MANIFEST_BYTES + 64)
            a = make_archive(pathlib.Path(d), "demo.urplug", m)
            with self.assertRaises(bc.CatalogError) as cm:
                bc.inspect_archive(a)
            self.assertIn("limit", str(cm.exception))

    def test_oversized_signature_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            a = make_archive(
                pathlib.Path(d),
                "demo.urplug",
                plugin_manifest(),
                signature="S" * (bc.MAX_SIGNATURE_BYTES + 64),
            )
            with self.assertRaises(bc.CatalogError) as cm:
                bc.inspect_archive(a)
            self.assertIn("limit", str(cm.exception))

    def test_bounds_just_under_limit_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            m = plugin_manifest()
            m["pad"] = "A" * (bc.MAX_MANIFEST_BYTES - 4096)
            a = make_archive(
                pathlib.Path(d),
                "demo.urplug",
                m,
                signature="S" * (bc.MAX_SIGNATURE_BYTES - 1024),
            )
            manifest, _, sig = bc.inspect_archive(a)
            self.assertEqual(manifest["id"], "demo")
            self.assertTrue(sig)

class DigestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_digest_is_required(self):
        for digest in ("", None, "sha256:abc", "md5:" + "0" * 32):
            with self.assertRaises(bc.CatalogError, msg=repr(digest)):
                bc.build_release_entry("plugin", plugin_manifest(), digest, "sig", "https://x", "t")

    def test_merge_rejects_missing_digest(self):
        rel = {"version": "1.0.0", "published_at": "t"}
        with self.assertRaises(bc.CatalogError):
            bc.merge_releases([], [rel], "demo")

    def test_same_version_different_digest_fails(self):
        a1 = make_archive(self.dir, "demo.urplug", plugin_manifest("1.0.0"), extra=b"one")
        items = bc.upsert_extension([], "plugin", a1, PLUGIN_REPO, "2026-12-10T00:00:00Z")
        a2 = make_archive(self.dir, "demo.urplug", plugin_manifest("1.0.0"), extra=b"two")
        with self.assertRaises(bc.CatalogError) as cm:
            bc.upsert_extension(items, "plugin", a2, PLUGIN_REPO, "2026-12-11T00:00:00Z")
        self.assertIn("refusing to overwrite", str(cm.exception))

    def test_same_digest_is_idempotent_and_keeps_published_at(self):
        a1 = make_archive(self.dir, "demo.urplug", plugin_manifest("1.0.0"))
        items = bc.upsert_extension([], "plugin", a1, PLUGIN_REPO, "2026-12-10T00:00:00Z")
        again = bc.upsert_extension(items, "plugin", a1, PLUGIN_REPO, "2027-01-01T00:00:00Z")
        self.assertEqual(items, again)
        self.assertEqual(again[0]["releases"][0]["published_at"], "2026-12-10T00:00:00Z")

    def test_new_version_is_added_newest_first(self):
        a1 = make_archive(self.dir, "demo.urplug", plugin_manifest("1.0.0"))
        items = bc.upsert_extension([], "plugin", a1, PLUGIN_REPO, "t1")
        a2 = make_archive(self.dir, "demo.urplug", plugin_manifest("1.1.0"), extra=b"x")
        items = bc.upsert_extension(items, "plugin", a2, PLUGIN_REPO, "t2")
        self.assertEqual([r["version"] for r in items[0]["releases"]], ["1.1.0", "1.0.0"])

    def test_no_merge_rebuild_still_detects_digest_conflict(self):
        a1 = make_archive(self.dir, "demo.urplug", plugin_manifest("1.0.0"), extra=b"one")
        items = bc.upsert_extension([], "plugin", a1, PLUGIN_REPO, "t1")
        existing = {"plugins": items, "themes": []}
        a2 = make_archive(self.dir, "demo.urplug", plugin_manifest("1.0.0"), extra=b"two")
        rebuilt = bc.upsert_extension([], "plugin", a2, PLUGIN_REPO, "t2", merge_existing=False)
        with self.assertRaises(bc.CatalogError):
            bc.assert_no_digest_conflicts(existing, rebuilt, [])

    def test_tag_must_match_manifest_version(self):
        a = make_archive(self.dir, "demo.urplug", plugin_manifest("1.0.0"))
        with self.assertRaises(bc.CatalogError):
            bc.upsert_extension([], "plugin", a, PLUGIN_REPO, "t", tag="v1.0.1")
        with self.assertRaises(bc.CatalogError):
            bc.upsert_extension([], "plugin", a, PLUGIN_REPO, "t", tag="1.0.0")  # download_url needs the v prefix
        bc.upsert_extension([], "plugin", a, PLUGIN_REPO, "t", tag="v1.0.0")

    def test_kind_and_extension_must_match(self):
        a = make_archive(self.dir, "demo.urplug", plugin_manifest("1.0.0"))
        with self.assertRaises(bc.CatalogError):
            bc.upsert_extension([], "theme", a, PLUGIN_REPO, "t")  # repo/kind mismatch
        t = make_archive(self.dir, "demo.urtheme", plugin_manifest("1.0.0"))
        with self.assertRaises(bc.CatalogError):
            bc.upsert_extension([], "plugin", t, PLUGIN_REPO, "t")  # wrong extension


class EntryShapeTests(unittest.TestCase):
    def test_plugin_entry_has_enriched_fields(self):
        rel = bc.build_release_entry("plugin", plugin_manifest(), "sha256:" + "a" * 64, "sig", "https://x", "t")
        self.assertEqual(rel["compatibility"]["ui_contract"], 1)
        self.assertEqual(rel["compatibility"]["core_sdk"], "^2.0.0")
        self.assertEqual(rel["events"], ["message.received.v1"])
        self.assertEqual(rel["render_mode"], "esm")
        self.assertEqual(rel["ui"], {"entry": "dist/index.mjs", "stylesheets": ["a.css"]})
        self.assertEqual(rel["routes"], ["/hooks/x", "/other"])
        bh = rel["backend_hooks"]
        self.assertEqual(bh[0]["priority"], 5)
        self.assertEqual(bh[0]["fail_policy"], "fail_closed")
        self.assertTrue(bh[0]["security_critical"])
        self.assertEqual(bh[0]["timeout_ms"], 800)
        # Optional fields are not invented when the manifest omits them.
        self.assertNotIn("fail_policy", bh[1])
        self.assertNotIn("timeout_ms", bh[1])
        self.assertFalse(bh[1]["security_critical"])

    def test_theme_entry(self):
        manifest = {
            "id": "t", "version": "1.0.0", "kind": "theme",
            "compatibility": {"core_sdk": "^2.0.0"},
            "frontend": {"entry": "dist/theme.mjs"},
        }
        rel = bc.build_release_entry("theme", manifest, "sha256:" + "b" * 64, "sig", "u", "t")
        self.assertEqual(rel["ui"], {"entry": "dist/theme.mjs"})
        self.assertNotIn("backend_hooks", rel)
        self.assertNotIn("render_mode", rel)

    def test_theme_v3_records_class(self):
        with tempfile.TemporaryDirectory() as d:
            dd = pathlib.Path(d)
            v3_manifest = {
                "schema_version": 3,
                "id": "demo",
                "name": "Demo Theme",
                "version": "1.0.0",
                "kind": "theme",
                "class": "workspace",
                "compatibility": {"core_sdk": "^2.0.0"},
            }
            a_v3 = make_archive(dd, "demo.urtheme", v3_manifest)
            items = bc.upsert_extension([], "theme", a_v3, THEME_REPO, "2026-12-10T00:00:00Z")
            self.assertEqual(items[0]["class"], "workspace")
            self.assertEqual(items[0]["theme_type"], "skin")

            v2_manifest = {
                "schema_version": 2,
                "id": "legacy",
                "name": "Legacy Theme",
                "version": "1.0.0",
                "kind": "theme",
                "theme_type": "skin",
                "compatibility": {"core_sdk": "^2.0.0"},
            }
            a_v2 = make_archive(dd, "legacy.urtheme", v2_manifest)
            legacy_items = bc.upsert_extension(
                [], "theme", a_v2, "urApps-app/urmail-theme-legacy", "2026-12-10T00:00:00Z"
            )
            self.assertNotIn("class", legacy_items[0])
            self.assertEqual(legacy_items[0]["theme_type"], "skin")


class IdentityBindingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_expected_extension_id_is_bound_to_repo(self):
        self.assertEqual(bc.expected_extension_id(PLUGIN_REPO), "demo")
        self.assertEqual(bc.expected_extension_id(THEME_REPO), "demo")
        self.assertEqual(bc.expected_extension_id("urApps-app/urmail-plugin-ai"), "urmail-ai")
        self.assertEqual(bc.expected_extension_id("urApps-app/urmail-plugin-external-mail"), "external-mail")
        self.assertEqual(bc.expected_extension_id("urApps-app/urmail-plugin-telegram-bot"), "telegram-bot")
        self.assertEqual(bc.expected_extension_id("urApps-app/urmail-plugin-mcp"), "urmail-mcp")
        self.assertEqual(bc.expected_extension_id("urApps-app/urmail-theme-frost"), "frost")

    def test_repo_cannot_claim_another_repos_registered_id(self):
        # The legacy id urmail-ai belongs to urmail-plugin-ai; a repo whose
        # suffix collides with it must not become a second valid publisher.
        with self.assertRaises(bc.CatalogError):
            bc.expected_extension_id("urApps-app/urmail-plugin-urmail-ai")
        with self.assertRaises(bc.CatalogError):
            bc.expected_extension_id("urApps-app/urmail-plugin-urmail-mcp")

    def test_manifest_id_must_match_source_repo(self):
        a = make_archive(self.dir, "demo.urplug", plugin_manifest(id="victim"))
        for repo in (PLUGIN_REPO, "urApps-app/urmail-plugin-attacker"):
            with self.assertRaises(bc.CatalogError, msg=repo) as cm:
                bc.upsert_extension([], "plugin", a, repo, "t")
            self.assertIn("not bound", str(cm.exception))
        self.assertEqual(list(self.dir.glob("index.json*")), [])

    def test_legacy_id_only_publishes_from_its_registered_repo(self):
        ai = make_archive(self.dir, "urmail-ai.urplug", plugin_manifest(id="urmail-ai"))
        with self.assertRaises(bc.CatalogError):
            bc.upsert_extension(
                [], "plugin", ai, "urApps-app/urmail-plugin-external-mail", "t"
            )
        items = bc.upsert_extension([], "plugin", ai, "urApps-app/urmail-plugin-ai", "t")
        self.assertEqual(items[0]["id"], "urmail-ai")
        self.assertEqual(items[0]["source_repo"], "urApps-app/urmail-plugin-ai")

    def test_cross_repo_hijack_of_existing_entry_is_rejected(self):
        victim = make_archive(self.dir, "demo.urplug", plugin_manifest("1.0.0"))
        items = bc.upsert_extension([], "plugin", victim, PLUGIN_REPO, "t0")
        attack = make_archive(self.dir, "demo.urplug", plugin_manifest("9.9.9"), extra=b"evil")
        with self.assertRaises(bc.CatalogError):
            bc.upsert_extension(items, "plugin", attack, "urApps-app/urmail-plugin-attacker", "t1")
        self.assertEqual([r["version"] for r in items[0]["releases"]], ["1.0.0"])
        self.assertEqual(items[0]["source_repo"], PLUGIN_REPO)

    def test_recorded_source_repo_mismatch_is_rejected(self):
        a = make_archive(self.dir, "demo.urplug", plugin_manifest("1.0.0"))
        items = bc.upsert_extension([], "plugin", a, PLUGIN_REPO, "t0")
        tampered = [dict(items[0], source_repo="urApps-app/urmail-plugin-other")]
        a2 = make_archive(self.dir, "demo.urplug", plugin_manifest("1.1.0"), extra=b"x")
        with self.assertRaises(bc.CatalogError) as cm:
            bc.upsert_extension(tampered, "plugin", a2, PLUGIN_REPO, "t1")
        self.assertIn("owned by repository", str(cm.exception))

    def test_legacy_entry_without_source_repo_is_migrated(self):
        legacy = [
            {
                "id": "demo",
                "name": "Demo",
                "kind": "plugin",
                "publisher": "urmail-official",
                "description": "",
                "releases": [],
            }
        ]
        a = make_archive(self.dir, "demo.urplug", plugin_manifest("1.0.0"))
        items = bc.upsert_extension(legacy, "plugin", a, PLUGIN_REPO, "t0")
        self.assertEqual(items[0]["source_repo"], PLUGIN_REPO)
        self.assertEqual(items[0]["publisher"], "urmail-official")

    def test_publisher_is_validated_for_new_entries(self):
        bad = make_archive(self.dir, "demo.urplug", plugin_manifest(publisher="some-other-publisher"))
        with self.assertRaises(bc.CatalogError):
            bc.upsert_extension([], "plugin", bad, PLUGIN_REPO, "t0")
        ok = make_archive(self.dir, "demo.urplug", plugin_manifest("1.0.0"), extra=b"ok")
        items = bc.upsert_extension([], "plugin", ok, PLUGIN_REPO, "t0")
        self.assertEqual(items[0]["publisher"], "urmail-official")

    def test_existing_publisher_is_preserved(self):
        a = make_archive(self.dir, "demo.urplug", plugin_manifest("1.0.0"))
        items = bc.upsert_extension([], "plugin", a, PLUGIN_REPO, "t0")
        items[0]["publisher"] = "legacy-official-publisher"
        a2 = make_archive(self.dir, "demo.urplug", plugin_manifest("1.1.0"), extra=b"x")
        items2 = bc.upsert_extension(items, "plugin", a2, PLUGIN_REPO, "t1")
        self.assertEqual(items2[0]["publisher"], "legacy-official-publisher")
        self.assertEqual(items2[0]["source_repo"], PLUGIN_REPO)


class WorkflowHardeningTests(unittest.TestCase):
    def test_update_workflow_pins_urmailctl_and_guards_main(self):
        root = pathlib.Path(__file__).resolve().parent.parent
        wf = (root / ".github/workflows/update-catalog.yml").read_text(encoding="utf-8")
        m = re.search(r"(?m)^\s*URMAILCTL_REF:\s*(\S+)\s*$", wf)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "d2f0f4c2b6ba8e12cb5e36f021fed8dcc85c8d27")  # v2.14.1
        self.assertNotRegex(m.group(1), r"^v")
        self.assertIn("if: github.ref == 'refs/heads/main'", wf)
        self.assertRegex(wf, r"(?m)^\s*unset URMAIL_OFFICIAL_SIGNING_KEY\s*$")


class SequenceTests(unittest.TestCase):
    def test_sequence_monotonic_from_legacy(self):
        legacy = {"schema_version": 1, "generated_at": "x", "publisher": "p", "plugins": [], "themes": []}
        i1 = bc.build_index(legacy, [], [], NOW)
        self.assertEqual(i1["sequence"], 1)
        i2 = bc.build_index(i1, [], [], NOW + datetime.timedelta(hours=1))
        self.assertEqual(i2["sequence"], 2)
        i3 = bc.build_index(None, [], [], NOW)
        self.assertEqual(i3["sequence"], 1)

    def test_expiry_default_180_days(self):
        idx = bc.build_index(None, [], [], NOW)
        self.assertEqual(idx["generated_at"], "2026-12-10T12:00:00Z")
        self.assertEqual(idx["expires_at"], "2027-06-08T12:00:00Z")
        short = bc.build_index(None, [], [], NOW, ttl_days=30)
        self.assertEqual(short["expires_at"], "2027-01-09T12:00:00Z")
        with self.assertRaises(bc.CatalogError):
            bc.build_index(None, [], [], NOW, ttl_days=0)

    def test_invalid_existing_sequence(self):
        for bad in (-1, "3", True, 1.5):
            with self.assertRaises(bc.CatalogError, msg=repr(bad)):
                bc.build_index({"sequence": bad}, [], [], NOW)

    def test_validate_index(self):
        good = bc.build_index(None, [], [], NOW)
        bc.validate_index(good)
        bad = dict(good, sequence=0)
        with self.assertRaises(bc.CatalogError):
            bc.validate_index(bad)
        bad = dict(good, expires_at=good["generated_at"])
        with self.assertRaises(bc.CatalogError):
            bc.validate_index(bad)
        bad = dict(good, plugins=[{"id": "x", "releases": [{"version": "1.0.0"}]}])
        with self.assertRaises(bc.CatalogError):
            bc.validate_index(bad)

    def test_cli_end_to_end_unsigned_sequence_increments(self):
        with tempfile.TemporaryDirectory() as d:
            dd = pathlib.Path(d)
            out = dd / "out"
            out.mkdir()
            legacy = {"schema_version": 1, "generated_at": "2026-01-01T00:00:00Z", "publisher": "urmail-official", "plugins": [], "themes": []}
            (out / "index.json").write_text(json.dumps(legacy))
            a1 = make_archive(dd, "demo.urplug", plugin_manifest("1.0.0"))
            self.assertEqual(
                bc.main(["--out-dir", str(out), "--upsert-archive", str(a1), "--repo", PLUGIN_REPO, "--tag", "v1.0.0"]), 0
            )
            idx = json.loads((out / "index.json").read_text())
            self.assertEqual(idx["sequence"], 1)
            self.assertIn("expires_at", idx)
            self.assertEqual(list(idx)[:4], ["schema_version", "sequence", "generated_at", "expires_at"])
            # Idempotent re-run: no change, sequence stays.
            self.assertEqual(
                bc.main(["--out-dir", str(out), "--upsert-archive", str(a1), "--repo", PLUGIN_REPO, "--tag", "v1.0.0"]), 0
            )
            self.assertEqual(json.loads((out / "index.json").read_text())["sequence"], 1)
            # New version bumps sequence.
            a2 = make_archive(dd, "demo.urplug", plugin_manifest("1.1.0"), extra=b"2")
            self.assertEqual(
                bc.main(["--out-dir", str(out), "--upsert-archive", str(a2), "--repo", PLUGIN_REPO, "--tag", "v1.1.0"]), 0
            )
            self.assertEqual(json.loads((out / "index.json").read_text())["sequence"], 2)
            # Same version, different digest: failure, file untouched.
            before = (out / "index.json").read_text()
            a3 = make_archive(dd, "demo.urplug", plugin_manifest("1.1.0"), extra=b"tampered")
            self.assertEqual(
                bc.main(["--out-dir", str(out), "--upsert-archive", str(a3), "--repo", PLUGIN_REPO, "--tag", "v1.1.0"]), 1
            )
            self.assertEqual((out / "index.json").read_text(), before)
            # Refresh bumps sequence without touching releases.
            self.assertEqual(bc.main(["--out-dir", str(out), "--refresh"]), 0)
            refreshed = json.loads((out / "index.json").read_text())
            self.assertEqual(refreshed["sequence"], 3)
            self.assertEqual(refreshed["plugins"], json.loads(before)["plugins"])

    def test_refresh_requires_existing_index(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(bc.main(["--out-dir", d, "--refresh"]), 1)


if __name__ == "__main__":
    unittest.main()
