"""Projection, immutable history, signature and publication regression tests."""
import base64
import copy
import datetime
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from test_build_catalog import bc, plugin_manifest

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime.datetime(2026, 12, 18, 11, tzinfo=datetime.timezone.utc)
STAMP = bc.format_time(NOW)
QUARANTINED = {
    ("telegram-bot", "2.2.3"), ("telegram-bot", "2.3.1"),
    ("external-mail", "1.2.3"), ("external-mail", "1.3.1"),
    ("urmail-ai", "1.1.3"), ("urmail-ai", "1.2.1"),
}


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        self.legacy = bc.read_json(ROOT / "index.json")
        current = ROOT / "v2/index.json"
        self.current = bc.read_json(current) if current.exists() else None
        self.apps = bc.read_sources(ROOT, self.legacy, self.current)

    def pair(self):
        return bc.project(self.legacy, self.apps, NOW, 180)

    def test_one_sequence_two_projections(self):
        old, new = self.pair()
        self.assertEqual(new["schema_version"], 2)
        self.assertNotIn("themes", new)
        self.assertEqual(new["sequence"], self.legacy["sequence"] + 1)
        self.assertEqual(old["sequence"], new["sequence"])
        self.assertEqual(old["expires_at"], new["expires_at"])
        self.assertEqual(len(old["themes"][0]["releases"]), 13)
        self.assertEqual({a["id"] for a in new["plugins"]}, set(bc.REGISTERED_EXTENSION_IDS.values()))
        self.assertEqual(bc.read_sources(ROOT, old, new), self.apps)
        if self.current is None:
            self.assertEqual(sum(len(a["releases"]) for a in old["plugins"]), 82)
            self.assertEqual(sum(len(a["releases"]) for a in new["plugins"]), 88)

    def test_quarantine_reserves_all_original_hashes_without_download(self):
        old, new = self.pair()
        public = {(a["id"], r["version"]): r["digest"] for a in old["plugins"] for r in a["releases"]}
        retired = bc.release_digests(old)
        seen = set()
        for app in new["plugins"]:
            for r in app["releases"]:
                identity = (app["id"], r["version"])
                if identity in QUARANTINED:
                    seen.add(identity)
                    self.assertIn(r["status"], ("quarantined", "revoked"))
                    self.assertNotEqual(r["digest"], r["observed_digest"])
                if r["status"] == "available":
                    self.assertEqual(public[identity], r["digest"])
                else:
                    self.assertNotIn(identity, public)
                    self.assertNotIn("download_url", r)
                    self.assertEqual(retired["plugins", *identity], r["digest"])
        self.assertEqual(seen, QUARANTINED)

    def test_restore_retains_frozen_history_and_does_not_reopen_quarantine(self):
        old, _ = self.pair()
        target = copy.deepcopy(old)
        target["themes"] = []
        target["plugins"][0]["releases"].pop(0)
        target["plugins"][0]["releases"].append(copy.deepcopy(next(
            r for r in self.apps[0]["releases"] if r["status"] == "quarantined")))
        bc.restore(self.apps, old, target, STAMP)
        compat, modern = bc.project(old, self.apps, NOW, 180)
        self.assertEqual(compat["themes"], old["themes"])
        self.assertEqual(modern["sequence"], old["sequence"] + 1)
        self.assertTrue(any(r.get("status_reason") == "catalog_restore" for r in modern["plugins"][0]["releases"]))
        self.assertFalse(any((a["id"], r["version"]) in QUARANTINED
                             for a in compat["plugins"] for r in a["releases"]))

    def test_older_release_cannot_change_profile(self):
        old = self.apps[0]
        repo = old["source_repo"]
        fake = plugin_manifest("0.0.1", id=old["id"], name="Wrong name")
        with patch.object(bc, "inspect_archive", return_value=(fake, "sha256:"+"a"*64, "signature")):
            merged = bc.upsert_extension([old], "plugin", Path("demo.urplug"), repo, STAMP)
        self.assertEqual(merged[0]["name"], old["name"])

    def test_omitted_publisher_and_kind_rejected(self):
        for key in ("publisher", "kind"):
            fake = plugin_manifest()
            del fake[key]
            with patch.object(bc, "inspect_archive", return_value=(fake, "sha256:"+"a"*64, "signature")):
                with self.assertRaises(bc.CatalogError):
                    bc.upsert_extension([], "plugin", Path("demo.urplug"), "urApps-app/urmail-plugin-demo", STAMP)

    def test_new_version_requires_bilingual_steps_and_explicit_policy(self):
        for field in ("summary", "upgrade_steps"):
            for locale in bc.LOCALES:
                r = copy.deepcopy(next(r for r in self.apps[0]["releases"] if "release_notes" in r))
                r["release_notes"][locale][field] = " "
                with self.assertRaises(bc.CatalogError):
                    bc.check_notes(r)
        with self.assertRaises(bc.CatalogError):
            bc.check_notes({"requires_manual_action": 0})

    def test_changed_archive_declarations_and_reactivation_rejected(self):
        old, new = self.pair()
        app = new["plugins"][0]
        r = next(r for r in app["releases"] if r["status"] == "available")
        r["scopes"] = ["fabricated"]
        with self.assertRaises(bc.CatalogError):
            bc.read_sources(ROOT, old, new)
        old, new = self.pair()
        next(r for r in new["plugins"][0]["releases"] if r["status"] == "available")["status"] = "revoked"
        with self.assertRaises(bc.CatalogError):
            bc.read_sources(ROOT, old, new)

    def test_registered_notes_are_version_bound_and_signature_checked_on_retry(self):
        app = self.apps[0]
        version = "8888.1.0"
        info = {"version": version, "release_notes": app["releases"][0]["release_notes"],
                "requires_manual_action": False}
        candidate = {"manifest": plugin_manifest(version, id=app["id"], icon="assets/icon.svg"),
                     "digest": "sha256:"+"a"*64, "signature": "signed",
                     "permission_snapshot": {"routes": ["sandbox /api"]},
                     "i18n": app["i18n"]}
        with tempfile.TemporaryDirectory() as tmp:
            notes = Path(tmp)/"notes.json"
            notes.write_text(json.dumps(info))
            args = SimpleNamespace(repo=app["source_repo"], tag="v"+version, kind="plugin",
                                   upsert_archive=app["id"]+".urplug", digest=candidate["digest"],
                                   verifier="verify-package", notes=str(notes), published_at=STAMP)
            with patch.object(subprocess, "check_output", return_value=json.dumps(candidate)) as verify:
                changes = bc.register(self.apps, args, STAMP)
                self.assertEqual(len(changes), 2)
                self.assertEqual(app["releases"][0]["permission_snapshot"], candidate["permission_snapshot"])
                self.assertEqual(bc.register(self.apps, args, "later"), {})
                self.assertEqual(verify.call_count, 2)
                args.digest = "sha256:"+"b"*64
                with self.assertRaises(bc.CatalogError):
                    bc.register(self.apps, args, STAMP)
                notes.write_text(json.dumps({**info, "version": "other"}))
                with self.assertRaises(bc.CatalogError):
                    bc.register(self.apps, args, STAMP)

    @unittest.skipUnless(os.environ.get("URMAILCTL"), "set URMAILCTL for the offline signing round trip")
    def test_dual_sign_refresh_mismatch_and_expired_renewal(self):
        ctl = os.environ["URMAILCTL"]
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name in ("apps", "legacy"):
                shutil.copytree(ROOT / name, root / name)
            # Disposable RFC 8410 test key. No deployment secrets or network.
            seed = os.urandom(32)
            private = bytes.fromhex("302e020100300506032b657004220420") + seed
            pub = subprocess.check_output(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                                          input=private)[-32:]
            args = SimpleNamespace(key=str(root / "test.seed"), pubkey=base64.b64encode(pub).decode(), urmailctl=ctl)
            Path(args.key).write_bytes(seed)
            old, new = self.pair()
            for obj in (old, new):
                obj.update(generated_at="2000-01-01T00:00:00Z", expires_at="2000-01-02T00:00:00Z")
            bc.write_pair(args, root, {}, (old, new))
            opts = ["--out-dir", d, "--key", args.key, "--pubkey", args.pubkey, "--urmailctl", ctl, "--refresh"]
            self.assertEqual(bc.main(opts), 0)
            renewed, current = bc.load_previous(root, ctl, args.pubkey)
            self.assertEqual(renewed["sequence"], new["sequence"] + 1)
            self.assertEqual(renewed["sequence"], current["sequence"])
            before = (root / "index.json").read_bytes()
            (root / "v2/index.json.sig").write_bytes((root / "index.json.sig").read_bytes())
            self.assertEqual(bc.main(opts), 1)
            self.assertEqual(before, (root / "index.json").read_bytes())


if __name__ == "__main__":
    unittest.main()
