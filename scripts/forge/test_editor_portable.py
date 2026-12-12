"""Synthetic Lite XL distribution and opaque editor archive; no executable is run."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

api = runpy.run_path(str(Path(__file__).with_name("verify_editor_portable.py")))
archive = api["archive"]


class PortableTests(unittest.TestCase):
    def setUp(self):
        scratch = archive["LOCAL"] / "tmp"
        scratch.mkdir(exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.scratch = self.root / "working"
        self.scratch.mkdir()
        self.old = self.root / "original"
        self.rows = []
        for name in [*api["RUNTIME_FILES"], "runtime/lite-xl/user/session.lua",
                     "runtime/lite-xl/data/plugins/extra.lua", "bridge/ignored.py"]:
            file = self.old / name
            file.parent.mkdir(exist_ok=True, parents=True)
            data = ("inert " + name).encode()
            file.write_bytes(data)
            self.rows.append({"path": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})
        self.source = self.root / "library"
        for group in archive["SCOPES"]:
            (self.source / group).mkdir(parents=True)
        (self.source / "projects" / "草稿.md").write_bytes(b"draft\r\n")
        self.store = self.root / "archive"
        self.identity = archive["preserve"](self.source, self.store)["snapshot"]
        self.source.rename(self.root / "offline")

    def manifest(self):
        file = self.old / "config/release-manifest.json"
        file.parent.mkdir(exist_ok=True)
        data = json.dumps({"schema_version": 2, "files": self.rows, "file_count": len(self.rows)}).encode()
        file.write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def run_check(self, digest, probe=None):
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected child")):
            return api["rehearse"](self.old, digest, self.store, self.identity, self.scratch, probe)

    def publish(self, probe):
        with patch.dict(archive, LOCAL=self.root), patch("subprocess.Popen", side_effect=AssertionError):
            return api["rehearse"](self.old, self.manifest(), self.store, self.identity,
                                   self.root / "tmp", probe, publish=True)

    @unittest.skipUnless(os.name == "nt", "requires Windows no-replace rename")
    def test_publish_once_and_never_replace_even_an_empty_destination(self):
        (self.root / "tmp").mkdir()
        target = self.root / "editor"

        def racing_probe(editor, documents, plan):
            target.mkdir()
            return {}

        with self.assertRaises(FileExistsError):
            self.publish(racing_probe)
        self.assertEqual(list(target.iterdir()), [])
        target.rmdir()
        result = self.publish(lambda *_: {})
        self.assertTrue(result["deployed"])
        self.assertFalse(result["retirement_authorized"])
        self.assertEqual(list((self.root / "tmp").iterdir()), [])
        self.assertTrue((target / "portable" / api["EDITOR"] / "user" / "init.lua").is_file())
        doc = target / "documents" / "projects" / "草稿.md"
        self.assertEqual(doc.read_bytes(), b"draft\r\n")
        doc.write_bytes(b"user edit")
        with self.assertRaisesRegex(ValueError, "new editor destination"):
            self.publish(lambda *_: self.fail("probe should not run"))
        self.assertEqual(doc.read_bytes(), b"user edit")

    @unittest.skipUnless(os.name == "nt", "requires Windows no-replace rename")
    def test_do_not_publish_implicit_project_code_or_unverified_extras(self):
        (self.root / "tmp").mkdir()

        def extra(editor, documents, plan):
            (documents.parent / "extra").touch()
            return {}

        with self.assertRaisesRegex(ValueError, "unexpected editor bundle entry"):
            self.publish(extra)
        library = self.root / "offline"
        (library / "projects" / ".LITE_PROJECT.lua").write_bytes(b"opaque")
        self.identity = archive["preserve"](library, self.store)["snapshot"]
        with self.assertRaisesRegex(ValueError, "project startup code"):
            self.publish(lambda *_: {})
        self.assertFalse((self.root / "editor").exists())
        self.assertEqual(list((self.root / "tmp").iterdir()), [])

    def test_libraries_stay_separate_and_restore_without_the_source(self):
        def probe(editor, documents, plan):
            self.assertEqual((documents / "projects" / "草稿.md").read_bytes(), b"draft\r\n")
            self.assertTrue((editor / "user/plugins/forge_editor.lua").is_file())
            self.assertFalse((editor / "user/session.lua").exists())
            self.assertFalse((editor / "data/plugins/extra.lua").exists())
            self.assertFalse((editor / "user/projects").exists())
            self.assertFalse((editor.parent.parent / "bridge").exists())
            return {"simulated": True}

        digest = self.manifest()
        before = set(self.root.iterdir())
        result = self.run_check(digest, probe)
        self.assertEqual(result["runtime_files"], len(api["RUNTIME_FILES"]))
        self.assertEqual(result["library"]["file_count"], 1)
        self.assertTrue(result["temporary_tree_released"])
        self.assertFalse(list(self.scratch.iterdir()))
        self.assertFalse(result["retirement_authorized"])
        self.assertEqual(set(self.root.iterdir()), before)
        self.assertFalse(self.source.exists())

    def test_manifest_and_source_must_match_the_selected_set(self):
        digest = self.manifest()
        with self.assertRaises(ValueError):
            self.run_check("0"*64)
        item = self.old / self.rows[0]["path"]
        item.write_bytes(b"X"*self.rows[0]["size"])
        with self.assertRaises(ValueError):
            self.run_check(digest)
        item.write_bytes(("inert " + self.rows[0]["path"]).encode())
        self.rows.append(self.rows[0])
        with self.assertRaises(ValueError):
            self.run_check(self.manifest())
        self.rows.pop()
        self.rows.pop(0)
        with self.assertRaises(ValueError):
            self.run_check(self.manifest())

    def test_extra_file_or_damaged_library_blocks_acceptance_and_releases_scratch(self):
        digest = self.manifest()
        before = set(self.root.iterdir())

        def extra(editor, documents, plan):
            (editor / "user/session.lua").write_bytes(b"no")
            return {}

        def mutate(editor, documents, plan):
            (documents / "projects" / "草稿.md").write_bytes(b"other\r\n")
            return {}

        for probe in (extra, mutate):
            with self.assertRaises(ValueError):
                self.run_check(digest, probe)
            self.assertFalse(list(self.scratch.iterdir()))
            self.assertEqual(set(self.root.iterdir()), before)
        obj = next((self.store / "objects").iterdir())
        obj.write_bytes(b"other\r\n")
        with self.assertRaises(ValueError):
            self.run_check(digest)
        self.assertFalse(list(self.scratch.iterdir()))
        self.assertEqual(set(self.root.iterdir()), before)


if __name__ == "__main__":
    unittest.main()
