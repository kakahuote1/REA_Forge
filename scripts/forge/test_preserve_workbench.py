"""Standalone, synthetic editor state only. Does not launch a client."""
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

api = runpy.run_path(str(Path(__file__).with_name("preserve-workbench.py")))
preserve = api["preserve"]


class PreservationTests(unittest.TestCase):
    def setUp(self):
        folder = api["LOCAL"] / "tmp"
        folder.mkdir(exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=folder)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.out = self.root / "saved"
        self.src = self.root / "workbench" / "scripts"
        for name in sorted(api["SCOPES"]):
            (self.src / name).mkdir(parents=True)
        self.doc = self.src / "projects" / "草稿.md"
        self.doc.write_bytes(b"first")
        self.hash = hashlib.sha256(b"first").hexdigest()
        self.cas = self.src / ".cas" / "sha256" / self.hash
        self.cas.parent.mkdir()
        self.cas.write_bytes(b"first")
        (self.src / ".history" / "one.json").write_text(json.dumps({"cas_sha256": self.hash}))

    def run_copy(self):
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected process")):
            return preserve(self.src, self.out)

    def test_repeat_and_history_only_change(self):
        self.assertFalse(self.out.exists())
        a = self.run_copy()
        self.assertEqual(a["file_count"], 3)
        self.assertEqual(a["new_objects"], 2)
        self.assertEqual(self.run_copy()["new_objects"], 0)
        self.doc.write_bytes(b"other")
        b = self.run_copy()
        self.assertNotEqual(a["snapshot"], b["snapshot"])
        self.assertEqual(b["new_objects"], 1)
        self.assertEqual((self.out / "objects" / self.hash).read_bytes(), b"first")
        self.assertEqual(self.doc.read_bytes(), b"other")
        self.assertEqual(len(list((self.out / "manifests").glob("*.json"))), 2)

    def test_no_overwrite_on_corrupt_existing_object(self):
        self.run_copy()
        obj = self.out / "objects" / self.hash
        obj.write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            self.run_copy()
        self.assertEqual(obj.read_bytes(), b"tampered")

    def test_draft_and_legacy_history_require_their_own_content(self):
        (self.src / ".history" / "two.json").write_text("{}")
        with self.assertRaises(ValueError):
            self.run_copy()
        (self.src / ".history" / "two.content").write_bytes(b"original")
        (self.src / ".journal" / "draft.json").write_text(json.dumps({"journal_sha256": self.hash}))
        (self.src / ".journal" / "draft.content").write_bytes(b"later")
        with self.assertRaises(ValueError):
            self.run_copy()
        (self.src / ".journal" / "draft.content").write_bytes(b"first")
        self.assertEqual(self.run_copy()["drafts"], 1)

    def test_missing_cas_or_unrelated_paths(self):
        self.cas.unlink()
        with self.assertRaises(ValueError):
            self.run_copy()
        self.cas.write_bytes(b"first")
        for name in ("node_modules", ".runs", ".imports"):
            (self.src / name).mkdir()
            (self.src / name / "ignore.json").write_bytes(b"ignored")
        result = self.run_copy()
        self.assertEqual(result["file_count"], 3)
        self.assertFalse(result["retirement_authorized"])

    def test_reject_hardlink_overlap_and_budget(self):
        with self.assertRaises(ValueError):
            preserve(self.src, self.src / "backup")
        with patch.dict(preserve.__globals__, MAX_BYTES=3):
            with self.assertRaises(ValueError):
                self.run_copy()
        self.doc.with_name("other.md").hardlink_to(self.doc)
        with self.assertRaises(ValueError):
            self.run_copy()

    def test_reject_unstable_source_before_publishing(self):
        original = api["catalog"]
        def mutate(root):
            result = original(root)
            if not self.out.exists():
                self.doc.write_bytes(b"changed")
            return result
        with patch.dict(preserve.__globals__, catalog=mutate):
            with self.assertRaises(ValueError):
                self.run_copy()
        self.assertFalse(list((self.out / "manifests").glob("*.json")))


if __name__ == "__main__":
    unittest.main()
