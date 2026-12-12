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
        self.doc_history = self.src / ".history" / "projects" / "草稿.md"
        self.doc_history.mkdir(parents=True)
        self.base = {"relative_path": "projects/草稿.md", "history_id": "one",
                     "sha256": self.hash, "size": 5, "cas_sha256": self.hash}
        (self.doc_history / "one.json").write_text(json.dumps(self.base))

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
        legacy = {"relative_path": "projects/草稿.md", "history_id": "two", "size": 8,
                  "sha256": hashlib.sha256(b"original").hexdigest()}
        (self.doc_history / "two.json").write_text(json.dumps(legacy))
        with self.assertRaises(ValueError):
            self.run_copy()
        (self.doc_history / "two.content").write_bytes(b"original")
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

    def test_record_opt_in_keeps_old_snapshot_and_skips_imports_and_dependencies(self):
        for name in (".imports", ".runs", "node_modules"):
            (self.src / name).mkdir()
            (self.src / name / "sample.json").write_bytes(b"{}")
        (self.src / "tsconfig.json").write_bytes(b'{"include":[]}')
        first = self.run_copy()
        extra = preserve(self.src, self.out, include_records=True)
        self.assertEqual(extra["file_count"], first["file_count"] + 2)
        self.assertEqual(extra["new_objects"], 2)
        manifest = api["verified_plan"](self.out, extra["snapshot"])
        self.assertEqual(manifest["omitted"], [".imports", "node_modules"])
        self.assertIn(".runs/sample.json", manifest["files"])
        self.assertIn("tsconfig.json", manifest["files"])
        self.src.rename(self.root / "offline")
        for expected in (first, extra):
            proof = api["rehearse"](self.out, expected["snapshot"], self.root)
            self.assertEqual(proof["file_count"], expected["file_count"])

    def test_record_opt_in_refuses_unexpected_layout(self):
        runs = self.src / ".runs"
        runs.mkdir()
        (runs / "script.js").write_bytes(b"not an editor record")
        with self.assertRaises(ValueError):
            preserve(self.src, self.out, include_records=True)
        (runs / "script.js").rename(self.root / "outside")
        (runs / "nested.json").mkdir()
        with self.assertRaises(ValueError):
            preserve(self.src, self.out, include_records=True)
        self.assertFalse(self.out.exists())

    def test_reject_hardlink_overlap_and_budget(self):
        with self.assertRaises(ValueError):
            preserve(self.src, self.src / "backup")
        with patch.dict(preserve.__globals__, MAX_BYTES=3):
            with self.assertRaises(ValueError):
                self.run_copy()
        self.doc.with_name("other.md").hardlink_to(self.doc)
        with self.assertRaises(ValueError):
            self.run_copy()

    def test_rehearsal_does_not_need_source_or_persist_a_second_copy(self):
        (self.src / ".journal" / "draft.json").write_text(json.dumps({"journal_sha256": self.hash}))
        (self.src / ".journal" / "draft.content").write_bytes(b"first")
        (self.src / "projects" / "empty").mkdir()
        initial = self.run_copy()
        self.src.rename(self.root / "offline")
        before = set(self.root.iterdir())
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected process")):
            proof = api["rehearse"](self.out, initial["snapshot"], self.root)
        self.assertEqual(set(self.root.iterdir()), before)
        for field in ("snapshot", "file_count", "logical_bytes", "history", "drafts", "unique_objects"):
            self.assertEqual(initial[field], proof[field])
        self.assertTrue(proof["temporary_tree_released"])
        self.assertFalse(proof["retirement_authorized"])

    def test_tampering_is_detected_without_repair_or_partial_output(self):
        identity = self.run_copy()["snapshot"]
        path = self.out / "objects" / self.hash
        path.write_bytes(b"later")
        before = set(self.root.iterdir())
        with self.assertRaises(ValueError):
            api["rehearse"](self.out, identity, self.root)
        self.assertEqual(path.read_bytes(), b"later")
        path.write_bytes(b"first")
        manifest = self.out / "manifests" / (identity + ".json")
        manifest.write_bytes(manifest.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            api["rehearse"](self.out, identity, self.root)
        self.assertEqual(set(self.root.iterdir()), before)

    def test_invalid_manifest_cannot_escape_or_merge_paths(self):
        identity = self.run_copy()["snapshot"]
        directory = self.out / "manifests"
        original = json.loads((directory / (identity + ".json")).read_bytes())
        for bad in ["../outside", "projects/../x", "projects/C:other", "/root", "projects/a\\b",
                    "projects//doc", "projects/CON.txt", "projects/trailing.", ".git/config",
                    "projects/草稿.MD", "projects/node_modules/a.js", "projects/./abc", "templates"]:
            with self.subTest(bad=bad):
                obj = {**original, "files": {**original["files"], bad: original["files"]["projects/草稿.md"]}}
                obj["logical_bytes"] += 5
                data = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
                digest = hashlib.sha256(data).hexdigest()
                (directory / (digest + ".json")).write_bytes(data)
                with self.assertRaises(ValueError):
                    api["rehearse"](self.out, digest, self.root)
        for bad in ("../other", "a" * 63, "X" * 64):
            with self.assertRaises(ValueError):
                api["rehearse"](self.out, bad, self.root)
        self.assertFalse((self.root / "outside").exists())

    def test_compare_is_read_only_and_detects_same_size_changes(self):
        snapshot = self.run_copy()["snapshot"]
        original_names = set(self.out.rglob("*"))
        def compare():
            with patch.dict(preserve.__globals__, retain=lambda *args: self.fail("wrote a file")):
                return api["compare"](self.src, self.out, snapshot)
        exact = compare()
        self.assertTrue(exact["matches_selected"])
        self.assertFalse(exact["retirement_authorized"])
        self.doc.write_bytes(b"later")
        (self.src / "common" / "new.md").write_bytes(b"first")
        (self.doc_history / "one.json").unlink()
        (self.src / "projects" / "new").mkdir()
        (self.src / ".imports").mkdir()
        change = compare()
        self.assertFalse(change["matches_selected"])
        for key in ("files_changed", "files_missing", "files_added", "directories_added", "omissions_added"):
            self.assertEqual(change[key], 1, key)
        self.assertNotIn("new.md", json.dumps(change))
        self.assertEqual(set(self.out.rglob("*")), original_names)

    def test_compare_scope_and_unstable_source(self):
        settings = self.src / "tsconfig.json"
        settings.write_bytes(b"{}")
        a = self.run_copy()["snapshot"]
        b = preserve(self.src, self.out, include_records=True)["snapshot"]
        settings.write_bytes(b"{ }")
        self.assertTrue(api["compare"](self.src, self.out, a)["matches_selected"])
        self.assertFalse(api["compare"](self.src, self.out, b, include_records=True)["matches_selected"])
        original = api["catalog"]
        def mutate(root, **options):
            snapshot = original(root, **options)
            self.doc.write_bytes(b"later")
            return snapshot
        with patch.dict(preserve.__globals__, catalog=mutate), self.assertRaisesRegex(ValueError, "changed"):
            api["compare"](self.src, self.out, a)

    def test_compare_does_not_report_an_intact_source_against_broken_archive(self):
        snapshot = self.run_copy()["snapshot"]
        (self.out / "objects" / self.hash).write_bytes(b"later")
        with self.assertRaisesRegex(ValueError, "object content"):
            api["compare"](self.src, self.out, snapshot)

    def test_publish_rejects_unrecoverable_metadata_without_replacing_previous_manifest(self):
        good = self.run_copy()["snapshot"]
        manifest = self.out / "manifests" / (good + ".json")
        previous = manifest.read_bytes()
        objects = set((self.out / "objects").iterdir())
        record = self.doc_history / "one.json"
        original = json.dumps(self.base)
        for bad in [original.replace('"size": 5', '"size": 4'),
                    original.replace('"one"', '"two"'),
                    original[:-1] + ', "size": 5}', "{}", "[]"]:
            record.write_text(bad)
            with self.assertRaises(ValueError):
                self.run_copy()
        record.write_text(original)
        (self.doc_history / "one.content").write_bytes(b"other")
        with self.assertRaises(ValueError):
            self.run_copy()
        self.assertEqual(list(manifest.parent.iterdir()), [manifest])
        self.assertEqual(manifest.read_bytes(), previous)
        self.assertEqual(set((self.out / "objects").iterdir()), objects)
        self.assertEqual(api["inspect_history"](self.out, good)["history"], 1)

    def test_earlier_bad_history_is_rejected_by_lookup_compare_and_rehearsal(self):
        identity = self.run_copy()["snapshot"]
        directory = self.out / "manifests"
        plan = json.loads((directory / (identity + ".json")).read_bytes())
        changed = json.dumps({**self.base, "size": 6}).encode()
        digest = hashlib.sha256(changed).hexdigest()
        (self.out / "objects" / digest).write_bytes(changed)
        plan["files"][".history/projects/草稿.md/one.json"] = {"sha256": digest, "bytes": len(changed)}
        manifest = json.dumps(plan).encode()
        broken = hashlib.sha256(manifest).hexdigest()
        (directory / (broken + ".json")).write_bytes(manifest)
        for operation, args in [("rehearse", (self.out, broken, self.root)),
                                ("compare", (self.src, self.out, broken)),
                                ("inspect_history", (self.out, broken))]:
            with self.subTest(operation=operation), self.assertRaisesRegex(ValueError, "content or size"):
                api[operation](*args)
        self.assertEqual((directory / (broken + ".json")).read_bytes(), manifest)

    def test_history_matches_exact_document_without_reopening_source(self):
        doc = "projects/草稿.md"
        folder = self.doc_history
        (folder / "one.json").unlink()
        base = {"relative_path": doc, "sha256": self.hash, "size": 5}
        (folder / "v1.json").write_text(json.dumps({**base, "history_id": "v1"}))
        (folder / "v1.content").write_bytes(b"first")
        record = {**base, "history_id": "v2", "cas_sha256": self.hash}
        (folder / "v2.json").write_text(json.dumps(record))
        identity = self.run_copy()["snapshot"]
        inspect = api["inspect_history"]
        check = inspect(self.out, identity)
        self.assertEqual((check["history"], check["sidecar_only"], check["distinct_contents"]), (2, 1, 1))
        self.assertNotIn(doc, json.dumps(check, ensure_ascii=False))
        for field, bad in (("size", 4), ("relative_path", "other"), ("history_id", "v3"), ("sha256", "0"*64)):
            with self.subTest(field=field):
                (folder / "v2.json").write_text(json.dumps({**record, field: bad}))
                with self.assertRaises(ValueError):
                    self.run_copy()

        self.src.rename(self.root / "offline")
        result = inspect(self.out, identity, doc)
        self.assertEqual([entry["version"] for entry in result["versions"]], ["v1", "v2"])
        with self.assertRaises(ValueError):
            inspect(self.out, identity, "../" + doc)
        (self.out / "objects" / self.hash).write_bytes(b"later")
        with self.assertRaises(ValueError):
            inspect(self.out, identity)

    def test_export_one_version_offline_is_inert_and_never_overwrites(self):
        doc = "projects/草稿.md"
        folder = self.doc_history
        (folder / "one.json").unlink()
        old = "原稿\r\n".encode("utf8")
        previous = {"relative_path": doc, "sha256": hashlib.sha256(old).hexdigest(),
                    "size": len(old), "history_id": "v1"}
        (folder / "v1.json").write_text(json.dumps(previous))
        (folder / "v1.content").write_bytes(old)
        (folder / "v2.json").write_text(json.dumps({"relative_path": doc, "history_id": "v2",
                                                    "size": 5, "sha256": self.hash, "cas_sha256": self.hash}))
        identity = self.run_copy()["snapshot"]
        self.src.rename(self.root / "offline")
        export = api["export_version"]
        review = self.out / "review"
        for path, version in [(doc, "../v1"), ("../" + doc, "v2"), (doc, "v"), (doc, "")]:
            with self.assertRaises(ValueError):
                export(self.out, identity, path, version)
        self.assertFalse(review.exists())
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected launch")):
            receipt = export(self.out, identity, doc, "v1")
            self.assertTrue(receipt["created"])
            self.assertFalse(receipt["retirement_authorized"])
            self.assertEqual(receipt["review_copy"], "review/" + previous["sha256"] + ".txt")
            output = self.out / receipt["review_copy"]
            self.assertEqual(output.read_bytes(), old)
            self.assertFalse(export(self.out, identity, doc, "v1")["created"])
            output.write_bytes(b"private edits")
            with self.assertRaises(ValueError):
                export(self.out, identity, doc, "v1")
            self.assertEqual(output.read_bytes(), b"private edits")
            second = export(self.out, identity, doc, "v2")
            self.assertEqual((self.out / second["review_copy"]).read_bytes(), b"first")
            self.assertEqual(len(list(review.iterdir())), 2)
            (self.out / "objects" / self.hash).write_bytes(b"later")
            with self.assertRaises(ValueError):
                export(self.out, identity, doc, "v2")
            self.assertEqual((self.out / second["review_copy"]).read_bytes(), b"first")
            self.assertFalse(self.src.exists())

    def test_catalog_current_only_and_history_only_without_old_library(self):
        self.doc.unlink()
        (self.src / "apps" / "笔记.txt").write_bytes(b"original")
        (self.src / "common" / "example.ts").write_bytes(b"first")
        for name in ("trash/old.md", ".recore/record.txt", "apps/data.dat", "apps/.hidden.md"):
            (self.src / name).write_bytes(b"not a document")
        identity = self.run_copy()["snapshot"]
        self.src.rename(self.root / "offline")
        listing = api["list_documents"]
        page = listing(self.out, identity, offset=0, limit=2)
        self.assertEqual((page["total"], page["next_offset"]), (3, 2))
        self.assertEqual(page["documents"], [
            {"file": "apps/笔记.txt", "current": True, "versions": 0},
            {"file": "common/example.ts", "current": True, "versions": 0}])
        last = listing(self.out, identity, offset=page["next_offset"])
        self.assertEqual(last["documents"], [{"file": "projects/草稿.md", "current": False, "versions": 1}])
        self.assertIsNone(last["next_offset"])
        for offset, limit in ((-1, 1), (0, 0), (0, 101)):
            with self.assertRaises(ValueError):
                listing(self.out, identity, offset=offset, limit=limit)
        self.assertFalse((self.out / "review").exists())
        export = api["export_current"]
        for name in ("projects/草稿.md", "trash/old.md", ".recore/record.txt", "apps/data.dat",
                     "apps/.hidden.md", "Apps/笔记.txt", "apps/../apps/笔记.txt"):
            with self.assertRaises(ValueError):
                export(self.out, identity, name)
        self.assertFalse((self.out / "review").exists())
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected launch")):
            result = export(self.out, identity, "apps/笔记.txt")
            self.assertEqual((self.out / result["review_copy"]).read_bytes(), b"original")
            self.assertFalse(export(self.out, identity, "apps/笔记.txt")["created"])
            review = api["export_version"](self.out, identity, "projects/草稿.md", "one")
            self.assertEqual(export(self.out, identity, "common/example.ts")["review_copy"],
                             review["review_copy"])
        self.assertFalse(self.src.exists())

    def test_current_is_not_last_history_entry_and_cannot_fall_back_on_damage(self):
        self.doc.write_bytes(b"latest")
        identity = self.run_copy()["snapshot"]
        self.doc.write_bytes(b"live")
        path = "projects/草稿.md"
        self.assertEqual(api["list_documents"](self.out, identity)["documents"],
                         [{"file": path, "current": True, "versions": 1}])
        export = api["export_current"]
        receipt = export(self.out, identity, path)
        dest = self.out / receipt["review_copy"]
        self.assertEqual(dest.read_bytes(), b"latest")
        dest.write_bytes(b"private edits")
        with self.assertRaises(ValueError):
            export(self.out, identity, path)
        (self.out / "objects" / receipt["sha256"]).write_bytes(b"broken")
        with self.assertRaisesRegex(ValueError, "content mismatch"):
            export(self.out, identity, path)
        self.assertEqual(dest.read_bytes(), b"private edits")
        self.assertEqual(self.doc.read_bytes(), b"live")

    def test_workspace_state_is_inert_deduplicated_and_reviewable_without_source(self):
        ws = self.src.parent / "lite-xl-user" / "ws"
        ws.mkdir(parents=True)
        raw = b'error("must never run")\x00\xff'
        for name in ("sample-1", "文档-2"):
            (ws / name).write_bytes(raw)
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected process")):
            saved = api["preserve_workspace"](ws, self.out)
            again = api["preserve_workspace"](ws, self.out)
        self.assertEqual((saved["file_count"], saved["new_objects"], again["new_objects"]), (2, 1, 0))
        self.assertNotIn("sample", json.dumps(saved))
        self.assertFalse(saved["retirement_authorized"])
        ws.rename(ws.with_name("offline"))
        check = api["check_workspace"]
        digest = saved["snapshot"]
        self.assertEqual(check(self.out, digest)["logical_bytes"], 2 * len(raw))
        reply = check(self.out, digest, "文档-2")
        self.assertTrue(reply["review_copy"].endswith(".txt"))
        self.assertEqual((self.out / reply["review_copy"]).read_bytes(), raw)
        with self.assertRaises(ValueError):
            check(self.out, digest, "../sample-1")
        with self.assertRaises(ValueError):
            api["verified_plan"](self.out, digest)
        (self.out / "objects" / hashlib.sha256(raw).hexdigest()).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            check(self.out, digest)

    def test_workspace_state_rejects_wrong_location_and_unexpected_entries(self):
        ws = self.src.parent / "lite-xl-user" / "ws"
        ws.mkdir(parents=True)
        publish = api["preserve_workspace"]
        with self.assertRaises(ValueError):
            publish(self.src, self.out)
        (ws / "plugin.lua").write_bytes(b"skip")
        with self.assertRaises(ValueError):
            publish(ws, self.out)
        self.assertFalse(self.out.exists())
        (ws / "plugin.lua").unlink()
        (ws / "folder-1").mkdir()
        with self.assertRaises(ValueError):
            publish(ws, self.out)

    def test_workspace_state_does_not_publish_if_source_changes(self):
        ws = self.src.parent / "lite-xl-user" / "ws"
        ws.mkdir(parents=True)
        doc = ws / "edit-1"
        doc.write_bytes(b"draft")
        def change(*args):
            created = api["retain"](*args)
            doc.write_bytes(b"new")
            return created
        with patch.dict(preserve.__globals__, retain=change), self.assertRaises(ValueError):
            api["preserve_workspace"](ws, self.out)
        self.assertFalse(list((self.out / "manifests").glob("*.json")))

    def test_reject_unstable_source_before_publishing(self):
        original = api["catalog"]
        def mutate(root, **options):
            result = original(root, **options)
            if not self.out.exists():
                self.doc.write_bytes(b"changed")
            return result
        with patch.dict(preserve.__globals__, catalog=mutate):
            with self.assertRaises(ValueError):
                self.run_copy()
        self.assertFalse(list((self.out / "manifests").glob("*.json")))


if __name__ == "__main__":
    unittest.main()
