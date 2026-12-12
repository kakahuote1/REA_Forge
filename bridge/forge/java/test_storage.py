"""Storage ownership checks; no JVM, Java classes, or native providers."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


class JavaStorageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        forge = Path(__file__).resolve().parents[1]
        base = forge.parents[1] / ".forge-local" / "tmp"
        base.mkdir(parents=True, exist_ok=True)
        home = tempfile.TemporaryDirectory(dir=base)
        cls.addClassCleanup(home.cleanup)
        cls.home = Path(home.name).resolve()
        cls.source = cls.home / "samples" / "input.jar"
        cls.source.parent.mkdir()
        cls.request = cls.home / "tmp" / "forge-java-request-qa" / "request.json"
        cls.request.parent.mkdir(parents=True)
        cls.request.write_text("{}", encoding="utf-8")
        config = cls.request.with_name("configuration.json")
        config.write_text(json.dumps({"java": {"input_roots": [str(cls.source.parent)]}}))
        with patch.dict(os.environ, REA_FORGE_STATIC_CONFIG=str(config), REA_FORGE_DATA_ROOT=str(cls.home)):
            with patch.object(sys, "path", [str(forge), *sys.path]):
                from java import worker
        cls.worker = worker
        assert worker.PRIVATE_ROOT == cls.home

    def setUp(self):
        self.source.write_bytes(b"fixture only; not a real class")
        self.stop = patch("subprocess.Popen", side_effect=AssertionError("native process"))
        self.stop.start()
        self.addCleanup(self.stop.stop)

    def test_reads_have_private_inputs_and_retained_receipts(self):
        for operation in ("forge_inspect_java", "forge_compare_java", "forge_search_java",
                          "forge_java_call_graph", "forge_decompile_java", "forge_disassemble_java"):
            tx = self.worker.Transaction(self.request, operation)
            args = {"path": str(self.source)}
            if operation == "forge_compare_java":
                args["right_path"] = str(self.source)
            if operation in {"forge_decompile_java", "forge_disassemble_java"}:
                args.update(engine="cfr", class_name="Example", dependency_paths=[str(self.source)])
            with patch.object(tx, "recaf", return_value={}), patch.object(tx, "rendered", return_value={}):
                report = tx.execute(operation, args)
            self.assertFalse((tx.root / "inputs").exists())
            self.assertFalse((tx.root / "tmp").exists())
            self.assertTrue((tx.root / "receipt.json").is_file())
            self.assertTrue(tx.scratch.is_relative_to(self.request.parent))
            copies = list((tx.scratch / "inputs").glob("*/*.jar"))
            self.assertEqual(len(copies), len(report["inputs"]))
            self.assertEqual(report["target"]["path"], str(self.source))
            self.assertTrue(all(p.read_bytes() == self.source.read_bytes() for p in copies))

    def test_edit_artifacts_separate_from_transient_payload(self):
        tx = self.worker.Transaction(self.request, "forge_edit_java")
        self.assertTrue(tx.copy(str(self.source), {".jar"}).is_relative_to(tx.root))
        self.assertTrue((tx.root / "outputs").is_dir())
        self.assertTrue(tx.scratch.is_relative_to(self.request.parent))
        with patch.object(tx, "engine", return_value=Path("unused")):
            self.assertIn("-Djava.io.tmpdir=" + str(tx.scratch / "tmp"), tx.java_command())

    def test_wrong_owner_and_wrong_mode_refused(self):
        for bad in [self.source, self.request.with_name("other.json"), self.request.parent.parent / "request.json"]:
            with self.assertRaises(ValueError):
                self.worker.Transaction(bad, "forge_inspect_java")
        tx = self.worker.Transaction(self.request, "forge_inspect_java")
        with self.assertRaises(ValueError):
            tx.execute("forge_edit_java", {})

    def test_source_change_never_gets_success_receipt(self):
        tx = self.worker.Transaction(self.request, "forge_inspect_java")
        def change(*_):
            self.source.write_bytes(b"changed")
            return {}
        with patch.object(tx, "recaf", side_effect=change), self.assertRaises(ValueError):
            tx.execute("forge_inspect_java", {"path": str(self.source)})
        self.assertFalse((tx.root / "receipt.json").exists())


if __name__ == "__main__":
    unittest.main()
