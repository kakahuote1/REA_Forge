"""Offline receipt regressions. Run with Python -I -B; no installed engines required."""
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "bridge" / "forge"))
with patch.dict(os.environ, REA_FORGE_DATA_ROOT=str(Path.cwd()),
                REA_FORGE_STATIC_CONFIG=str(Path.cwd() / "configuration.json")):
    from common import retained_json
    from common.static_files import identity, read_retained_json, sha256_file
    from pe import worker as pe
    from android_build import project_files, worker as android


class RetainedResults(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.work = self.root / "work"
        self.folder = self.work / "first"
        self.folder.mkdir(parents=True)
        for module in (pe, android, project_files):
            self.enterContext(patch.object(module, "WORK", self.work))
        self.target = {"path": str(self.root / "gone"), "sha256": "b" * 64, "size_bytes": 10}

    def write(self, name, value):
        path = self.folder / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    @staticmethod
    def ref(path):
        return {"receipt_path": str(path), "receipt_sha256": sha256_file(path)}

    def make_pe(self):
        doc = {"operation": "forge_inspect_pe", "target": self.target, "artifacts": [],
               "facts": {"sections": ["a", "b", "c"]}}
        full = self.write("full-result.json", doc)
        receipt = self.write("receipt.json", {"kind": "pe-static", "target": self.target,
                                              "full_result": identity(full), "artifacts": []})
        return receipt, full

    def test_old_pe_pages_do_not_need_source_or_engine(self):
        receipt, _ = self.make_pe()
        args = dict(self.ref(receipt), facet="sections", offset=1, limit=1)
        row = pe.execute("forge_read_pe_result", args)["result"]
        self.assertTrue(row["historical_readback"] and row["has_more"])
        self.assertEqual(row["rows"], [{"value": "b", "source_index": 1}])
        self.assertEqual(row["receipt_sha256"], args["receipt_sha256"])

    def test_old_android_receipt_bytes(self):
        path = self.write("receipt.json", {"kind": "android-signature", "target": self.target})
        args = dict(self.ref(path), artifact_index=0, byte_offset=3, byte_count=12)
        row = android.execute("forge_read_android_result", args)["result"]
        self.assertEqual(base64.b64decode(row["bytes"]["base64"]), path.read_bytes()[3:15])
        self.assertTrue(row["historical_readback"])

    def test_absent_changed_and_foreign_receipts(self):
        for module, op in [(pe, "forge_read_pe_result"), (android, "forge_read_android_result")]:
            with self.subTest(op=op):
                path = self.write("receipt.json", {})
                ref = self.ref(path)
                path.write_bytes(b"{")
                with self.assertRaisesRegex(ValueError, "changed"):
                    module.execute(op, ref)
                foreign = path.rename(self.root / op)
                with self.assertRaisesRegex(ValueError, "missing"):
                    module.execute(op, ref)
                with self.assertRaisesRegex(ValueError, "owner mismatch"):
                    module.execute(op, self.ref(foreign))

    def test_missing_changed_or_swapped_full_result(self):
        receipt, full = self.make_pe()
        ref = self.ref(receipt)
        full.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "changed"):
            pe.execute("forge_read_pe_result", ref)
        foreign = full.rename(self.work / "other.json")
        with self.assertRaisesRegex(ValueError, "missing"):
            pe.execute("forge_read_pe_result", ref)
        record = json.loads(receipt.read_bytes())
        record["full_result"] = identity(foreign)
        with self.assertRaisesRegex(ValueError, "owner mismatch"):
            pe.execute("forge_read_pe_result", self.ref(self.write("receipt.json", record)))
        receipt, full = self.make_pe()
        record = json.loads(receipt.read_bytes())
        record["target"] = {"sha256": "a" * 64}
        with self.assertRaisesRegex(ValueError, "does not match"):
            pe.execute("forge_read_pe_result", self.ref(self.write("receipt.json", record)))

    def test_strict_bounded_parser(self):
        path = self.folder / "data.json"
        for raw in (b'{"a":1,"a":2}', b'{"v":NaN}', b"[]", b"{" + b" " * 32 + b"}"):
            path.write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                read_retained_json(str(path), sha256_file(path), owner=self.work, label="test", maximum=24)
        with self.assertRaisesRegex(ValueError, "requires a SHA-256"):
            read_retained_json(str(path), None, owner=self.work, label="test")

    def test_current_pe_validates_only_matching_inputs_and_engine(self):
        from common.retained_json import analysis_binding
        source = self.work / "file.exe"
        source.write_bytes(b"original")
        engine = self.work / "pefile.py"
        engine.write_bytes(b"parser")
        self.target = identity(source)
        config = {"input_roots": [str(self.work)], "pefile": identity(engine), "version": "1"}
        receipt, _ = self.make_pe()
        args = {"check_current": {"path": str(source)}, **self.ref(receipt)}
        with patch.object(pe, "read_operator_configuration", return_value={"pe_parser": config}):
            with self.assertRaisesRegex(ValueError, "historical only"):
                pe.execute("forge_read_pe_result", args)
            record = json.loads(receipt.read_bytes())
            record["analysis_binding"] = analysis_binding("forge_inspect_pe", config, {})
            self.write("receipt.json", record)
            args.update(self.ref(receipt))
            row = pe.execute("forge_read_pe_result", args)["result"]
            self.assertTrue(row["current_input_match"] and row["historical_readback"])
            self.assertEqual(row["receipt_sha256"], args["receipt_sha256"])
            for key, value in [("version", "2"), ("input_roots", [str(self.root)])]:
                with patch.dict(config, {key: value}), self.assertRaisesRegex(ValueError, "changed"):
                    pe.execute("forge_read_pe_result", args)
            engine.write_bytes(b"edited")
            with self.assertRaisesRegex(ValueError, "drifted"):
                pe.execute("forge_read_pe_result", args)
            engine.write_bytes(b"parser")
            source.write_bytes(b"modified")
            with self.assertRaisesRegex(ValueError, "input changed"):
                pe.execute("forge_read_pe_result", args)
            source.rename(self.work / "moved")
            with self.assertRaisesRegex(ValueError, "missing"):
                pe.execute("forge_read_pe_result", args)
            historic = pe.execute("forge_read_pe_result", self.ref(receipt))["result"]
            self.assertNotIn("current_input_match", historic)

    def test_current_android_requires_original_verification_settings(self):
        from common.retained_json import analysis_binding
        source = self.work / "file.apk"
        source.write_bytes(b"fixture")
        tool = self.work / "tool"
        tool.write_bytes(b"test-only")
        selected = {"input_roots": [str(self.work)], "java": identity(tool), "apksigner": identity(tool),
                    "version": "1", "profiles": {"unused": "private test text"}}
        binding = analysis_binding("forge_verify_apk", selected, {"timeout_ms": 45000})
        self.assertNotIn("private test text", json.dumps(binding))
        receipt = self.write("receipt.json", {"kind": "android-signature", "action": "verify",
                             "target": identity(source), "analysis_binding": binding})
        args = dict(self.ref(receipt), check_current={"path": str(source), "timeout_ms": 45000})
        with patch.object(android, "read_operator_configuration", return_value={"apk_signing": selected}):
            row = android.execute("forge_read_android_result", args)["result"]
            self.assertTrue(row["current_input_match"])
            args["check_current"]["timeout_ms"] = 1000
            with self.assertRaisesRegex(ValueError, "parameters"):
                android.execute("forge_read_android_result", args)

    def test_scratch_must_match_the_request(self):
        owner = self.root / "tmp" / "forge-pe_parser-request-example"
        owner.mkdir(parents=True)
        request = owner / "request.json"
        request.touch()
        config = owner / "configuration.json"
        config.touch()
        with patch.object(retained_json, "PRIVATE_ROOT", self.root), patch.object(retained_json, "CONFIG_PATH", config):
            self.assertEqual(retained_json.request_scratch(request, "pe_parser"), owner)
            for wrong in (config, self.folder / "request.json"):
                with self.assertRaises(ValueError):
                    retained_json.request_scratch(wrong, "pe_parser")
            with self.assertRaises(ValueError):
                retained_json.request_scratch(request, "apk_signing")


if __name__ == "__main__":
    unittest.main()
