"""Request ownership tests: no installed engines, Android devices or user data."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
with patch.dict(os.environ, REA_FORGE_STATIC_CONFIG=str(Path(__file__).resolve()),
                REA_FORGE_DATA_ROOT=str(Path(__file__).resolve().parent)):
    from common import retained_json
    from python_reverse import worker as python_worker
    from android_build import dex_ops, project_ops, signing_ops
    from enrichment import worker as enrichment
    from harmony import worker as harmony
    from ida import worker as ida


class InputRetentionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="retention-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = self.root / "fixture.bin"
        self.data = b"not a valid package"
        self.source.write_bytes(self.data)
        self.work = self.root / "results"
        self.work.mkdir()
        self.values = {"path": str(self.source)}
        self.config = {"input_roots": [str(self.root)]}
        self.enterContext(patch.object(retained_json, "PRIVATE_ROOT", self.root))

    def request(self, family):
        folder = self.root / "tmp" / ("forge-" + family + "-request-owned")
        folder.mkdir(parents=True)
        req = folder / "request.json"
        req.write_text("{}")
        config = folder / "configuration.json"
        config.write_text("{}")
        self.enterContext(patch.object(retained_json, "CONFIG_PATH", config))
        self.enterContext(patch.object(sys, "argv", ["worker.py", str(req)]))
        return folder

    def check_stage(self, folder, leaf):
        self.assertEqual(self.source.read_bytes(), self.data)
        self.assertEqual((folder / leaf).read_bytes(), self.data)
        self.assertEqual(list(self.work.rglob("input.*")), [])

    def test_bytecode_receipt_remains_readable_after_request_removal(self):
        folder = self.request("pylingual")
        self.enterContext(patch.object(python_worker, "WORK", self.work))
        self.enterContext(patch.object(python_worker, "read_operator_configuration", return_value={"pylingual": self.config}))
        report = python_worker.execute("forge_decompile_modern_python", self.values)
        self.check_stage(folder, "input.pyc")
        self.assertEqual(sorted(p.name for p in Path(report["workspace"]).iterdir()), ["receipt.json", "result.json"])
        (folder / "input.pyc").unlink()
        self.source.unlink()
        refs = {k: report["result"][k] for k in ("receipt_path", "receipt_sha256")}
        previous = python_worker.execute("forge_read_python_result", refs)
        self.assertTrue(previous["result"]["historical_readback"])
        self.assertEqual(previous["target"], report["target"])

    def test_wrong_family_cannot_stage(self):
        folder = self.request("abcde")
        with self.assertRaisesRegex(ValueError, "own private request"):
            harmony.perform("forge_inspect_hap", self.values, self.config, self.work)
        self.assertFalse((folder / "input.hap").exists())

    def test_failed_archive_tasks_keep_their_input_in_scratch(self):
        for family, module, run, leaf in (
                ("apk_workspace", project_ops, project_ops.prepare, "input.apk"),
                ("apk_signing", signing_ops, signing_ops.sign, "input.apk"),
                ("smali", dex_ops, dex_ops.disassemble, "input.bin")):
            with self.subTest(family=family), patch.object(module, "validate_apk", side_effect=ValueError("invalid archive")):
                folder = self.request(family)
                with self.assertRaisesRegex(ValueError, "invalid archive"):
                    run(self.values, self.config, self.work)
                self.check_stage(folder, leaf)
        folder = self.request("harmony_packages")
        with patch.object(harmony, "inspect_archive", side_effect=ValueError("invalid archive")):
            with self.assertRaisesRegex(ValueError, "invalid archive"):
                harmony.perform("forge_inspect_hap", self.values, self.config, self.work)
        self.check_stage(folder, "input.hap")

    def test_preimage_mismatch_retains_no_binary_in_ida_workspace(self):
        folder = self.request("ida_host")
        self.enterContext(patch.object(ida, "WORK", self.work))
        self.enterContext(patch.object(ida, "read_operator_configuration", return_value={"ida_host": self.config}))
        self.enterContext(patch.object(ida, "api_source", return_value=self.root))
        self.enterContext(patch.object(ida, "prepare", return_value={}))
        with self.assertRaisesRegex(ValueError, "preimage"):
            ida.execute(sorted(ida.ENGINE_OPERATIONS)[0], {**self.values, "expected_sha256": "0" * 64})
        self.check_stage(folder, "input.bin")

    def test_failed_format_validation_retains_no_input_in_report(self):
        folder = self.request("capa")
        selected = {**self.config, "executable": {"sha256": "a" * 64}, "version": "test"}
        self.enterContext(patch.object(enrichment, "WORK_ROOT", self.work))
        self.enterContext(patch.object(enrichment, "read_operator_configuration", return_value={"capa": selected}))
        self.enterContext(patch.object(enrichment, "pinned", return_value=self.source))
        with self.assertRaisesRegex(ValueError, "input format"):
            enrichment.execute("forge_analyze_capabilities", {**self.values, "format": "invalid"})
        self.check_stage(folder, "input.bin")


if __name__ == "__main__":
    unittest.main()
