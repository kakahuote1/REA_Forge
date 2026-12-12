"""Standalone offline tests. No editor, MCP server, or real configuration."""

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


class QueryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        forge = Path(__file__).resolve().parents[1]
        tmp = forge.parents[1] / ".forge-local" / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        sandbox = tempfile.TemporaryDirectory(dir=tmp)
        cls.addClassCleanup(sandbox.cleanup)
        cls.root = Path(sandbox.name).resolve()
        cls.source = cls.root / "samples" / "离线样本.bin"
        cls.source.parent.mkdir()
        cls.workspace = cls.root / "work" / "010editor"
        config = cls.root / "config" / "tools.json"
        config.parent.mkdir()
        config.write_text(json.dumps({"editor010": {
            "executable": str(cls.root / "absent.exe"), "executable_sha256": "0" * 64,
            "input_roots": [str(cls.source.parent)], "asset_roots": [str(cls.root / "assets")],
        }}), encoding="utf-8")
        with patch.dict(os.environ, REA_FORGE_STATIC_CONFIG=str(config), REA_FORGE_DATA_ROOT=str(cls.root)):
            with patch.object(sys, "path", [str(forge), *sys.path]):
                from editor010 import editor010_bridge, worker
        cls.worker = worker
        cls.bridge = editor010_bridge
        if editor010_bridge.PRIVATE_ROOT != cls.root:
            raise RuntimeError("Run these checks in a fresh Python interpreter")

    def query(self, operation, **params):
        before = set(self.workspace.glob("*"))
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected native process")), \
                patch("shutil.copyfile", side_effect=AssertionError("unexpected copy")), \
                patch.object(Path, "read_bytes", side_effect=AssertionError("unbounded read")):
            report = self.worker.execute(operation, {"path": str(self.source), **params})
        self.assertEqual(report["target"], report["result"]["input"])
        self.assertEqual(Path(report["workspace"]), self.workspace)
        self.assertFalse(report["sample_execution"] or report["network_used"])
        self.assertEqual(set(self.workspace.iterdir()), before)
        return report["result"]

    def test_boundary_ranges_and_repeated_reads(self):
        size = self.bridge._READ_BLOCK
        payload = b"x" * (size - 1) + "文件".encode() + b"x" * size
        self.source.write_bytes(payload)
        for offset, length in [(0, 8), (size - 1, 6), (size, 9), (len(payload), 0)]:
            result = self.query("forge_read_binary_bytes", offset=offset, length=length)
            self.assertEqual(result["hex"], payload[offset:offset + length].hex())
            self.assertEqual(result["input"]["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(self.source.read_bytes(), payload)

    def test_boundary_search_overlap_and_exact_cap(self):
        n = self.bridge._READ_BLOCK
        self.source.write_bytes(b"-" * (n - 2) + b"aaaaa" + b"-" * n)
        result = self.query("forge_search_binary_bytes", needle_hex="616161")
        self.assertEqual(result["offsets"], [n - 2, n - 1, n])
        for count in (0, 1, 4096, 4097):
            self.source.write_bytes(b"a" * count + b"x" * n)
            result = self.query("forge_search_binary_bytes", needle_hex="61")
            self.assertEqual(result["truncated"], count > 4096)
            self.assertEqual(result["offsets"], list(range(min(count, 4096))))

    def test_changed_tail_invalidates_both_operations(self):
        for suffix in (b"", b"b", b"ab"):
            self.source.write_bytes(b"a" * (self.bridge._READ_BLOCK + 1))
            bridge = self.bridge.Editor010Bridge()
            source = bridge.admission.input_file(self.source)
            self.source.write_bytes(b"a" * self.bridge._READ_BLOCK + suffix)
            with self.assertRaises(self.bridge.EditorBridgeError):
                bridge.read_range(source, 0, 1)
            with self.assertRaises(self.bridge.EditorBridgeError):
                bridge.search_hex(source, "61")

    def test_compare_streams_both_inputs_without_a_native_launch(self):
        bridge = self.bridge.Editor010Bridge()
        n = self.bridge._READ_BLOCK
        prefix = b"a" * n
        other = self.source.with_name("第二份.bin")
        for a, b, first in [
            (b"a", b"a", None), (prefix, prefix, None),
            (prefix, prefix + b"x", n), (prefix + b"x", prefix, n),
            (prefix + b"xy", prefix + b"xz", n + 1),
            (prefix + b"x", prefix + b"y", n), (b"x" + prefix, b"y" + prefix, 0),
        ]:
            self.source.write_bytes(a)
            other.write_bytes(b)
            left = bridge.admission.input_file(self.source)
            right = bridge.admission.input_file(other)
            with patch.object(Path, "read_bytes", side_effect=AssertionError("unbounded read")):
                self.assertEqual(bridge._first_difference(left, right), first)
            other.write_bytes(b[:-1] + b"!")
            with self.assertRaises(self.bridge.EditorBridgeError):
                bridge._first_difference(left, right)

    def test_bounds_and_roots(self):
        self.source.write_bytes(b"ok")
        for length in (-1, 3, True):
            with self.assertRaises(ValueError):
                self.query("forge_read_binary_bytes", offset=0, length=length)
        for value in ("", "1", "aa" * 4097):
            with self.assertRaises(ValueError):
                self.query("forge_search_binary_bytes", needle_hex=value)
        other = self.root / "other.bin"
        other.write_bytes(b"x")
        with self.assertRaises(self.bridge.EditorAdmissionError):
            self.worker.execute("forge_read_binary_bytes", {"path": str(other), "offset": 0, "length": 1})

    def test_derived_edits_still_use_a_private_session(self):
        self.source.write_bytes(b"abc")
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected native process")):
            result = self.worker.execute("forge_edit_binary_copy", {
                "path": str(self.source), "offset": 1, "delete_length": 1, "insert_hex": "64",
            })
        session = Path(result["workspace"])
        self.assertEqual(session.parent, self.workspace)
        self.assertEqual(next((session / "inputs").iterdir()).read_bytes(), b"abc")
        self.assertEqual(next((session / "outputs").iterdir()).read_bytes(), b"adc")
        self.assertEqual(self.source.read_bytes(), b"abc")


if __name__ == "__main__":
    unittest.main()
