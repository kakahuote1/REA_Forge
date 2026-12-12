"""Offline acceptance for the migration overlay. Uses only disposable local JSON."""

import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


module = runpy.run_path(str(Path(__file__).with_name("inventory-legacy.py")))
generate = module["generate"]


class InventoryTests(unittest.TestCase):
    def setUp(self):
        scratch = module["ROOT"] / ".forge-local" / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        directory = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.output = self.root / "inventory.json"
        self.status = self.root / "migration-status.json"
        self.receipt = self.root / "evidence" / "sample.json"
        self.receipt.parent.mkdir()
        self.receipt.write_text('{"status":"passed","checks":{"readback":true}}', encoding="utf-8")
        self.record = {"receipt": "evidence/sample.json", "required_checks": ["readback"]}
        manifests = self.root / "legacy" / "registry" / "releases"
        manifests.mkdir(parents=True)
        for name in ("re_cfr", "re_recaf", "re_javap", "re_vm_apipost"):
            (manifests / f"{name}.json").write_text("{}", encoding="utf-8")
        self.original = generate(self.output, self.root / "legacy")
        (self.root / "legacy").rename(self.root / "unavailable")
        self.status.write_text(json.dumps({"re_cfr": self.record}), encoding="utf-8")

    def assert_rejected(self):
        before = self.output.read_bytes()
        with self.assertRaises(ValueError):
            generate(self.output, None)
        self.assertEqual(self.output.read_bytes(), before)

    def test_refresh_preserves_history_and_scope_without_legacy_root(self):
        self.status.write_text(json.dumps({
            "re_cfr": self.record, "re_recaf": {**self.record, "status": "partial"},
            "re_vm_apipost": {"status": "not-migrated", "remaining": "pending"},
        }), encoding="utf-8")
        result = generate(self.output, None)
        self.assertEqual(result["generated_at"], self.original["generated_at"])
        self.assertEqual(result["summary"]["forge_statuses"],
                         {"verified-migrated-scope": 1, "not-migrated": 2, "partial": 1})
        self.assertEqual(result["summary"]["acceptance_receipts"], 1)
        for old, new in zip(self.original["tools"], result["tools"], strict=True):
            self.assertFalse(new["old_directory_deletion_allowed"])
            for key in old.keys() - {"forge_status", "forge_verification"}:
                self.assertEqual(new[key], old[key])

    def test_unknown_duplicate_or_empty_ledger_refused(self):
        for raw in ('{"typo":{}}', '{"re_cfr":{},"re_cfr":{}}', '{}', '{"re_cfr":null}'):
            self.status.write_text(raw, encoding="utf-8")
            self.assert_rejected()
        self.status.unlink()
        self.assert_rejected()

    def test_failed_empty_wrong_or_non_boolean_check_refused(self):
        for state, checks in (("failed", {"readback": True}), ("passed", {}),
                              ("passed", {"other": True}), ("passed", {"readback": 1}),
                              ("passed", {"readback": True, "other": False})):
            self.receipt.write_text(json.dumps({"status": state, "checks": checks}), encoding="utf-8")
            self.assert_rejected()

    def test_nonlocal_missing_or_replaced_receipt_refused(self):
        for name in ("../sample.json", "evidence/../inventory.json",
                     "evidence/missing.json", str(self.receipt)):
            self.status.write_text(json.dumps({"re_cfr": {**self.record, "receipt": name}}), encoding="utf-8")
            self.assert_rejected()
        self.status.write_text(json.dumps({"re_cfr": self.record}), encoding="utf-8")
        generate(self.output, None)
        self.receipt.write_bytes(self.receipt.read_bytes() + b"\n")
        self.assert_rejected()

    def test_reviewed_measurements_require_exact_names_and_pin_for_each_row(self):
        for value in (False, 1, {}, [], {"passed": False}, {"count": 2}):
            data = json.dumps({"status": "passed", "checks": {"readback": value}}).encode()
            self.receipt.write_bytes(data)
            reviewed = {**self.record, "receipt_sha256": hashlib.sha256(data).hexdigest(),
                        "reviewed_measurements": ["readback"]}
            self.status.write_text(json.dumps({"re_cfr": reviewed}), encoding="utf-8")
            if value != {"count": 2}:
                self.assert_rejected()
        generate(self.output, None)
        for field in ("receipt_sha256", "reviewed_measurements"):
            other = {key: val for key, val in reviewed.items() if key != field}
            self.status.write_text(json.dumps({"re_cfr": reviewed, "re_recaf": other}), encoding="utf-8")
            self.assert_rejected()

    def test_replace_failure_keeps_previous_file_and_removes_scratch(self):
        before = self.output.read_bytes()
        with patch("os.replace", side_effect=PermissionError), self.assertRaises(PermissionError):
            generate(self.output, None)
        self.assertEqual(before, self.output.read_bytes())
        self.assertEqual(list(self.root.glob(".inventory-*")), [])

    def test_readonly_verification_neither_republishes_nor_accepts_stale_status(self):
        verify = module["verify_index"]
        with self.assertRaises(ValueError):
            verify(self.output)
        generate(self.output, None)
        before = self.output.read_bytes()
        with patch("os.replace", side_effect=AssertionError("unexpected publication")):
            proof = verify(self.output)
            self.assertEqual(proof["acceptance_receipts"], 1)
            self.assertEqual(proof["release_records"], 4)
            self.receipt.write_bytes(self.receipt.read_bytes() + b"\n")
            with self.assertRaises(ValueError):
                verify(self.output)
        self.assertEqual(self.output.read_bytes(), before)

    def test_group_coverage_deduplicates_receipts_and_keeps_partial_rows(self):
        self.status.write_text(json.dumps({"re_cfr": self.record,
                                           "re_recaf": {**self.record, "status": "partial"}}))
        generate(self.output, None)
        result = module["verify_index"](self.output)
        groups = result["delivery_coverage"]
        self.assertEqual(set(groups), {f"G{i:02}" for i in range(1, 19)})
        self.assertEqual(groups["G02"], {"rows": 3, "receipts": 1,
                         "statuses": {"verified-migrated-scope": 1, "partial": 1, "not-migrated": 1}})
        self.assertEqual(groups["G18"], {"rows": 0, "receipts": 0, "statuses": {}})
        self.assertEqual(result["release_records"], 4)
        self.assertNotIn("passed", json.dumps(groups))

    def test_shared_membership_never_counts_as_extra_releases(self):
        manifests = self.root / "unavailable" / "registry" / "releases"
        (manifests / "re_android_dynamic_chain.json").write_text("{}")
        generate(self.output, self.root / "unavailable")
        result = module["verify_index"](self.output)
        self.assertEqual(result["release_records"], 5)
        self.assertEqual(result["shared_rows"], 1)
        for group in ("G13", "G14", "G15"):
            self.assertEqual(result["delivery_coverage"][group]["rows"], 1)

    def test_changed_group_mapping_is_not_trusted(self):
        index = generate(self.output, None)
        index["tools"][0]["delivery_groups"] = ["G18"]
        self.output.write_text(json.dumps(index), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "mapping"):
            module["verify_index"](self.output)
        self.assert_rejected()

    def test_no_implicit_deletion_or_missing_acceptance_pins(self):
        verify = module["verify_index"]
        for key in ("old_directory_deletion_allowed", "forge_verification"):
            index = generate(self.output, None)
            record = next(item for item in index["tools"] if item["adapter_id"] == "re_cfr")
            if key == "forge_verification":
                del record[key]["receipt_sha256"]
            else:
                record[key] = True
            self.output.write_text(json.dumps(index), encoding="utf-8")
            with self.assertRaises(ValueError):
                verify(self.output)


if __name__ == "__main__":
    unittest.main()
