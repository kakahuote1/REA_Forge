"""Read legacy release facts into an operator-local migration inventory.

No legacy code is imported or executed. The result is historical/source evidence,
not an attestation that a tool works through REA Forge. This script never deletes,
copies engines, changes client configuration, or starts an analysis provider.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SCOPE = {
    "ida": ("re_ida",),
    "windows-debug": ("re_vm_gateway", "re_vm_ida_full", "re_vm_ida_debug",
                      "re_vm_x64dbg", "re_vm_windbg", "re_x64dbg"),
    "dotnet-java": ("re_dnspy", "re_recaf", "re_vineflower", "re_cfr",
                    "re_bytecode_viewer", "re_javap"),
    "android-static": ("re_jadx", "re_apktool", "re_smali", "re_signing", "re_apk_meta"),
    "android-runtime": ("re_adb", "re_frida", "re_android_dynamic_chain", "re_ldplayer",
                        "re_ldplayer_adb", "re_ldplayer_frida", "re_ldplayer_profile", "re_ldplayer_oneclick"),
    "harmony": ("re_hap_inspect", "re_hap_jadx", "re_hap_abcde", "re_hap_sign",
                "re_ark_disasm", "re_hap_artifact_graph"),
    "pe": ("re_pe_workbench", "re_pe_unpack_workbench", "re_upx"),
    "native-enrichment": ("re_capa", "re_floss", "re_flare_hashes"),
    "python": ("re_python_decompile_router", "re_pyinstaller", "re_pyinstxtractor_ng",
               "re_xdis", "re_pylingual", "re_uncompyle6", "re_decompyle3"),
    "binary-editor": ("re_010editor",),
    "crypto": ("re_cyberchef",),
    "traffic": ("re_wireshark", "re_fiddler", "re_fiddler_live_android", "re_burp",
                "re_apipost_offline", "re_vm_apipost"),
    "system": ("re_systeminformer", "re_hollows_hunter"),
    "workbench": ("re_workbench",),
}
EXCLUDED = {"re_c32asm", "re_gda", "re_dependencies", "re_die", "re_peview",
            "re_hap_viewer", "re_ollydbg", "re_vmprotect", "re_legacy_bundle_admission",
            "re_legacy_worker_descriptors", "re_core_mock", "re_router", "re_jdgui"}
DELIVERY_GROUPS = {
    "G01": ("re_010editor",),
    "G02": ("re_recaf", "re_vineflower", "re_cfr", "re_bytecode_viewer", "re_javap"),
    "G03": ("re_dnspy",),
    "G04": ("re_cyberchef",),
    "G05": ("re_ida",),
    "G06": SCOPE["python"],
    "G07": SCOPE["pe"],
    "G08": SCOPE["native-enrichment"],
    "G09": SCOPE["android-static"],
    "G10": SCOPE["harmony"],
    "G11": ("re_vm_gateway", "re_vm_ida_full", "re_vm_ida_debug"),
    "G12": ("re_vm_x64dbg", "re_vm_windbg", "re_x64dbg"),
    "G13": ("re_adb", "re_android_dynamic_chain", "re_ldplayer", "re_ldplayer_adb",
            "re_ldplayer_profile", "re_ldplayer_oneclick"),
    "G14": ("re_frida", "re_android_dynamic_chain", "re_ldplayer_frida"),
    "G15": ("re_fiddler", "re_fiddler_live_android", "re_android_dynamic_chain"),
    "G16": ("re_wireshark", "re_apipost_offline", "re_vm_apipost"),
    "G17": SCOPE["system"],
    "P4": ("re_workbench",),
    "D01": ("re_burp",),
    "X01": tuple(sorted(EXCLUDED)),
    "X03": ("re_b04_clone_executor", "re_b04_clone_plan", "re_p8_pipeline",
            "re_p9_coverage", "re_p9_global_disposition", "re_p9_inventory_closure",
            "re_p9_sdk_gui_audit", "re_p9_source_audit", "re_p9_stage_gate"),
}
MISSING_FROM_RELEASE_INDEX = {
    "android-static": ["JEB, subject to actual local license and supported interface"],
    "harmony": ["ark_asm", "Linux arkdecompiler", "ReArk/Hyle"],
    "traffic": ["DudeSuite", "Yakit"],
    "system": ["PE-sieve integration scope"],
}


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def group_for(adapter_id: str) -> str | None:
    return next((group for group, members in SCOPE.items() if adapter_id in members), None)


def delivery_groups(adapter_id: str) -> list[str]:
    selected = [group for group, members in DELIVERY_GROUPS.items() if adapter_id in members]
    if not selected:
        raise ValueError(f"Unmapped legacy adapter requires an explicit scope decision: {adapter_id}")
    return selected


def scan_legacy(legacy: Path) -> dict:
    releases = legacy / "registry/releases"
    if not releases.is_dir():
        raise ValueError("legacy root has no release index")
    rows = []
    for manifest in sorted(releases.glob("*.json")):
        if manifest.is_symlink():
            raise ValueError("release index contains a symlink")
        declaration = json.loads(manifest.read_text(encoding="utf-8-sig"))
        adapter = declaration.get("adapter_id", manifest.stem)
        group = group_for(adapter)
        targets = delivery_groups(adapter)
        disposition = ("user-deferred" if targets == ["D01"] else
                       "excluded-or-superseded" if adapter in EXCLUDED else
                       "superseded-governance" if targets == ["X03"] else "assess-migration")
        artifacts = []
        raw_artifacts = declaration.get("artifacts", [])
        artifact_schema_gaps = []
        if not isinstance(raw_artifacts, list):
            artifact_schema_gaps.append("artifacts is not an array; preserve the manifest for review")
            raw_artifacts = []
        for artifact in raw_artifacts:
            if isinstance(artifact, str):
                artifact = {"path": artifact}
            if not isinstance(artifact, dict):
                artifact_schema_gaps.append("unsupported artifact record type")
                continue
            raw_path = artifact.get("path")
            if not isinstance(raw_path, str):
                continue
            path = Path(raw_path)
            selected = path if path.is_absolute() else legacy / path
            present = selected.is_file()
            observed = sha256(selected) if present else None
            expected = artifact.get("sha256")
            artifacts.append({"path": str(selected), "present": present,
                              "sha256": observed, "expected_sha256": expected,
                              "matches_recorded_hash": observed == expected if present and expected else None})
        lock = declaration.get("dependency_lock")
        lock_observation = None
        if isinstance(lock, dict) and isinstance(lock.get("path"), str):
            lock_path = Path(lock["path"])
            selected_lock = lock_path if lock_path.is_absolute() else legacy / lock_path
            regular_lock = selected_lock.is_file() and not selected_lock.is_symlink()
            observed_lock = sha256(selected_lock) if regular_lock else None
            expected_lock = lock.get("sha256")
            lock_observation = {
                "path": str(selected_lock), "present": regular_lock,
                "sha256": observed_lock, "expected_sha256": expected_lock,
                "matches_recorded_hash": observed_lock == expected_lock
                if regular_lock and expected_lock else None,
                "runtime_compatibility": "not_probed", "license": "not_inspected",
            }
        rows.append({"adapter_id": adapter, "group": group, "delivery_groups": targets,
                     "disposition": disposition,
                     "declared_capabilities": declaration.get("capabilities", []),
                     "dependency_lock_observation": lock_observation,
                     "historical_release_status": declaration.get("release_status"),
                     "historical_registration_allowed": declaration.get("codex_registration_allowed"),
                     "pending_scope": declaration.get("pending_scope", []),
                     "known_blockers": declaration.get("known_blockers", []),
                     "manifest_path": str(manifest), "manifest_sha256": sha256(manifest),
                     "artifacts": artifacts, "artifact_schema_gaps": artifact_schema_gaps,
                     "old_directory_deletion_allowed": False})
    return {
        "schema_version": 2, "generated_at": datetime.now(timezone.utc).isoformat(),
        "legacy_root": str(legacy), "scope": SCOPE,
        "unindexed_requirements": MISSING_FROM_RELEASE_INDEX,
        "summary": {"release_records": len(rows),
                    "unmapped_records": 0,
                    "delivery_groups": dict(Counter(target for row in rows for target in row["delivery_groups"])),
                    "dispositions": dict(Counter(row["disposition"] for row in rows)),
                    "historical_release_states": dict(Counter(str(row["historical_release_status"]) for row in rows)),
                    "missing_artifact_references": sum(not artifact["present"]
                                                       for row in rows for artifact in row["artifacts"]),
                    "dependency_lock_mismatches": sum(
                        row["dependency_lock_observation"] is not None and
                        row["dependency_lock_observation"]["matches_recorded_hash"] is False
                        for row in rows),
                    "source_hash_mismatches": sum(artifact["matches_recorded_hash"] is False
                                                  for row in rows for artifact in row["artifacts"])},
        "tools": rows,
        "limitations": ["Historical approval is not a current Forge verification.",
                        "Unindexed requirements need explicit investigation; absence is not exclusion.",
                        "No deletion is authorized by this inventory alone."]}


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_object(path: Path) -> dict:
    value = json.loads(path.read_bytes(), object_pairs_hook=unique_keys)
    if not isinstance(value, dict):
        raise ValueError(f"expected a JSON object: {path.name}")
    return value


def verify_receipt(root: Path, record: dict, cache: dict) -> str:
    name = record.get("receipt")
    if (not isinstance(name, str) or not name.startswith("evidence/") or not name.endswith(".json")
            or name != "evidence/" + Path(name).name or ":" in name):
        raise ValueError("expected a local evidence JSON receipt")
    path = (root / name).resolve()
    if path != root / name or not path.is_file():
        raise ValueError("missing or non-local receipt")
    if path not in cache:
        data = path.read_bytes()
        proof = json.loads(data, object_pairs_hook=unique_keys)
        checks = proof.get("checks") if isinstance(proof, dict) else None
        if not isinstance(checks, dict) or not checks or proof.get("status") != "passed":
            raise ValueError(f"acceptance did not pass: {path.name}")
        cache[path] = (hashlib.sha256(data).hexdigest(), checks)
    digest, checks = cache[path]
    required = record.get("required_checks")
    if (not isinstance(required, list) or not required
            or any(not isinstance(key, str) or key not in checks for key in required)):
        raise ValueError(f"missing required checks for {path.name}")
    if record.get("receipt_sha256", digest) != digest:
        raise ValueError(f"receipt digest changed: {path.name}")
    structured = {key for key, value in checks.items() if value is not True}
    if structured:
        # Some historical checks saved a concrete measurement instead of true.
        # Require explicit review of both the exact file and every such field.
        reviewed = record.get("reviewed_measurements")
        if (record.get("receipt_sha256") != digest or not isinstance(reviewed, list)
                or set(reviewed) != structured):
            raise ValueError(f"unreviewed non-boolean checks: {path.name}")
        for key in structured:
            value = checks[key]
            if (not isinstance(value, (dict, list)) or not value
                    or isinstance(value, dict) and value.get("passed", True) is not True):
                raise ValueError(f"failed or empty measurement: {key}")
    return digest


def update_status(inventory: dict, statuses: dict, root: Path) -> None:
    rows = inventory["tools"]
    ids = {row["adapter_id"] for row in rows}
    if (inventory.get("schema_version") != 2 or not rows or len(ids) != len(rows)
            or len(rows) != inventory["summary"]["release_records"]):
        raise ValueError("unsupported, empty, duplicate or incomplete inventory")
    if unknown := statuses.keys() - ids:
        raise ValueError(f"status records do not match the index: {sorted(unknown)}")
    receipts = {}
    for row in rows:
        adapter = row["adapter_id"]
        if row.get("delivery_groups") != delivery_groups(adapter):
            raise ValueError(f"stale delivery group mapping: {adapter}")
        record = statuses.get(adapter, {"status": "not-migrated"})
        if not isinstance(record, dict):
            raise ValueError(f"invalid migration record: {adapter}")
        state = record.get("status", "verified")
        if state == "not-migrated":
            if "receipt" in record:
                raise ValueError(f"unexpected acceptance for {adapter}")
        elif state in {"verified", "verified-local-test", "verified-host-subset",
                       "verified-native-reader", "partial", "implemented-not-inference-verified"}:
            digest = verify_receipt(root, record, receipts)
            previous = row.get("forge_verification") or {}
            if (previous.get("receipt") == record["receipt"]
                    and previous.get("receipt_sha256", digest) != digest):
                raise ValueError(f"previously indexed receipt changed: {adapter}")
            record = {**record, "receipt_sha256": digest}
        else:
            raise ValueError(f"unknown migration status: {adapter}")
        row["forge_status"] = "verified-migrated-scope" if state == "verified" else state
        row["forge_verification"] = record if adapter in statuses else None
        row["old_directory_deletion_allowed"] = False
    inventory["summary"]["forge_statuses"] = dict(Counter(row["forge_status"] for row in rows))
    inventory["summary"]["acceptance_receipts"] = len(receipts)
    inventory["status_refreshed_at"] = datetime.now(timezone.utc).isoformat()


def verify_index(output: Path) -> dict:
    """Revalidate the recorded overlay without publishing or opening any engine."""
    source = output.parent / "migration-status.json"
    if output == source or source.resolve(strict=True) != source or output.resolve(strict=True) != output:
        raise ValueError("invalid index path")
    before = output.read_bytes()
    stored = json.loads(before, object_pairs_hook=unique_keys)
    candidate = json.loads(before, object_pairs_hook=unique_keys)
    status = source.read_bytes()
    statuses = json.loads(status, object_pairs_hook=unique_keys)
    if not isinstance(stored, dict) or not isinstance(statuses, dict) or not statuses:
        raise ValueError("nonempty status and inventory required")
    update_status(candidate, statuses, output.parent)
    candidate["status_refreshed_at"] = stored["status_refreshed_at"]
    if (json.dumps(candidate, sort_keys=True) != json.dumps(stored, sort_keys=True) or
            source.read_bytes() != status or output.read_bytes() != before):
        raise ValueError("stale or inconsistent verification index; not changed")
    result = {key: stored["summary"][key] for key in ("release_records", "acceptance_receipts", "forge_statuses")}
    # These counts describe coverage of the old releases, never readiness of
    # the delivery groups. Shared entries contribute to every relevant group.
    rows = stored["tools"]
    result["shared_rows"] = sum(len(row["delivery_groups"]) > 1 for row in rows)
    coverage = {}
    for group in (f"G{number:02}" for number in range(1, 19)):
        members = [row for row in rows if group in row["delivery_groups"]]
        receipts = {row["forge_verification"]["receipt"] for row in members
                    if row["forge_status"] != "not-migrated"}
        coverage[group] = {"rows": len(members), "receipts": len(receipts),
                           "statuses": dict(Counter(row["forge_status"] for row in members))}
    result["delivery_coverage"] = coverage
    return result


def publish(output: Path, inventory: dict) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    temp = tempfile.NamedTemporaryFile(dir=output.parent, prefix=".inventory-", delete=False,
                                       mode="w", encoding="utf-8", newline="\n")
    staging = Path(temp.name)
    try:
        with temp as stream:
            json.dump(inventory, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(staging, output)
    finally:
        staging.unlink(missing_ok=True)


def generate(output: Path, legacy_root: Path | None) -> dict:
    source = output.parent / "migration-status.json"
    if output == source or source.resolve() != source:
        raise ValueError("invalid status path")
    statuses = read_object(source) if source.exists() else {}
    if legacy_root is None:
        if not statuses:
            raise ValueError("refresh requires a nonempty migration-status.json")
        inventory = read_object(output)
    else:
        inventory = scan_legacy(legacy_root.resolve(strict=True))
    update_status(inventory, statuses, output.parent)
    publish(output, inventory)
    return inventory


def main() -> None:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--legacy-root", type=Path)
    mode.add_argument("--verify-index", action="store_true",
                      help="verify only the recorded overlay and its receipts, without updating any files")
    mode.add_argument("--refresh-status", action="store_true",
                      help="update only the local acceptance overlay without opening the old installation")
    parser.add_argument("--output", type=Path, default=ROOT / ".forge-local/migration-inventory.json")
    args = parser.parse_args()
    output = args.output.resolve()
    local = ROOT / ".forge-local"
    if (local.resolve() != local or not output.is_relative_to(local)
            or output.suffix != ".json" or "evidence" in output.relative_to(local).parts):
        parser.error("inventory must be a local JSON file outside the evidence directory")
    try:
        if args.verify_index:
            if args.output.absolute() != output:
                raise ValueError("indirect inventory path")
            print(json.dumps(verify_index(output), sort_keys=True))
            return
        inventory = generate(output, args.legacy_root)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))
    print(json.dumps({"inventory": str(output), **inventory["summary"]}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
