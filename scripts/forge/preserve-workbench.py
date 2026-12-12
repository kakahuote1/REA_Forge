"""Conserve editor documents in a private, inert, deduplicated archive.

This is not a cutover: no old code is imported, no launcher is changed,
no document is executed and no source, prior manifest or object is replaced.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import tempfile
import time

LOCAL = Path(__file__).resolve().parents[2] / ".forge-local"
SCOPES = {"projects", "templates", "generated", "common", "community", "apps",
          "trash", ".history", ".cas", ".journal", ".recipes", ".recore"}
MAX_BYTES = 32 * 1024 * 1024
MAX_FILE = 4 * 1024 * 1024
MAX_ENTRIES = 4096


def checked(path, directory=False):
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
            or (directory and not stat.S_ISDIR(info.st_mode))
            or (not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1))):
        raise ValueError("link or non-regular editor entry refused")
    return info


def directory(path, *, create=False):
    if (not path.is_absolute() or ".." in path.parts or path.anchor.startswith(("\\\\", "//"))
            or any(":" in part for part in path.parts[1:])):
        raise ValueError("requires a local absolute directory")
    for parent in reversed(path.parents):
        checked(parent, True)
    if create:
        path.mkdir(exist_ok=True)
    checked(path, True)
    if path.resolve(strict=True) != path:
        raise ValueError("indirect directory refused")


def stable_bytes(path, limit):
    directory(path.parent)
    before = checked(path)
    if before.st_size > limit:
        raise ValueError("entry size exceeds bound")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(opened, before):
            raise ValueError("file changed during open")
        body = stream.read(before.st_size + 1)
    after = checked(path)
    if (not os.path.samestat(after, before) or len(body) != before.st_size
            or before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns):
        raise ValueError("file changed while reading")
    return body


def sha(data):
    return hashlib.sha256(data).hexdigest()


def record_entry(name, folder):
    # Opt-in inert data only. Never follow a run's paths or read imports.
    if folder:
        return name == ".runs"
    return name == "tsconfig.json" or (
        name.startswith(".runs/") and name.count("/") == 1 and name.endswith(".json"))


def catalog(root, *, include_records=False):
    records, omitted, folders = {}, [], []
    count = total = 0
    deadline = time.monotonic() + 8

    def visit(parent, depth):
        nonlocal count, total
        if depth > 16:
            raise ValueError("editor tree too deep")
        directory(parent)
        with os.scandir(parent) as entries:
            for entry in entries:
                count += 1
                if count > MAX_ENTRIES or time.monotonic() > deadline:
                    raise ValueError("editor scan budget exceeded")
                path = Path(entry.path)
                name = path.relative_to(root).as_posix()
                if (depth == 0 and entry.name not in SCOPES
                        and not (include_records and entry.name in {".runs", "tsconfig.json"})):
                    omitted.append(name)
                    continue
                folder = entry.is_dir(follow_symlinks=False)
                if name.split("/", 1)[0] in {".runs", "tsconfig.json"} and not record_entry(name, folder):
                    raise ValueError("unexpected editor record layout")
                if entry.name in {".git", "node_modules"}:
                    omitted.append(name)
                    continue
                if folder:
                    folders.append(name)
                    visit(path, depth + 1)
                else:
                    data = stable_bytes(path, min(MAX_FILE, MAX_BYTES - total))
                    total += len(data)
                    records[name] = {"bytes": len(data), "sha256": sha(data)}
    visit(root, 0)
    if not SCOPES.issubset(folders):
        raise ValueError("not a complete editor library layout")
    return {"schema": 1, "files": records, "directories": sorted(folders),
            "omitted": sorted(omitted), "logical_bytes": total}


def validate_links(records, objects):
    history = drafts = 0
    for name, info in records.items():
        if name.startswith(".cas/sha256/") and name != ".cas/sha256/" + info["sha256"]:
            raise ValueError("misnamed content object")
        if not name.startswith((".history/", ".journal/")) or not name.endswith(".json"):
            continue
        meta = json.loads(stable_bytes(objects / info["sha256"], 256 * 1024))
        if not isinstance(meta, dict):
            raise ValueError("malformed editor metadata")
        sidecar = name[:-5] + ".content"
        if name.startswith(".journal/"):
            drafts += 1
            expected = meta.get("journal_sha256")
            target = sidecar
        else:
            history += 1
            expected = meta.get("cas_sha256")
            if expected is None:
                if sidecar not in records:
                    raise ValueError("missing historical content")
                continue
            target = ".cas/sha256/" + str(expected)
        if not isinstance(expected, str) or records.get(target, {}).get("sha256") != expected:
            raise ValueError("history or draft content unavailable")
    return history, drafts


def retain(directory_path, name, data):
    directory(directory_path)
    path = directory_path / name
    try:
        with path.open("xb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        created = True
    except FileExistsError:
        created = False
    if stable_bytes(path, max(len(data), 1)) != data:
        raise ValueError("retained object mismatch; existing bytes not replaced")
    return created


def preserve(source, output, *, include_records=False):
    if source.is_relative_to(output) or output.is_relative_to(source) or not output.is_relative_to(LOCAL):
        raise ValueError("requires separate private preservation storage")
    snapshot = catalog(source, include_records=include_records)
    directory(output, create=True)
    objects, manifests = output / "objects", output / "manifests"
    for store in (objects, manifests):
        directory(store, create=True)
    records = snapshot["files"]
    created = new_bytes = 0
    for name, info in records.items():
        data = stable_bytes(source / name, MAX_FILE)
        if sha(data) != info["sha256"] or len(data) != info["bytes"]:
            raise ValueError("source changed during preservation")
        if retain(objects, info["sha256"], data):
            created += 1
            new_bytes += len(data)
    history, drafts = validate_links(records, objects)
    if catalog(source, include_records=include_records) != snapshot:
        raise ValueError("source tree changed; no manifest published")
    content = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
    identity = sha(content)
    retain(manifests, identity + ".json", content)
    return {"snapshot": identity, "file_count": len(records), "logical_bytes": snapshot["logical_bytes"],
            "unique_objects": len({row["sha256"] for row in records.values()}),
            "new_objects": created, "new_bytes": new_bytes, "drafts": drafts,
            "history": history, "omitted_count": len(snapshot["omitted"]),
            "retirement_authorized": False}


def unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate manifest key")
        obj[key] = value
    return obj


def verified_plan(store, identity):
    if not re.fullmatch("[0-9a-f]{64}", identity):
        raise ValueError("expected a snapshot digest")
    data = stable_bytes(store / "manifests" / (identity + ".json"), MAX_FILE)
    if sha(data) != identity:
        raise ValueError("manifest digest mismatch")
    plan = json.loads(data, object_pairs_hook=unique_keys)
    if (not isinstance(plan, dict) or set(plan) != {"schema", "directories", "files", "omitted", "logical_bytes"}
            or type(plan["schema"]) is not int or plan["schema"] != 1
            or not isinstance(plan["files"], dict) or not isinstance(plan["directories"], list)
            or not isinstance(plan["omitted"], list)
            or any(not isinstance(item, str) for item in plan["omitted"])
            or sum(len(plan[key]) for key in ("files", "directories", "omitted")) > MAX_ENTRIES):
        raise ValueError("invalid snapshot schema")
    folders, files = plan["directories"], plan["files"]
    seen, parents = set(), set()
    for folder, names in ((True, folders), (False, files)):
        for name in names:
            if not isinstance(name, str):
                raise ValueError("invalid snapshot path")
            parts = name.split("/")
            if ((parts[0] not in SCOPES and not record_entry(name, folder))
                    or len(parts) > 17 or name.casefold() in seen
                    or (len(parts) > 1 and "/".join(parts[:-1]) not in parents)
                    or any(not p or p.endswith((" ", ".")) or p.casefold() in (".git", "node_modules")
                           or PureWindowsPath(p).is_reserved() or re.search(r'[\\:*?"<>|\x00-\x1f]', p)
                           for p in parts)):
                raise ValueError("invalid or ambiguous snapshot path")
            seen.add(name.casefold())
            if folder:
                parents.add(name)
    if not SCOPES.issubset(parents):
        raise ValueError("missing editor collections")
    total = 0
    for info in files.values():
        if (not isinstance(info, dict) or set(info) != {"bytes", "sha256"} or type(info["bytes"]) is not int
                or not 0 <= info["bytes"] <= MAX_FILE or not isinstance(info["sha256"], str)
                or not re.fullmatch("[0-9a-f]{64}", info["sha256"])):
            raise ValueError("invalid snapshot entry")
        total += info["bytes"]
    if type(plan["logical_bytes"]) is not int or total > MAX_BYTES or total != plan["logical_bytes"]:
        raise ValueError("snapshot byte budget mismatch")
    return plan


def read_object(objects, info):
    body = stable_bytes(objects / info["sha256"], info["bytes"])
    if len(body) != info["bytes"] or sha(body) != info["sha256"]:
        raise ValueError("object content mismatch")
    return body


def history_index(store, identity):
    """Read-only lookup table. Metadata never selects any filesystem path."""
    plan = verified_plan(store, identity)
    files = plan["files"]
    objects = store / "objects"
    rows, unique = [], set()
    for name, info in files.items():
        if not name.startswith(".history/") or not name.endswith(".json"):
            continue
        if info["bytes"] > 256 * 1024:
            raise ValueError("oversized editor history record")
        meta = json.loads(read_object(objects, info), object_pairs_hook=unique_keys)
        if not isinstance(meta, dict):
            raise ValueError("invalid history metadata")
        path, version = meta.get("relative_path"), meta.get("history_id")
        digest, size = meta.get("sha256"), meta.get("size")
        if (not isinstance(path, str) or not isinstance(version, str) or not version
                or "/" in version or name != ".history/" + path + "/" + version + ".json"
                or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)
                or type(size) is not int or not 0 <= size <= MAX_FILE):
            raise ValueError("history does not match its archived location")
        sidecar = files.get(name[:-5] + ".content")
        cas = meta.get("cas_sha256")
        entry = {"sha256": digest, "bytes": size}
        if ((sidecar is not None and sidecar != entry)
                or (cas is None and sidecar is None)
                or (cas is not None and (cas != digest or files.get(".cas/sha256/" + digest) != entry))):
            raise ValueError("history content or size mismatch")
        if digest not in unique:
            read_object(objects, entry)
            unique.add(digest)
        rows.append({"file": path, "version": version, **entry, "cas": cas is not None})
    return sorted(rows, key=lambda row: (row["file"], row["version"]))


def inspect_history(store, identity, file=None):
    rows = history_index(store, identity)
    if file is not None:
        entries = [{k: row[k] for k in ("version", "bytes", "sha256")} for row in rows if row["file"] == file]
        if not entries:
            raise ValueError("no history for this exact relative path")
        return {"snapshot": identity, "versions": entries}
    return {"snapshot": identity, "history": len(rows),
            "documents": len({row["file"] for row in rows}),
            "distinct_contents": len({row["sha256"] for row in rows}),
            "sidecar_only": sum(not row["cas"] for row in rows),
            "retirement_authorized": False}


def export_version(store, identity, file, version):
    """Materialize one inert copy for review, never a live document."""
    if not store.is_relative_to(LOCAL) or not file or not version:
        raise ValueError("requires private storage and an exact document and version")
    items = inspect_history(store, identity, file)["versions"]
    entry = next((item for item in items if item["version"] == version), None)
    if entry is None:
        raise ValueError("unknown document version")
    body = read_object(store / "objects", entry)
    review = store / "review"
    directory(review, create=True)
    name = entry["sha256"] + ".txt"
    created = retain(review, name, body)
    return {"snapshot": identity, "sha256": entry["sha256"], "bytes": len(body),
            "review_copy": "review/" + name, "created": created, "retirement_authorized": False}


def compare(source, store, identity, *, include_records=False):
    """Check current selected files and archive objects without writing either tree."""
    if not store.is_relative_to(LOCAL) or source.is_relative_to(store) or store.is_relative_to(source):
        raise ValueError("requires separate private preservation storage")
    saved = verified_plan(store, identity)
    live = catalog(source, include_records=include_records)
    objects = store / "objects"
    checked_objects = set()
    for info in saved["files"].values():
        key = info["sha256"], info["bytes"]
        if key not in checked_objects:
            read_object(objects, info)
            checked_objects.add(key)
    history, drafts = validate_links(saved["files"], objects)
    if catalog(source, include_records=include_records) != live:
        raise ValueError("source changed during comparison")
    before, after = saved["files"], live["files"]
    delta = {"files_changed": sum(before[name] != after[name] for name in before.keys() & after.keys())}
    for field, label in (("files", "files"), ("directories", "directories"), ("omitted", "omissions")):
        prior, current = set(saved[field]), set(live[field])
        delta[label + "_added"] = len(current - prior)
        delta[label + "_missing"] = len(prior - current)
    return {**delta, "matches_selected": saved == live, "snapshot": identity,
            "include_records": include_records, "source_files": len(after),
            "source_bytes": live["logical_bytes"], "omitted_count": len(live["omitted"]),
            "objects_checked": len(checked_objects), "history": history, "drafts": drafts,
            "retirement_authorized": False}


def restore_fresh(store, identity, target):
    """Materialize the selected snapshot only in a new private directory."""
    if (not target.is_relative_to(LOCAL) or not store.is_relative_to(LOCAL)
            or target.is_relative_to(store) or store.is_relative_to(target)):
        raise ValueError("requires disjoint private directories")
    directory(target.parent)
    plan = verified_plan(store, identity)
    objects = store / "objects"
    target.mkdir()
    for folder in plan["directories"]:
        (target / folder).mkdir()
    for name, info in plan["files"].items():
        body = read_object(objects, info)
        with (target / name).open("xb") as stream:
            stream.write(body)
    return plan


def verify_restored(store, identity, target, plan):
    if catalog(target, include_records=True) != {**plan, "omitted": []}:
        raise ValueError("reconstructed library does not match")
    history, drafts = validate_links(plan["files"], store / "objects")
    return {"snapshot": identity, "file_count": len(plan["files"]), "logical_bytes": plan["logical_bytes"],
            "directories": len(plan["directories"]), "omitted_count": len(plan["omitted"]),
            "unique_objects": len({info["sha256"] for info in plan["files"].values()}),
            "history": history, "drafts": drafts, "retirement_authorized": False}


def rehearse(store, identity, scratch):
    """Restore into fresh private scratch and verify it without reading the source."""
    if not scratch.is_relative_to(LOCAL) or not store.is_relative_to(LOCAL):
        raise ValueError("private directories required")
    directory(scratch)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="editor-restore-") as temp:
        target = Path(temp) / "documents"
        plan = restore_fresh(store, identity, target)
        result = verify_restored(store, identity, target, plan)
    if Path(temp).exists():
        raise ValueError("unexpected retained restore tree")
    return {**result, "temporary_tree_released": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--scripts", type=Path)
    mode.add_argument("--history", metavar="SNAPSHOT_SHA256",
                      help="validate archived versions and report counts without reading original files")
    parser.add_argument("--document", help="with --history, list version IDs and digests for one exact relative path")
    parser.add_argument("--export-version", metavar="ID",
                        help="with --history and --document, save a private, non-overwriting .txt review copy")
    parser.add_argument("--compare", metavar="SNAPSHOT_SHA256",
                        help="read only: check selected documents against a trusted snapshot")
    parser.add_argument("--include-records", action="store_true",
                        help="also retain top-level .runs/*.json and tsconfig.json as inert private files")
    mode.add_argument("--rehearse", metavar="SNAPSHOT_SHA256",
                      help="temporarily reconstruct and verify one archive, without reading the source")
    args = parser.parse_args()
    if args.document is not None and args.history is None:
        parser.error("--document requires --history")
    if args.export_version is not None and not args.document:
        parser.error("--export-version requires --history and --document")
    if args.include_records and not args.scripts:
        parser.error("--include-records requires --scripts")
    if args.compare is not None and not args.scripts:
        parser.error("--compare requires --scripts")
    if args.scripts and (args.scripts.name != "scripts" or args.scripts.parent.name != "workbench"):
        parser.error("specify the workbench/scripts directory")
    try:
        store = LOCAL / "workbench-preserved"
        if args.export_version is not None:
            result = export_version(store, args.history, args.document, args.export_version)
        elif args.history is not None:
            result = inspect_history(store, args.history, args.document)
        elif args.rehearse is not None:
            directory(LOCAL / "tmp", create=True)
            result = rehearse(store, args.rehearse, LOCAL / "tmp")
        elif args.compare is not None:
            result = compare(args.scripts, store, args.compare, include_records=args.include_records)
        else:
            result = preserve(args.scripts, store, include_records=args.include_records)
    except (ValueError, OSError, RecursionError) as error:
        parser.error("snapshot not confirmed: " + (str(error) if type(error) is ValueError else type(error).__name__))
    print(json.dumps(result))
    if result.get("matches_selected") is False:
        raise SystemExit(1)
