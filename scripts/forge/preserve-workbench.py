"""Conserve editor documents in a private, inert, deduplicated archive.

This is not a cutover: no old code is imported, no launcher is changed,
no document is executed and no source, prior manifest or object is replaced.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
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


def catalog(root):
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
                if (depth == 0 and entry.name not in SCOPES) or entry.name in {".git", "node_modules"}:
                    omitted.append(name)
                    continue
                if entry.is_dir(follow_symlinks=False):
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


def preserve(source, output):
    if source.is_relative_to(output) or output.is_relative_to(source) or not output.is_relative_to(LOCAL):
        raise ValueError("requires separate private preservation storage")
    snapshot = catalog(source)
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
    if catalog(source) != snapshot:
        raise ValueError("source tree changed; no manifest published")
    content = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
    identity = sha(content)
    retain(manifests, identity + ".json", content)
    return {"snapshot": identity, "file_count": len(records), "logical_bytes": snapshot["logical_bytes"],
            "unique_objects": len({row["sha256"] for row in records.values()}),
            "new_objects": created, "new_bytes": new_bytes, "drafts": drafts,
            "history": history, "omitted_count": len(snapshot["omitted"]),
            "retirement_authorized": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scripts", type=Path, required=True)
    args = parser.parse_args()
    if args.scripts.name != "scripts" or args.scripts.parent.name != "workbench":
        parser.error("specify the workbench/scripts directory")
    try:
        result = preserve(args.scripts, LOCAL / "workbench-preserved")
    except (ValueError, OSError, RecursionError) as error:
        parser.error("snapshot not confirmed: " + (str(error) if type(error) is ValueError else type(error).__name__))
    print(json.dumps(result))
