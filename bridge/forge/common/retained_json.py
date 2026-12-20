"""Opt-in comparison with a fresh file; historical reads never require the input."""
import hashlib
import json
import os
from pathlib import Path
import sys

from .paths import CONFIG_PATH, PRIVATE_ROOT
from .static_files import bounded_file, pinned, sha256_file

def request_scratch(request: Path, family: str) -> Path:
    # OwnedStaticHelper removes this directory after all its children exit.
    owner = request.parent
    if (request.name != "request.json" or owner.parent != PRIVATE_ROOT / "tmp"
            or not owner.name.startswith(f"forge-{family}-request-")
            or CONFIG_PATH != owner / "configuration.json"
            or request.resolve(strict=True) != request or not request.is_file()
            or CONFIG_PATH.resolve(strict=True) != CONFIG_PATH or not CONFIG_PATH.is_file()):
        raise ValueError(f"{family} requires its own private request directory")
    return owner


# Page selection changes delivery only. Timeout is the only analysis option on
# forge_verify_apk. Neither tool has side inputs such as dependency directories.
ENGINES = {
    "forge_inspect_pe": (("pefile",), ("pe/worker.py", "pe/structure.py")),
    "forge_verify_apk": (("java", "apksigner"), ("android_build/worker.py", "android_build/signing_ops.py",
                                                  "android_build/project_ops.py", "android_build/project_files.py")),
}


def analysis_binding(operation: str, selected: dict, parameters: dict) -> dict:
    root = Path(__file__).resolve().parents[1]
    _, files = ENGINES[operation]
    config = json.dumps(selected, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":"))
    return {"operation": operation, "parameters": parameters,
            "config_sha256": hashlib.sha256(config.encode()).hexdigest(),
            "runtime": sys.version, "python_sha256": sha256_file(Path(sys.executable)),
            "reader": [sha256_file(root / name) for name in (*files, "common/retained_json.py", "common/static_files.py")]}


def check_current(record: dict, operation: str, selected: dict, request: dict, parameters: dict) -> None:
    if not isinstance(selected, dict):
        raise ValueError("current analysis configuration missing")
    binding = record.get("analysis_binding")
    if not isinstance(binding, dict) or binding.get("operation") != operation:
        raise ValueError("historical only: no matching analysis binding; request fresh analysis")
    if binding != analysis_binding(operation, selected, parameters):
        raise ValueError("analysis parameters, configuration or reader changed; request fresh analysis")
    try:
        for name in ENGINES[operation][0]:
            pinned(selected, name)
        target = record["target"]
        path = bounded_file(request["path"], 256 * 1024 * 1024)
        if path != Path(target["path"]) or not any(
            path.is_relative_to(Path(root).resolve(strict=True)) for root in selected["input_roots"]
        ):
            raise ValueError("input path does not match the admitted original")
        before = path.stat()
        if before.st_size != target["size_bytes"] or sha256_file(path) != target["sha256"]:
            raise ValueError("input changed; request fresh analysis")
        after = path.stat()
        if not os.path.samestat(before, after) or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ):
            raise ValueError("input changed during verification")
    except (FileNotFoundError, NotADirectoryError) as cause:
        raise ValueError("input, engine or configured root missing; current match unavailable") from cause
