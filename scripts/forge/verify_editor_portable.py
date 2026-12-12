"""Check a private Lite XL 2.1.8 package. Optional first publication on Windows; no GUI."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
archive = runpy.run_path(str(HERE / "preserve-workbench.py"))
stable_bytes, sha, directory = (archive[key] for key in ("stable_bytes", "sha", "directory"))
PROFILE = HERE.parents[1] / "bridge/forge/workbench/lite-xl"
EDITOR = "runtime/lite-xl"
# Reviewed distribution members, not a recursive copy of an existing installation.
MODULES = """
colors/default colors/fall colors/summer colors/textadept core/bit core/command
core/commands/command core/commands/core core/commands/dialog core/commands/doc
core/commands/files core/commands/findreplace core/commands/log core/commands/root
core/commands/statusbar core/commandview core/common core/config core/contextmenu
core/dirwatch core/doc/highlighter core/doc/init core/doc/search core/doc/translate
core/docview core/emptyview core/ime core/init core/keymap-macos core/keymap core/logview
core/modkeys-generic core/modkeys-macos core/nagview core/node core/object core/process
core/regex core/rootview core/scrollbar core/start core/statusview core/strict core/style
core/syntax core/titleview core/tokenizer core/utf8string core/view dirmonitor globals
plugins/autocomplete plugins/autoreload plugins/contextmenu plugins/detectindent
plugins/drawwhitespace plugins/language_c plugins/language_cpp plugins/language_css
plugins/language_html plugins/language_js plugins/language_lua plugins/language_md
plugins/language_python plugins/language_ts plugins/language_xml plugins/lineguide
plugins/linewrapping plugins/macro plugins/projectsearch plugins/quote plugins/reflow
plugins/scale plugins/tabularize plugins/toolbarview plugins/treeview plugins/trimwhitespace
plugins/workspace process regex renderer string system utf8extra
""".split()
RUNTIME_FILES = (
    "docs/licenses/Lite-XL-MIT.txt", "docs/licenses/Noto-Sans-CJK-OFL-1.1.txt",
    f"{EDITOR}/lite-xl.exe", f"{EDITOR}/doc/licenses.md",
    *(f"{EDITOR}/data/fonts/{name}" for name in
      ("FiraSans-Regular.ttf", "JetBrainsMono-Regular.ttf", "icons.ttf", "NotoSansCJKsc-Regular.otf")),
    *(f"{EDITOR}/data/{module}.lua" for module in MODULES),
)


def inputs(root, expected):
    blob = stable_bytes(root / "config/release-manifest.json", 2 * 1024 * 1024)
    if sha(blob) != expected:
        raise ValueError("release manifest digest mismatch")
    doc = json.loads(blob, object_pairs_hook=archive["unique_keys"])
    if (not isinstance(doc, dict) or doc.get("schema_version") != 2 or not isinstance(doc.get("files"), list)
            or len(doc["files"]) > 10000 or doc.get("file_count") != len(doc["files"])):
        raise ValueError("unexpected release manifest")
    selected = {}
    for row in doc["files"]:
        if not isinstance(row, dict) or not isinstance(row.get("path"), str):
            raise ValueError("invalid release entry")
        name = row["path"]
        if name not in RUNTIME_FILES:
            continue
        if (name in selected or type(row.get("size")) is not int or not 0 < row["size"] <= 20*1024*1024
                or not isinstance(row.get("sha256"), str) or not re.fullmatch("[a-f0-9]{64}", row["sha256"])):
            raise ValueError("ambiguous runtime member")
        selected[name] = (row["size"], row["sha256"])
    if set(selected) != set(RUNTIME_FILES) or sum(size for size, _ in selected.values()) > 32*1024*1024:
        raise ValueError("incomplete or oversized runtime set")
    return selected


def copy_verified(source, target, expected):
    size, digest = expected
    data = stable_bytes(source, size)
    if len(data) != size or sha(data) != digest:
        raise ValueError("runtime member drift")
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as out:
        out.write(data)


def verify_package(package, expected):
    wanted = set(expected)
    folders = {parent for name in expected for parent in Path(name).parents if parent != Path(".")}

    def visit(here):
        directory(here)
        for path in here.iterdir():
            relative = path.relative_to(package)
            if relative in folders:
                folders.remove(relative)
                visit(path)
            elif relative.as_posix() in wanted:
                name = relative.as_posix()
                wanted.remove(name)
                size, digest = expected[name]
                if sha(stable_bytes(path, size)) != digest:
                    raise ValueError("changed portable file")
            else:
                raise ValueError("unexpected portable entry")
    visit(package)
    if wanted or folders:
        raise ValueError("incomplete portable layout")


def native_probe(editor, documents, plan):
    sample = next(((name, info) for name, info in plan["files"].items()
                   if name.startswith(("projects/", "common/", "templates/", "apps/"))
                   and name.lower().endswith((".md", ".txt", ".js", ".ts"))
                   and 0 < info["bytes"] <= 64 * 1024), None)
    if sample is None:
        raise ValueError("no bounded document for the native read check")
    name, info = sample
    body = stable_bytes(documents / name, info["bytes"])
    if sha(body) != info["sha256"]:
        raise ValueError("changed staged document")
    texlua = shutil.which("texlua")
    if not texlua:
        raise ValueError("texlua unavailable")
    # Standalone cwd; neither the old tree nor a restored project is a module search root.
    check = subprocess.run([texlua, str(HERE / "test_editor_native.lua"),
                            str(editor / "data"), str(editor / "user"), "--document-hex"],
                           cwd=editor.parent.parent, input=body.hex().encode("ascii"), timeout=10, capture_output=True,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if check.returncode or b"PASS: staged document loaded" not in check.stdout:
        raise ValueError("headless editor checks failed")
    return {"native_checks": check.stdout.count(b"PASS:"), "document_bytes": len(body),
            "document_sha256": info["sha256"], "native_rendering": False}


def rehearse(root, digest, store, snapshot, scratch, probe=native_probe, *, publish=False):
    if publish:
        # Windows rename fails even for an empty existing directory. POSIX can replace it.
        if os.name != "nt":
            raise ValueError("publication requires Windows no-replace rename")
        destination = scratch.parent / "editor"
        if scratch != archive["LOCAL"] / "tmp" or os.path.lexists(destination):
            raise ValueError("expected private tmp and a new editor destination")
    if not scratch.is_relative_to(archive["LOCAL"]) or root.is_relative_to(scratch) or scratch.is_relative_to(root):
        raise ValueError("use separate private scratch")
    directory(scratch)
    digest = digest.lower()
    expected = inputs(root, digest)
    runtime_bytes = sum(size for size, _ in expected.values())
    with tempfile.TemporaryDirectory(dir=scratch, prefix="editor-portable-") as temp:
        bundle = Path(temp) / "editor"
        package, documents = bundle / "portable", bundle / "documents"
        editor = package / EDITOR
        for name, identity in expected.items():
            copy_verified(root / name, package / name, identity)
        for name in ("init.lua", "plugins/forge_editor.lua"):
            source = PROFILE / name
            data = stable_bytes(source, 256*1024)
            target = editor / "user" / name
            target.parent.mkdir(exist_ok=True, parents=True)
            with target.open("xb") as out:
                out.write(data)
            expected[target.relative_to(package).as_posix()] = (len(data), sha(data))
        verify_package(package, expected)
        # Nothing under "documents" can be a startup, plugin, or user configuration path.
        plan = archive["restore_fresh"](store, snapshot, documents)
        observations = probe(editor, documents, plan)
        verify_package(package, expected)
        library = archive["verify_restored"](store, snapshot, documents, plan)
        if sha(stable_bytes(root / "config/release-manifest.json", 2*1024*1024)) != digest:
            raise ValueError("release changed during rehearsal")
        if publish:
            directory(bundle)
            if set(bundle.iterdir()) != {package, documents}:
                raise ValueError("unexpected editor bundle entry")
            # Opening even a subfolder as a project may evaluate this file.
            if any(Path(name).name.casefold() == ".lite_project.lua" for name in plan["files"]):
                raise ValueError("archive includes project startup code")
            bundle.rename(destination)
    if Path(temp).exists():
        raise ValueError("portable scratch not released")
    return {"release": digest, "runtime_files": len(RUNTIME_FILES), "runtime_bytes": runtime_bytes,
            "layout_sha256": sha(json.dumps(expected, sort_keys=True, separators=(",", ":")).encode()),
            "library": library, "checks": observations, "temporary_tree_released": True,
            "deployed": publish, "retirement_authorized": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--distribution", required=True, type=Path)
    parser.add_argument("--release-sha256", required=True)
    parser.add_argument("--snapshot", required=True)
    parser.add_argument("--publish-editor", action="store_true",
                        help="retain the verified offline package under .forge-local/editor only if absent")
    args = parser.parse_args()
    try:
        local = archive["LOCAL"]
        directory(local / "tmp", create=True)
        report = rehearse(args.distribution, args.release_sha256, local / "workbench-preserved",
                          args.snapshot, local / "tmp", publish=args.publish_editor)
    except (ValueError, OSError, subprocess.TimeoutExpired, RecursionError) as error:
        parser.error(str(error) if type(error) is ValueError else type(error).__name__)
    print(json.dumps(report))
