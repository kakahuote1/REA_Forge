# Local migration inventory

The inventory separates observations about the old installation from the scope
covered by stored acceptance receipts. Neither is a live readiness check or an
authorization to delete files. Keep the ledger and all generated files private.

With Python 3.11 or later, use `python scripts/forge/inventory-legacy.py --legacy-root PATH`
for the initial release scan. Use `--refresh-status` instead of `--legacy-root PATH`
to update the existing inventory without opening any legacy file or launching a
provider. The latter leaves the initial `generated_at` and artifact observations
unchanged. Check `status_refreshed_at` for the overlay time.

The default inventory is `.forge-local/migration-inventory.json`. Its sibling
`migration-status.json` maps release adapter IDs to evidence records. For example:

```json
{
  "re_cfr": {
    "status": "partial",
    "receipt": "evidence/example.json",
    "required_checks": ["readback"],
    "coverage": "Readback only"
  },
  "re_vm_apipost": {"status": "not-migrated", "remaining": "Not tested"}
}
```

Use exact release IDs. For existing ledgers, add the named checks to every
evidence-bearing record before refreshing. Use a new receipt filename for a
new run. A receipt must have `status: passed` and a nonempty object of strictly
true checks, including all the named checks. For older receipts that store
measured data instead of booleans, first review the actual results against
the acceptance criteria. Pin the exact file in `receipt_sha256` and enumerate
the nonempty object or array fields in `reviewed_measurements` on each record.
False, numeric, or empty results cannot be accepted this way. A changed digest for the same
indexed receipt, an unknown ID, or a missing receipt aborts publication.
Only the primary receipt is counted. Historical references are provenance only.

`verified` (also the legacy default for evidence records) means verified within
the stated scope. Local-test, native-reader, host-subset, partial and
not-inference-verified statuses remain distinct. Missing rows default to
`not-migrated`. Counts are per release adapter, not per independently tested tool.

Run `python -B -I scripts/forge/test_inventory_legacy.py` for the offline checks.
Use `python -B -I scripts/forge/inventory-legacy.py --verify-index` to check the
stored status overlay and primary receipt pins without publishing anything or
opening an old installation. This is an internal consistency check, not a
fresh engine run, a source audit or a live client attestation.
The read-only report includes `delivery_coverage` for G01 through G18. It
counts rows by status and distinct primary receipts within each group.
`shared_rows` counts records mapped to multiple groups: do not sum group
counts to obtain release totals. A zero-row group has no legacy release rows,
not necessarily no work or evidence. A mapping mismatch requires review;
no group passes from these counts alone.

## Preserve human editor data separately

Lite XL can load and consume a saved workspace as executable Lua. Keep this
state separate from the script library. With the editor closed, run
`python -B -I scripts/forge/preserve-workbench.py --workspace-state <absolute-workbench/lite-xl-user/ws>`.
This reads only direct, regular workspace files named `<project>-<number>`,
uses the same private object store, and emits a distinct manifest digest.
It does not execute the bytes, open referenced files or activate the state.

Use `--verify-workspace <digest>` instead of the source option to verify
all of those archived objects without the original directory. To inspect
a known file, append `--review-workspace <exact-basename>`. This creates a
non-overwriting, digest-named `.txt` in the private review directory.
Review as data only. Never copy it into the editor's active `ws` directory.
The recovery state may contain private text; it is not proof of unsaved work
or permission to remove the old profile.

`python -B -I scripts/forge/preserve-workbench.py --scripts <absolute-workbench-scripts-directory>`
reads only the named editor collections, metadata, content store, trash,
drafts and version history. It stores opaque SHA-256 objects and a relative
path manifest in the ignored `.forge-local/workbench-preserved` directory.
Keep this directory private. This is a point-in-time archive, not an active
workspace, a client registration or permission to retire the original.

The command refuses redirected paths, hard-linked files, overlapping roots,
oversized trees, broken history/draft references and changed sources. It reads
each retained object back and repeats inventory before publishing the manifest.
History and draft links are checked against the selected source bytes before
writing objects, so invalid metadata alone does not grow the archive.
Publication, comparison, restore checks and version lookup share the same
history validation: location, version ID, sizes, digests, duplicate JSON keys
and both content representations must agree. Records missing these fields
cannot establish recoverability. A failed check leaves old archives intact.
Existing objects are never overwritten. After interruption, keep any unmatched
object for inspection; only a verified manifest represents a complete snapshot.
Each file is limited to 4 MiB, each tree to 32 MiB and 4096 entries. Unselected
top-level items (including run records, imports and TypeScript configuration)
and nested dependency or Git directories remain with their original owner.
For a private evidence snapshot, append `--include-records` to the
`--scripts` command. This also retains the original bytes of `tsconfig.json`
and direct `.runs/*.json` files if present. Unexpected run subdirectories or
non-JSON files stop this mode. No referenced path is followed and no config
is activated. Keep the resulting snapshot local; it can include user data.
Imports and installed packages remain outside both modes.
To compare the current selection with a previously retained snapshot without
writing anything, use the same `--scripts` and record options and append
`--compare <snapshot-sha256>`. This checks stored objects, history references,
two source inventories and counts added, changed or missing entries without
printing user paths. Exit 0 means the selected bytes and omission names match;
1 indicates drift; 2 indicates an invalid comparison. Skipped contents are
not inspected. A match does not authorize cleanup or establish current use.
An archive does not clear those dependencies. Use
`python -B -I scripts/forge/preserve-workbench.py --rehearse <snapshot-sha256>`
to independently check a known snapshot ID. This reconstructs the selected
files and empty folders in new private scratch, verifies the reconstructed
tree and history/draft links, and releases only that scratch. It does not
read the old workspace, launch scripts or replace an existing library.
The snapshot ID must come from a trusted record, not directory discovery.
With `--history <snapshot-sha256>` instead, check version IDs and document
paths against metadata locations, sizes, content references and actual stored
bytes. The default is a count-only report; append `--document <relative-path>`
for version IDs, byte lengths and SHA-256 object identities of one exact
document. This is read-only and does not print document contents. A repeated
content digest can legitimately appear in more than one saved version.

If the original library is unavailable, append `--list-documents` to
`--history <snapshot-sha256>` to find relative filenames locally. Keep this
output private. This lists visible .js, .ts, .md and .txt documents in the six
editor libraries. Use `--offset` (initially 0) and `--limit` (1–100, default
50) and continue with `next_offset` until null. A version count can be zero;
`current` means a file entry exists in this snapshot, not that the live file
is present or that the current bytes have been checked.

Only if a separate review copy is needed, use `--history <snapshot-sha256>
--document <exact-relative-path>` with **one** of these options:

- `--export-current` for the current copy in that snapshot of a listed
  document. It never substitutes a historical version or reads the live file.
- `--export-version <exact-id>` for one specific historical version, even
  if no current copy remains.

Both check the requested bytes and write them without conversion,
under `.forge-local/workbench-preserved/review/<sha256>.txt`. The name never
comes from a document path. An identical copy is reused, a different file
at the same destination stops the operation, and nothing is opened, applied
or overwritten. Review copies are private and persist across checks.

Skipped items are still outside the guarantee. Use
`python -B -I scripts/forge/test_preserve_workbench.py` for synthetic checks.
The separate headless layout fixture is `texlua scripts/forge/test_editor_layout.lua`;
it exercises mock font metrics and does not launch Lite XL.
Use `texlua scripts/forge/test_editor_native.lua <trusted-lite-xl-data-directory>`
to test the installed Lua layout, tree, menu, and log classes on a synthetic
project with no window. This intentionally loads code from that trusted
distribution, not the user profile or project. It also runs the native
path-selection code with simulated Windows paths and the native document
loader and saver against memory streams. This characterizes stock Lite XL
2.1.8 newline behavior. It does not verify native rendering or disk writes.

### Rehearse the portable offline editor

With a trusted, previously reviewed local distribution and its independently
recorded release-manifest digest, use
`python -B -I scripts/forge/verify_editor_portable.py --distribution <absolute-root> --release-sha256 <digest> --snapshot <snapshot-sha256>`.
The verifier uses the existing private archive, a fixed list of Lite XL
2.1.8 files (including fonts and notices), and only the two Forge profile
files. No installed user profile, session, or external plugin is copied.
The distribution root must contain `config/release-manifest.json` (schema 2)
and `runtime/lite-xl`. Never trust a new digest obtained from an unreviewed
distribution: the headless test loads the selected Lua sources in texlua.

Only the rehearsal reads the distribution. The native class checks use a
fresh working directory, the staged data and profile, and a small archived
document as opaque input to an in-memory load/save check. Documents never
enter the Lua search path. The package is checked before and after, the
reconstructed library is checked against its snapshot, and only private
temporary copies are released. By default it does not deploy a package, run
the editor executable, test its GUI or authorize retirement. Synthetic
failure cases: `python -B -I scripts/forge/test_editor_portable.py`.

On Windows, add `--publish-editor` to retain the verified bundle at
`.forge-local/editor` after the checks pass. It requires a new destination:
it neither updates nor merges a previously published copy. Even an empty
directory created during verification blocks publication. Libraries with
a `.lite_project.lua` startup file are not eligible. No shortcut, file
association, background service or user preference is installed.

To use the offline copy, open `portable/runtime/lite-xl/lite-xl.exe` in that
directory and use `Ctrl+Shift+C` (**Change Project Folder**) to select
`.forge-local/editor/documents`. Edits to these copies are
independent of the archive and original files. This provides an editor,
not a connected device or a replacement for the original services.

With FontTools and texlua available,
`python -B -I scripts/forge/test_editor_fonts.py --fonts <lite-xl-data-fonts>`
checks glyph coverage and reruns that fixture using the local Fira Sans and
Noto CJK advance tables. The measurements exclude kerning, hinting, actual
window rendering and arbitrary characters in user filenames.
