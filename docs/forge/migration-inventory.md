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
