# Local distribution and shared ownership

Forge is a private local distribution of REA. The upstream npm package metadata
remains for compatibility; it is not a delivery channel for these extensions.
`binary_session` and `doctor` identify this distribution as `forge-local`.
Use package version, actual public launcher path and live catalog digest
together. A matching version alone does not establish the same build.

Production setup registers the current Node executable plus the package's public
`scripts/rea.mjs` launcher and `mcp`, independently of cwd, shell PATH or an
inherited npm/bun invocation. It retains REA's scoped plans, client backup,
readback, idempotence and separate client approval behavior. Production doctor
does not count an upstream package-runner registration as this local build.
Setup of daily clients remains a reviewed cutover, not a side effect of building.
On Codex, preserve the operator's `enabled_tools`, `disabled_tools`, per-tool
settings and default approval mode across launcher updates. An empty allowlist
must stay empty. Older packages (including `6d23f1c`) predate this check:
do not reapply their setup over a scoped entry. Check the effective client
tool list separately from the full server catalog.

For a no-write review, run `node scripts/forge/verify-setup-preview.mjs` with
the local build available. It checks the planner with a disposable client
configuration and an existing backup. This does not register an MCP, certify
the active client, or change the user's approval policy.

### Check a staged release

Use the checkout's pinned Node and installed dependencies. From the checkout,
pass the directory ID of an already unpacked local candidate to both verifiers:

```sh
node scripts/forge/verify-install-local.mjs --release b57b3b3
node scripts/forge/verify-baseline.mjs --release b57b3b3
```

Use exactly 7 or 40 lowercase hexadecimal characters. The ID selects
`.forge-local/releases/<commit-id>/package` and is not proof of provenance.
Verify the artifact against its build receipt first. A missing release fails
without falling back to the checkout. Omitting the option tests the checkout.

For an independent installation, replace `--release <id>` with
`--installed <id> <absolute-releases-directory>` in either command. Use
the pinned runtime. The directory must be outside the checkout; the
verifier checks `<id>/package`, its launcher, catalog and direct dependencies.
This checks location, not authenticity. The CLI and server run from the
selected installation; the verification harness itself lives in the checkout.

Windows offline PCAP inspection requires absolute paths to the selected
`REA_TSHARK_COMMAND` and `REA_CAPINFOS_COMMAND` binaries. Supply them to setup
and the install check. Missing or blank settings do not copy the caller's
PATH. For APK metadata, check the registered JADX JAR and JDK separately;
signature verification alone does not establish package metadata.

The install check uses a disposable home to verify the actual launcher,
installed skill files, backup contents and a second plan with no changes.
It restores the disposable client's original configuration and reads it back.
The baseline check runs CLI and stdio from a temporary directory, compares the
live tool names with the packaged catalog and contracts, then reads a generated
ZIP and checks cleanup. It does not exercise device actions, replace
`--forge-readiness`, or verify a running daily client. Compare `catalog_sha256`
across the two reports; it hashes the file, not the protocol's catalog digest.

The existing agent verifier accepts optional Chinese planning cases via
`REA_AGENT_EVAL_SCENARIOS`: `forge-zh-pe`, `forge-zh-jar`, `forge-zh-dotnet`,
`forge-zh-apk`, `forge-zh-pcap`, `forge-zh-device`, `forge-zh-guest` and
`forge-zh-model`. They are excluded by default. The last three require a
deferral, not a fallback. A plan is not a tool receipt. These checks grade the
transcript; they are not runtime isolation. Running the agent verifier still
requires a fresh build and a live client. For offline checks use only
`tests/evaluation/model-evals/forgeRouteScenarios.test.ts` and synthetic events.

The authored and packaged skill share one managed inventory. Setup binds only
launcher placeholders in `references/forge-local.md`, recording the actual
Node/launcher prefix in the operator's installed skill. It records no provider
configuration contents or credentials. Doctor compares those bound bytes;
moving the build makes the binding stale. Portable conformance commits to the
package templates, while local installation freshness also verifies the bound
reference. This distinction keeps machine paths out of public generated assets.
The generator rejects upstream npm recovery commands in Forge instructions.

The four static families operate through owned no-UI workers and explicit input,
output and backup identities. They do not borrow/save/close a human GUI or run
the input as a program. Their current native receipts cover originals, actual
readback, cancellation and owned cleanup. The bundled
`references/shared-ownership.md` defines the same ownership rules for future
guest and agent integrations: borrowed user sessions stay intact, persisted
intent is distinct from observed readiness, and important destructive management
still requires individual confirmation. This guidance does not itself implement
the later host/guest enforcement or certify an unintegrated persistent service.
