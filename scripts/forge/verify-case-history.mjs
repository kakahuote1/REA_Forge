/** Validate retained case ownership only. Never open a transport or execute an input. */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, realpath, stat } from "node:fs/promises";
import { isAbsolute, join, relative, win32 } from "node:path";

const root = process.env.REA_FORGE_DATA_ROOT;
assert.ok(root && isAbsolute(root), "Select the private Forge data root");
const evidence = join(root, "evidence");
const [foundation, boundary, device, current, ...extra] = process.argv.slice(2);
assert.ok(current && !extra.length,
  "Expected foundation, guest boundary, device and recovery receipt filenames");
const checked = {};
const sha = (data) => createHash("sha256").update(data).digest("hex");
async function read(base, path, expected) {
  const canonical = await realpath(path);
  const key = relative(await realpath(base), canonical);
  assert.ok(key && !isAbsolute(key) && !key.startsWith(".."));
  const info = await stat(canonical);
  assert.ok(info.isFile() && info.size <= 4 * 1024 * 1024);
  const data = await readFile(canonical);
  assert.equal(data.length, info.size);
  const digest = sha(data);
  if (expected !== undefined) assert.equal(digest, expected);
  checked[relative(root, canonical)] = digest;
  return JSON.parse(data.toString("utf8"));
}
function report(name, expected) {
  assert.match(name, /^[a-z0-9][a-z0-9._-]*\.json$/iu);
  return read(evidence, join(evidence, name), expected);
}
const base = await report(foundation);
assert.equal(base.status, "passed");
for (const name of ["guest_stage_sha256_and_readback", "owned_guest_case_removed",
  "closed_case_refused", "borrowed_bridge_preserved", "runtime_owner_closed",
  "files_owner_closed", "ldplayer_owner_closed"]) assert.equal(base.checks[name], true, name);
const bytes = Buffer.alloc(128 * 1024 + 19);
for (let index = 0; index < bytes.length; index++) bytes[index] = index % 251;
assert.equal(base.staged.bytes, bytes.length);
assert.equal(base.staged.sha256, sha(bytes));
assert.equal(win32.dirname(base.staged.path), base.guest_case_path);
assert.ok(base.runtime.guestId && base.runtime.computerName && base.runtime.bridgeProcessId > 0);
assert.match(String(base.runtime.bridgeProcessStartTicks), /^[1-9][0-9]+$/u);
assert.ok(base.runtime.bridgeInstanceId);

const tail = await report(boundary);
assert.equal(tail.status, "passed-boundary-only");
for (const field of ["original_unchanged", "borrowed_bridge_preserved", "owned_processes_settled"])
  assert.equal(tail[field], true, field);
assert.match(tail.reused_receipt.sha256, /^[a-f0-9]{64}$/u);
const job = await report(win32.basename(tail.reused_receipt.path), tail.reused_receipt.sha256);
assert.deepEqual(job.runtime, base.runtime);
assert.equal(win32.basename(job.case_path), job.job.caseId);
assert.equal(win32.dirname(job.input.path), job.case_path);
assert.match(job.input.sha256, /^[a-f0-9]{64}$/u);
assert.equal(job.job.root, win32.join(job.case_path, "ida_jobs", job.job.jobId));
assert.equal(job.job.jobId, job.latest.jobId);
assert.equal(job.latest.cleanupConfirmed, true);
assert.equal(job.checks.jobs_closed, true);
assert.equal(job.checks.owned_case_removed, true);
const facts = job.latest.facts;
const observed = (key) => {
  const fact = facts[key];
  assert.equal(fact.present, true);
  assert.equal(win32.dirname(fact.path), job.job.root);
  assert.equal(fact.value.job_id, job.job.jobId);
  return fact.value;
};
const ready = observed("containment-ready");
const run = observed("runtime");
const end = observed("completion");
const cleanup = observed("containment-cleanup");
assert.equal(cleanup.active_processes, 0);
assert.equal(run.exists, true);
assert.ok(run.pid > 0 && Number.isFinite(Date.parse(run.start_utc)));
assert.equal(run.pid, end.pid);
assert.equal(run.start_utc, end.process_start_utc);
assert.equal(end.state, "exited");
for (const [kind, source] of [["worker", "worker-ready"], ["guard", "guard-started"]]) {
  const origin = observed(source);
  const pid = kind + "_pid", start = kind + "_start_utc";
  assert.ok(origin[pid] > 0 && Number.isFinite(Date.parse(origin[start])));
  for (const fact of [ready, run, cleanup]) {
    assert.equal(fact[pid], origin[pid]);
    assert.equal(fact[start], origin[start]);
  }
  const matches = facts.processes.filter(p => p.pid === origin[pid] && p.expectedStart === origin[start]);
  assert.equal(matches.length, 1);
  assert.equal(matches[0].outcome, "not_found");
}
const work = join(root, "work", "ldplayer-runtime");
async function result(path, digest, operation) {
  assert.match(digest, /^[a-f0-9]{64}$/u);
  const receipt = await read(work, path, digest);
  assert.equal(receipt.kind, "ldplayer-runtime");
  const { full_result: full, target } = receipt;
  for (const file of [full, target]) {
    assert.match(file.sha256, /^[a-f0-9]{64}$/u);
    assert.equal(win32.dirname(file.path), win32.dirname(path));
  }
  const selection = await read(work, target.path, target.sha256);
  const document = await read(work, full.path, full.sha256);
  assert.equal(selection.operation, operation);
  assert.equal(document.operation, operation);
  assert.deepEqual(document.target, target);
  return { data: document.data, parameters: selection.parameters };
}
const old = await report(device);
const boot = old.values.observe_android_boot_root_and_generation.result;
const deviceRun = await result(boot.receipt_path, boot.receipt_sha256, "forge_inspect_ldplayer_device");
const prior = deviceRun.data.instance;
assert.ok(prior.index > 0 && prior.androidStarted && deviceRun.data.facts.boot_completed);
assert.ok(deviceRun.data.facts.boot_id && prior.machineUuid);
assert.equal(deviceRun.parameters.index, prior.index);
assert.equal(deviceRun.parameters.expected_generation, prior.physicalGeneration);
for (const label of ["player", "vm"]) {
  assert.ok(prior.runtime[label + "Pid"] > 0);
  assert.match(prior.runtime[label + "StartTicks"], /^[1-9][0-9]+$/u);
}
const now = await report(current);
const pending = await report(now.original, now.original_sha256);
const recovery = await result(now.cli.path, now.cli.sha256, "forge_reconcile_ldplayer_operation");
assert.equal(recovery.parameters.journal_sha256, now.original_sha256);
const { data } = recovery;
const completed = await read(join(root, "work", "ldplayer-state"), data.journal.path, data.journal.sha256);
assert.equal(completed.state, "interrupted");
assert.equal(completed.id, pending.id);
assert.deepEqual(completed.before, pending.before);
assert.deepEqual(completed.after, data.instance);
assert.equal(data.operation, pending.operation);
assert.equal(data.preparation_outcome, "interrupted");
assert.equal(data.activity_settled, true);
assert.equal(data.reconciled, false);
assert.equal(data.mutation_repeated, false);
assert.equal(data.android_queried, false);
assert.equal(data.adb.queried, false);
assert.equal(data.instance.identityEvidence.runtimeState, 0);
assert.equal(data.instance.androidStarted, false);
assert.deepEqual(data.instance.runtime, {
  playerPid: null, playerStartTicks: null, vmPid: null, vmStartTicks: null,
});
for (const point of [pending.before, data.instance]) {
  assert.equal(point.index, prior.index);
  assert.equal(point.machineUuid, prior.machineUuid);
  assert.equal(point.physicalGeneration, prior.physicalGeneration);
}
assert.equal(now.case.identity.instanceIndex, prior.index);
assert.equal(now.case.identity.machineUuid, prior.machineUuid);
assert.equal(now.case.identity.physicalGeneration, prior.physicalGeneration);
for (const key of ["reread", "invalidated", "closed", "stopped"])
  assert.equal(now.case[key], true, key);
assert.equal(now.mcp.readback, now.cli.sha256);
assert.equal(now.mcp.index, prior.index);
assert.equal(now.mcp.pending, false);
for (const key of ["wrong_digest_rejected", "verified_history", "current_equals_archived", "closed", "exited"])
  assert.equal(now.mcp[key], true, key);

console.log(JSON.stringify({
  scope: "Retained identity and release only; not live readiness or authentication",
  status: "passed", guest_job_status: job.status, guest_cleanup: job.latest.cleanupConfirmed,
  ldplayer_index: prior.index, preparation: completed.state, checked,
}));
