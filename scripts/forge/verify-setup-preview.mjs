/** Exercise only the native, noninteractive setup planner with a disposable account. */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, readdir, realpath, rmdir, unlink, writeFile } from "node:fs/promises";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { forgeLocalCommand } from "../../dist/application/ForgeLocalLaunch.js";
import { explicitSetupRegistrationEnvironment } from "../../dist/application/SetupRegistrationEnvironment.js";
import { PRODUCT_IDENTITY } from "../../dist/identity.js";

const root = fileURLToPath(new URL("../../", import.meta.url));
const local = join(root, ".forge-local");
const tempRoot = join(local, "tmp");
const publicEntry = join(root, "scripts", "rea.mjs");
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const execute = promisify(execFile);
const started = Date.now();
const pinned = (await readFile(join(root, ".nvmrc"), "utf8")).trim().replace(/^v/u, "");
assert.equal(process.versions.node, pinned);
assert.deepEqual(forgeLocalCommand(["mcp"]), [process.execPath, publicEntry, "mcp"]);
await mkdir(tempRoot, { recursive: true });
assert.equal(await realpath(tempRoot), tempRoot);
const home = await mkdtemp(join(tempRoot, "scoped-preview-"));
const client = join(home, ".codex");
const config = join(client, "config.toml");
const backup = config + ".rea.backup";
const source = '[mcp_servers.keep_me]\ncommand = "fixture-never-run"\nenabled = false\n';
const oldBackup = "# unrelated backup\n";
const env = {
  ...(process.platform === "win32" ? { SystemRoot: process.env.SystemRoot, WINDIR: process.env.WINDIR } : {}),
  HOME: home, USERPROFILE: home, CODEX_HOME: client, APPDATA: join(home, "roaming"),
  LOCALAPPDATA: join(home, "local"), TMPDIR: home, TEMP: home, TMP: home,
  PATH: "", REA_LOG_LEVEL: "error", REA_FORGE_DATA_ROOT: local,
  REA_FORGE_STATIC_CONFIG: join(local, "config", "tools.json"),
};
const selected = explicitSetupRegistrationEnvironment(env);
const report = {
  status: "failed", kind: "isolated-codex-preview", started_at: new Date(started).toISOString(),
  node: pinned, launcher: relative(root, publicEntry), launcher_sha256: hash(await readFile(publicEntry)),
  catalog_sha256: hash(await readFile(join(root, "dist", "mcp-catalog.json"))),
  managed_environment_keys: Object.keys(selected).sort(), skill: PRODUCT_IDENTITY.skillName,
  checks: {}, live_client_verified: false, applied: false,
};
try {
  await mkdir(client);
  await writeFile(config, source, { flag: "wx" });
  await writeFile(backup, oldBackup, { flag: "wx" });
  const { stdout } = await execute(process.execPath,
    ["--permission", "--allow-fs-read=*", "--max-old-space-size=384",
      publicEntry, "setup", "--client", "codex", "--dry-run", "--json"],
    { cwd: home, env, windowsHide: true, timeout: 25_000, maxBuffer: 2 * 1024 * 1024 });
  const plan = JSON.parse(stdout);
  assert.equal(plan.status, "planned");
  assert.deepEqual(plan.appliedActions, []);
  const actions = plan.plannedActions;
  assert.deepEqual(actions.map(({ id }) => id).sort(), ["configure_client:codex", "install_skill"]);
  assert.ok(actions.every(({ external }) => external === false));
  report.checks.scoped_plan_only = true;
  const registration = actions.find(({ kind }) => kind === "configure_client");
  const skill = actions.find(({ kind }) => kind === "install_skill");
  assert.equal(registration.target, config);
  assert.equal(registration.operation, "update");
  assert.equal(registration.backupPath, backup + "." + hash(source) + ".recovery");
  assert.equal(skill.target, join(home, ".agents", "skills", PRODUCT_IDENTITY.skillName));
  report.checks.recovery_preserves_existing_backup = true;
  report.checks.skill_destination = true;
  const command = forgeLocalCommand(["mcp"]).map((item) => JSON.stringify(item)).join(" ");
  assert.ok(registration.detail.includes("Command: " + command + "."));
  assert.deepEqual(report.managed_environment_keys, ["REA_FORGE_DATA_ROOT", "REA_FORGE_STATIC_CONFIG"]);
  for (const [key, value] of Object.entries(selected))
    assert.ok(registration.detail.includes(key + "=" + value));
  report.checks.local_command_and_selectors = true;
  assert.deepEqual(await readdir(home), [".codex"]);
  assert.deepEqual((await readdir(client)).sort(), ["config.toml", "config.toml.rea.backup"]);
  assert.equal(await readFile(config, "utf8"), source);
  assert.equal(await readFile(backup, "utf8"), oldBackup);
  report.checks.fixture_and_backup_unchanged = true;
} catch (error) {
  // Do not print a child environment or the full planned registration.
  console.error(error.code ?? error.name, String(error.message).split("\n")[0].slice(0, 240));
  if (error.stderr) console.error(error.stderr.split("\n").slice(0, 6).join("\n").slice(0, 460));
  process.exitCode = 1;
} finally {
  for (const [path, bytes] of [[config, source], [backup, oldBackup]]) {
    if (await readFile(path, "utf8").catch(() => null) === bytes) await unlink(path);
  }
  await rmdir(client);
  await rmdir(home);
  report.checks.owned_fixture_released = true;
  if (!process.exitCode) report.status = "passed";
  report.elapsed_ms = Date.now() - started;
  const evidence = join(local, "evidence");
  await mkdir(evidence, { recursive: true });
  const receipt = join(evidence, "setup-preview-" + started + ".json");
  await writeFile(receipt, JSON.stringify(report, null, 2) + "\n", { flag: "wx" });
  console.log(JSON.stringify({ ...report, receipt: relative(local, receipt) }));
}
