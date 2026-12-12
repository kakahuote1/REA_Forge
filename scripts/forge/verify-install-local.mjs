/** Verify a local build's Codex registration in a disposable, write-confined home. */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { join, relative } from "node:path";
import { promisify } from "node:util";
import { verificationRuntime } from "./verification-runtime.mjs";

const {
  checkout,
  local,
  runtime: root,
  moduleUrl,
  release,
} = await verificationRuntime(process.argv.slice(2));
const { parseClientConfiguration } = await import(
  moduleUrl("application/ClientConfigurationDocument.js")
);
const { forgeLocalCommand, bindForgeLocalSkill } = await import(
  moduleUrl("application/ForgeLocalLaunch.js")
);
const { MANAGED_SKILL_FILES } = await import(
  moduleUrl("application/SetupSkill.js")
);
const { PRODUCT_IDENTITY } = await import(moduleUrl("identity.js"));
const { systemWindowsNativeAuthority } = await import(
  moduleUrl("windows/WindowsNativeLoader.js")
);

// A preview alone does not check the process component needed on Windows.
if (process.platform === "win32") {
  const component = systemWindowsNativeAuthority();
  if (!component.available) throw new Error(component.reason);
}
const tmp = join(local, "tmp");
await mkdir(tmp, { recursive: true });
assert.equal(await realpath(tmp), tmp);
const pinned = (await readFile(join(checkout, ".nvmrc"), "utf8"))
  .trim()
  .replace(/^v/u, "");
assert.equal(process.versions.node, pinned);
const [node, launcher] = forgeLocalCommand(["mcp"]);
assert.equal(node, process.execPath);
assert.equal(launcher, join(root, "scripts", "rea.mjs"));
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const execute = promisify(execFile);
const home = await mkdtemp(join(tmp, "scoped-install-"));
const client = join(home, ".codex");
const file = join(client, "config.toml");
const source =
  '[mcp_servers.keep_me]\ncommand = "never-run"\nenabled = false\n';
const previous = file + ".rea.backup";
const recovery = previous + "." + hash(source) + ".recovery";
const skill = join(home, ".agents", "skills", PRODUCT_IDENTITY.skillName);
const selectors = {
  REA_FORGE_STATIC_CONFIG: join(home, "fixture.json"),
  REA_FORGE_DATA_ROOT: join(home, "state"),
  ...Object.fromEntries(
    ["REA_TSHARK_COMMAND", "REA_CAPINFOS_COMMAND"].flatMap((key) => {
      const value = process.env[key];
      return value?.trim() ? [[key, value]] : [];
    }),
  ),
};
const env = {
  ...(process.platform === "win32"
    ? { SystemRoot: process.env.SystemRoot, WINDIR: process.env.WINDIR }
    : {}),
  HOME: home,
  USERPROFILE: home,
  CODEX_HOME: client,
  APPDATA: join(home, "roaming"),
  LOCALAPPDATA: join(home, "local"),
  TMPDIR: home,
  TEMP: home,
  TMP: home,
  PATH: "",
  REA_LOG_LEVEL: "error",
  ...selectors,
};
const result = {
  ...(release ? { release } : {}),
  real_client_modified: false,
  live_chat_verified: false,
  checks: {},
};
const runSetup = async (apply) => {
  // Run actual publication in the workspace OS sandbox. Node's JS permission
  // model denies fchmod even for a handle opened in an allowed directory.
  const args = ["--max-old-space-size=384"];
  if (!apply) args.push("--permission", "--allow-fs-read=*");
  const { stdout } = await execute(
    node,
    [
      ...args,
      launcher,
      "setup",
      "--client",
      "codex",
      apply ? "--yes" : "--dry-run",
      "--json",
    ],
    {
      cwd: home,
      env,
      windowsHide: true,
      timeout: 35_000,
      maxBuffer: 2 * 1024 * 1024,
    },
  );
  return JSON.parse(stdout);
};
try {
  await mkdir(client);
  await mkdir(selectors.REA_FORGE_DATA_ROOT);
  await writeFile(selectors.REA_FORGE_STATIC_CONFIG, "{}\n", { flag: "wx" });
  await writeFile(file, source, { flag: "wx" });
  await writeFile(previous, "keep", { flag: "wx" });
  const plan = await runSetup(false);
  assert.equal(plan.status, "planned");
  const targets = plan.plannedActions;
  assert.deepEqual(targets.map((action) => action.id).sort(), [
    "configure_client:codex",
    "install_skill",
  ]);
  assert.equal(
    targets.find((action) => action.kind === "install_skill").target,
    skill,
  );
  const registration = targets.find(
    (action) => action.kind === "configure_client",
  );
  assert.equal(registration.target, file);
  assert.equal(registration.backupPath, recovery);
  assert.ok(targets.every((action) => action.external === false));
  assert.deepEqual((await readdir(client)).sort(), [
    "config.toml",
    "config.toml.rea.backup",
  ]);
  assert.equal(await readFile(file, "utf8"), source);
  assert.equal(await readFile(previous, "utf8"), "keep");
  result.checks.preview = true;
  const applied = await runSetup(true);
  assert.equal(applied.clients.codex.status, "configured");
  const actual = await readFile(file, "utf8");
  const { servers } = parseClientConfiguration(actual, "toml");
  assert.deepEqual(Object.keys(servers).sort(), ["keep_me", "rea"]);
  assert.equal(servers.keep_me.enabled, false);
  assert.equal(servers.keep_me.command, "never-run");
  assert.equal(servers.rea.command, node);
  assert.deepEqual(servers.rea.args, [launcher, "mcp"]);
  assert.deepEqual(
    Object.entries(servers.rea.env).sort(),
    Object.entries(selectors).sort(),
  );
  result.checks.command_and_env = true;
  result.offline_readers = Object.keys(selectors).filter(
    (key) => key === "REA_TSHARK_COMMAND" || key === "REA_CAPINFOS_COMMAND",
  );
  for (const name of MANAGED_SKILL_FILES) {
    const original = await readFile(
      join(root, "skills", PRODUCT_IDENTITY.skillName, name),
      "utf8",
    );
    assert.equal(
      await readFile(join(skill, name), "utf8"),
      bindForgeLocalSkill(original),
    );
  }
  result.checks.skill_files = MANAGED_SKILL_FILES.length;
  const repeat = await runSetup(false);
  assert.equal(repeat.status, "planned");
  assert.deepEqual(repeat.plannedActions, []);
  assert.equal(await readFile(file, "utf8"), actual);
  assert.equal(await readFile(previous, "utf8"), "keep");
  assert.equal(await readFile(recovery, "utf8"), source);
  assert.equal((await readdir(client)).length, 3);
  result.checks.idempotent_plan = true;
  result.checks.retained_backups = true;
  // Exercise a real restore only in the disposable client. Do not replace a
  // file that no longer matches the result we just verified.
  assert.equal(await realpath(file), file);
  assert.equal(await realpath(recovery), recovery);
  assert.equal(await readFile(file, "utf8"), actual);
  const backup = await readFile(recovery, "utf8");
  assert.equal(backup, source);
  await writeFile(file, backup, "utf8");
  const restored = await readFile(file, "utf8");
  assert.equal(restored, source);
  assert.deepEqual(
    Object.keys(parseClientConfiguration(restored, "toml").servers),
    ["keep_me"],
  );
  assert.equal(await readFile(previous, "utf8"), "keep");
  result.checks.disposable_client_restored = true;
  result.launcher_sha256 = hash(await readFile(launcher));
  result.catalog_sha256 = hash(
    await readFile(join(root, "dist/mcp-catalog.json")),
  );
  result.status = "passed";
} catch (error) {
  console.error(
    String(error.code ?? error.name),
    String(error.message).split("\n")[0].slice(0, 200),
  );
  result.status = "failed";
  process.exitCode = 1;
} finally {
  assert.equal(await realpath(home), home);
  assert.match(relative(tmp, home), /^scoped-install-[A-Za-z0-9]+$/u);
  await rm(home, { recursive: true });
  result.checks.released = true;
  console.log(JSON.stringify(result));
}
