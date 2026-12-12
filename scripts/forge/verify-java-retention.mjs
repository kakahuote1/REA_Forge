import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import {
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  realpath,
  rm,
  writeFile,
  copyFile,
} from "node:fs/promises";
import { join, dirname, basename } from "node:path";
import { promisify } from "node:util";
import { setTimeout as pause } from "node:timers/promises";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { parseEvidence } from "../../dist/domain/evidence.js";
import { fileURLToPath } from "node:url";
import { systemWindowsNativeAuthority } from "../../dist/windows/WindowsNativeLoader.js";

// An MCP tool listing is not proof that the package can own a child process.
if (process.platform === "win32") {
  const native = systemWindowsNativeAuthority();
  if (!native.available) throw new Error(native.reason);
}
const cwd = fileURLToPath(new URL("../../", import.meta.url));
assert.ok(
  process.env.REA_FORGE_STATIC_CONFIG && process.env.REA_FORGE_DATA_ROOT,
  "Select the Forge configuration and data root before verification",
);
const loc = join(cwd, ".forge-local/tmp");
await mkdir(loc, { recursive: true });
assert.equal(await realpath(loc), loc);
const home = await mkdtemp(join(loc, "java-storage-"));
const tmp = join(home, "tmp");
const folder = join(home, "fixtures");
const work = join(home, "work/java");
const config = join(home, "selection.json");
const settings = JSON.parse(
  (await readFile(process.env.REA_FORGE_STATIC_CONFIG, "utf8")).replace(
    /^\uFEFF/u,
    "",
  ),
);
const hash = (data) => createHash("sha256").update(data).digest("hex");
const tool = "forge_disassemble_java";
const source = join(folder, "StorageCheck.java");
const path = join(folder, "StorageCheck.class");
const env = {
  ...(process.platform === "win32"
    ? {
        SystemRoot: process.env.SystemRoot,
        WINDIR: process.env.WINDIR,
        USERPROFILE: home,
      }
    : { HOME: home }),
  TEMP: tmp,
  TMP: tmp,
  TMPDIR: tmp,
  REA_FORGE_STATIC_CONFIG: config,
  REA_FORGE_DATA_ROOT: home,
  REA_LOG_LEVEL: "error",
  PATH: "",
};
const client = new Client({ name: "storage-check", version: "1" });
const transport = new StdioClientTransport({
  command: process.execPath,
  args: [join(cwd, "scripts/rea.mjs"), "mcp"],
  cwd: home,
  env,
  stderr: "pipe",
});
const report = {
  verified_calls: 0,
  completed_native: 0,
  target_executed: false,
  native_preflight: process.platform === "win32" ? "passed" : "not_applicable",
};
const entries = async (root) =>
  (await readdir(root, { recursive: true })).map((s) =>
    s.replaceAll("\\", "/"),
  );
let closed = false;

const scratch = async () =>
  (await readdir(tmp)).filter((n) => n.startsWith("forge-java-request-"));
const waitFor = async (check, label, limit = 12000) => {
  const end = performance.now() + limit;
  do {
    if (await check()) return;
    await pause(25);
  } while (performance.now() < end);
  throw new Error("Timed out waiting for " + label);
};
const settled = async () =>
  waitFor(async () => (await scratch()).length === 0, "request cleanup");
const begin = performance.now();
try {
  await mkdir(tmp);
  await mkdir(folder);
  await mkdir(work, { recursive: true });
  await mkdir(join(home, "build/java"), { recursive: true });
  await copyFile(
    join(process.env.REA_FORGE_DATA_ROOT, "build/java/manifest.json"),
    join(home, "build/java/manifest.json"),
  );
  const { java, python_executable } = settings;
  for (const engine of [java.javac, java.javap]) {
    assert.equal(hash(await readFile(engine.path)), engine.sha256);
  }
  await writeFile(
    config,
    JSON.stringify({
      python_executable,
      java: { ...java, input_roots: [folder] },
    }),
    { flag: "wx" },
  );
  await writeFile(
    source,
    "public final class StorageCheck { public static int addOne(int value) { return value + 1; } }\n",
    { flag: "wx" },
  );
  await promisify(execFile)(
    java.javac.path,
    [
      "-proc:none",
      "--release",
      "8",
      "-encoding",
      "UTF-8",
      "-d",
      folder,
      source,
    ],
    { cwd: home, env, windowsHide: true, timeout: 20000, maxBuffer: 128000 },
  );
  const input = await readFile(path);
  report.source_bytes = input.length;
  const digest = hash(input);
  report.class_sha256 = digest;
  await client.connect(transport, { timeout: 20000 });
  transport.stderr?.on("data", () => {});
  const catalog = (await client.listTools({}, { timeout: 15000 })).tools;
  const def = catalog.find((t) => t.name === tool);
  assert.ok(def?.outputSchema);
  report.catalog_count = catalog.length;
  const request = (signal) =>
    client.callTool(
      {
        name: tool,
        arguments: { path, class_name: "StorageCheck", engine: "javap" },
      },
      { timeout: 40000, toolDefinition: def, signal },
    );
  const verify = async () => {
    const res = await request();
    if (res.isError)
      throw new Error(String(res.content[0]?.text).slice(0, 460));
    const data = parseEvidence(
      JSON.parse(res.content.find((b) => b.type === "text").text),
    ).normalized_result;
    assert.equal(data.sample_execution, false);
    assert.equal(data.operation, tool);
    assert.equal(data.target.sha256, digest);
    assert.ok(JSON.stringify(data.result).includes("addOne"));
    assert.ok(data.native.length > 0);
    for (const native of data.native) {
      assert.equal(native.owned_wait_completed, true);
      assert.equal(native.exit_code, 0);
      assert.equal(hash(await readFile(native.log_path)), native.log_sha256);
      report.completed_native++;
    }
    await settled();
    assert.equal(hash(await readFile(path)), digest);
    report.verified_calls++;
  };
  await verify();
  const ctl = new AbortController();
  const why = new Error("Cancel fixture after staging");
  const outcome = request(ctl.signal).then(
    () => false,
    (e) =>
      e === why ||
      e?.name === "AbortError" ||
      e?.message?.includes(why.message),
  );
  try {
    await waitFor(
      async () => {
        try {
          const staged = (await entries(tmp)).find(
            (n) =>
              n.startsWith("forge-java-request-") &&
              n.includes("/inputs/") &&
              n.endsWith("/StorageCheck.class"),
          );
          return staged && hash(await readFile(join(tmp, staged))) === digest;
        } catch (err) {
          if (err.code === "ENOENT") return false;
          throw err;
        }
      },
      "owned staging copy",
      8000,
    );
    report.staged_before_cancel = true;
  } finally {
    ctl.abort(why);
  }
  assert.equal(
    await outcome,
    true,
    "Expected cancellation after input staging",
  );
  await settled();
  assert.equal(hash(await readFile(path)), digest);
  report.cancel_clean = true;
  await verify();

  await client.close();
  await transport.close();
  closed = true;
  assert.deepEqual(await scratch(), []);
  const files = await entries(work);
  const receipts = files.filter((s) => s.endsWith("/receipt.json"));
  assert.ok(receipts.length >= 2);
  let retained = 0;
  for (const s of files) {
    assert.doesNotMatch(s, /(?:^|\/)inputs(?:\/|$)|\.class$/i);
    const dest = join(work, s);
    const info = await lstat(dest);
    if (info.isDirectory()) continue;
    assert.ok(info.isFile());
    const bytes = await readFile(dest);
    assert.ok(
      !bytes.includes(input),
      "A retained file contains the original class",
    );
    retained += bytes.length;
  }
  report.retained_receipts = receipts.length;
  report.retained_bytes = retained;
  report.retained_class_copies = 0;
  report.remaining_request_dirs = 0;
  report.elapsed_ms = Math.round(performance.now() - begin);
  assert.equal(await realpath(home), home);
  assert.equal(dirname(home), loc);
  assert.match(basename(home), /^java-storage-[A-Za-z0-9]{6}$/);
  await rm(home, { recursive: true, maxRetries: 2 });
  report.disposable_root_removed = true;
  console.log(JSON.stringify(report));
} finally {
  if (!closed) {
    await client.close().catch(() => {});
    await transport.close().catch(() => {});
    console.error(
      "Incomplete verification; retained isolated diagnostics in " +
        basename(home),
    );
  }
}
