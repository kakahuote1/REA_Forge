import assert from "node:assert/strict";
import { readFile, realpath } from "node:fs/promises";
import { createRequire } from "node:module";
import { isAbsolute, join, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// Never resolve the release or the receipt directory relative to caller cwd.
export async function verificationRuntime(args) {
  const checkout = fileURLToPath(new URL("../../", import.meta.url));
  const local = join(checkout, ".forge-local");
  const release = args[1];
  const external = args[0] === "--installed";
  const parent = args[2];
  if (
    args.length &&
    (args.length !== (external ? 3 : 2) ||
      (!external && args[0] !== "--release") ||
      !/^(?:[a-f0-9]{7}|[a-f0-9]{40})$/u.test(release))
  ) {
    throw new Error(
      "Expected --release <commit> or --installed <commit> <absolute releases root>",
    );
  }
  const inside = (base, path) => {
    const rel = relative(base, path);
    return !isAbsolute(rel) && rel !== ".." && !rel.startsWith(".." + sep);
  };
  if (external) {
    assert.ok(isAbsolute(parent), "Installed root must be absolute");
    assert.equal(await realpath(parent), parent);
    assert.ok(
      !inside(await realpath(checkout), parent),
      "Use --release inside the checkout",
    );
  }
  const base = external ? parent : join(local, "releases");
  const runtime = release ? join(base, release, "package") : checkout;
  if (release) assert.equal(await realpath(runtime), runtime);
  if (external) {
    const manifest = join(runtime, "package.json");
    const dependencies = JSON.parse(
      await readFile(manifest, "utf8"),
    ).dependencies;
    const modules = join(runtime, "node_modules");
    assert.equal(await realpath(modules), modules);
    const resolve = createRequire(manifest).resolve;
    for (const name of Object.keys(dependencies)) {
      const file = await realpath(join(modules, name, "package.json"));
      assert.ok(inside(modules, file), "External dependency: " + name);
    }
    for (const name of ["zod", "ajv"]) {
      assert.ok(
        inside(modules, await realpath(resolve(name))),
        "Borrowed module: " + name,
      );
    }
    for (const entry of ["scripts/rea.mjs", "dist/mcp-catalog.json"]) {
      assert.equal(await realpath(join(runtime, entry)), join(runtime, entry));
    }
  }
  const moduleUrl = (name) => pathToFileURL(join(runtime, "dist", name)).href;
  return { checkout, local, runtime, moduleUrl, release };
}
