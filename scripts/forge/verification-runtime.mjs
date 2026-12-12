import assert from "node:assert/strict";
import { realpath } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// Never resolve the release or the receipt directory relative to caller cwd.
export async function verificationRuntime(args) {
  const checkout = fileURLToPath(new URL("../../", import.meta.url));
  const local = join(checkout, ".forge-local");
  const release = args[1];
  if (
    args.length &&
    (args.length !== 2 ||
      args[0] !== "--release" ||
      !/^(?:[a-f0-9]{7}|[a-f0-9]{40})$/u.test(release))
  ) {
    throw new Error("Expected --release <local commit ID>");
  }
  const runtime = release ? join(local, "releases", release, "package") : checkout;
  if (release) assert.equal(await realpath(runtime), runtime);
  const moduleUrl = (name) => pathToFileURL(join(runtime, "dist", name)).href;
  return { checkout, local, runtime, moduleUrl, release };
}
