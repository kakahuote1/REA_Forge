import { mkdir, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { join, relative, isAbsolute } from "node:path";
import { expect, it } from "vitest";
import { OwnedStaticHelper } from "./OwnedStaticHelper.js";
import { javaReportSchema } from "../domain/forge/javaAnalysis.js";

const python = process.env.REA_TEST_PYTHON;

it.skipIf(!python)(
  "runs the isolated helper without caching imported modules in its installation",
  async () => {
    if (!python || !isAbsolute(python))
      throw new Error("Set REA_TEST_PYTHON to an absolute interpreter path");
    const root = join(process.cwd(), ".forge-local", "tmp");
    await mkdir(root, { recursive: true });
    const data = await mkdtemp(join(root, "static-cache-"));
    const config = join(data, "settings.json");
    const script = join(data, "probe.py");
    const helper = new OwnedStaticHelper(
      "forge-java",
      relative(process.cwd(), script),
      javaReportSchema,
      "java",
      {
        ...process.env,
        REA_FORGE_STATIC_CONFIG: config,
        REA_FORGE_DATA_ROOT: data,
      },
    );
    try {
      await writeFile(config, JSON.stringify({ python_executable: python }));
      await writeFile(join(data, "owned.py"), "number = 42\n");
      await writeFile(
        script,
        [
          "import json, os, sys",
          "folder = os.path.dirname(__file__)",
          "sys.path.insert(0, folder)",
          "import owned",
          'print(json.dumps({"ok": True, "value": {',
          '    "operation": "forge_inspect_java", "target": None, "result": {"number": owned.number},',
          '    "inputs": [], "native": [], "engines": {}, "workspace": folder,',
          '    "sample_execution": False, "network_used": False}}))',
        ].join("\n"),
      );
      const check = await helper.execute("forge_inspect_java", {});
      if (!check.ok) throw check.error;
      expect(check.value.result).toEqual({ number: 42 });
      expect(await readdir(data)).not.toContain("__pycache__");
      expect(await readdir(join(data, "tmp"))).toEqual([]);
    } finally {
      await helper.close();
      await rm(data, { recursive: true });
    }
  },
  18000,
);
