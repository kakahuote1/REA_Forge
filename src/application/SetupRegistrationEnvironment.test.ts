import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { parseClientConfiguration } from "./ClientConfigurationDocument.js";
import { clientRegistrationEnvironment } from "./ClientRegistrationEnvironment.js";
import { forgeLocalCommand } from "./ForgeLocalLaunch.js";
import {
  clientConfigurationAligned,
  configureClientConfiguration,
  inspectClientConfiguration,
} from "./SetupClientConfiguration.js";
import { explicitSetupRegistrationEnvironment } from "./SetupRegistrationEnvironment.js";

it("preserves explicit Forge selectors without persisting ambient configuration", () => {
  expect(
    explicitSetupRegistrationEnvironment({
      REA_FORGE_STATIC_CONFIG: "/operator/tools.json",
      REA_FORGE_DATA_ROOT: "/operator/data",
      UNRELATED_RUNTIME_VALUE: "not for registration",
    }),
  ).toEqual({
    REA_FORGE_STATIC_CONFIG: "/operator/tools.json",
    REA_FORGE_DATA_ROOT: "/operator/data",
  });
});

it("keeps explicit offline readers independently without exporting PATH", () => {
  const settings = explicitSetupRegistrationEnvironment(
    {
      rea_tshark_command: "D:\\离线 工具\\tshark.exe",
      REA_CAPINFOS_COMMAND: "  ",
      PATH: "/private",
    },
    "win32",
  );
  expect(settings).toEqual({ REA_TSHARK_COMMAND: "D:\\离线 工具\\tshark.exe" });
  expect(
    clientRegistrationEnvironment(undefined, settings, "effective", "win32").ok,
  ).toBe(true);
  for (const key of ["REA_TSHARK_COMMAND", "REA_CAPINFOS_COMMAND"]) {
    const bad = clientRegistrationEnvironment(
      undefined,
      { [key]: "\\private\\reader.exe" },
      "effective",
      "win32",
    );
    expect(bad.ok).toBe(false);
    if (!bad.ok) {
      expect(bad.error.message).toContain(key);
      expect(bad.error.message).not.toContain("private");
    }
    expect(
      clientRegistrationEnvironment(
        undefined,
        { [key]: "/usr/bin/reader" },
        "effective",
        "linux",
      ).ok,
    ).toBe(true);
  }
});

it("folds Windows aliases only, with the last spelling winning", () => {
  const env = {
    REA_FORGE_DATA_ROOT: "old",
    rea_forge_data_root: "D:\\分析 数据",
    rea_forge_static_config: "D:\\工具\\tools.json",
    OTHER: "ignored",
  };
  expect(explicitSetupRegistrationEnvironment(env, "win32")).toEqual({
    REA_FORGE_DATA_ROOT: env.rea_forge_data_root,
    REA_FORGE_STATIC_CONFIG: env.rea_forge_static_config,
  });
  expect(explicitSetupRegistrationEnvironment(env, "linux")).toEqual({
    REA_FORGE_DATA_ROOT: "old",
  });
});

it("checks the effective pair without requiring Forge or duplicating a layer", () => {
  const inherited = { REA_FORGE_STATIC_CONFIG: "/workspace/tools.json" };
  const parsed = parseClientConfiguration(
    '[mcp_servers.rea.env]\nREA_FORGE_STATIC_CONFIG = "/workspace/tools.json"\n',
    "toml",
  );
  expect(clientRegistrationEnvironment(undefined, {}).ok).toBe(true);
  expect(
    clientRegistrationEnvironment(parsed, {}, "fragment", "linux"),
  ).toEqual({ ok: true, value: inherited });
  expect(
    clientRegistrationEnvironment(
      parsed,
      { REA_FORGE_DATA_ROOT: "/workspace/数据" },
      "effective",
      "linux",
    ).ok,
  ).toBe(true);
  expect(
    clientRegistrationEnvironment(parsed, {}, "effective", "linux").ok,
  ).toBe(false);
});

it.each([
  "",
  "private/relative",
  "D:private",
  "\\private",
  "D:\\private\0file",
])(
  "rejects an invalid Windows selector without disclosing its value: %j",
  (path) => {
    const result = clientRegistrationEnvironment(
      undefined,
      { REA_FORGE_STATIC_CONFIG: path, rea_forge_data_root: "D:\\data" },
      "effective",
      "win32",
    );
    expect(result.ok).toBe(false);
    if (result.ok) throw new Error("expected invalid registration");
    expect(result.error.settings.map(({ setting }) => setting)).toEqual([
      "REA_FORGE_STATIC_CONFIG",
    ]);
    expect(result.error.message).not.toContain("private");
  },
);

it.each([{ allowed: ["inspect_artifact"] }, { allowed: [] as string[] }])(
  "keeps the Codex tool restrictions on update and repeat: %j",
  async ({ allowed }) => {
    const root = await mkdtemp(join(tmpdir(), "codex-tool-scope-"));
    const configPath = join(root, "config.toml");
    const client = { name: "codex", configPath, format: "toml" } as const;
    const scope = {
      enabled_tools: allowed,
      disabled_tools: ["not_selected"],
      default_tools_approval_mode: "prompt",
      tools: { inspect_artifact: { approval_mode: "prompt" } },
    };
    const source = [
      "[mcp_servers.rea]",
      'command = "old-launcher"',
      "enabled_tools = " + JSON.stringify(allowed),
      'disabled_tools = ["not_selected"]',
      'default_tools_approval_mode = "prompt"',
      "[mcp_servers.rea.tools.inspect_artifact]",
      'approval_mode = "prompt"',
      "",
    ].join("\n");
    try {
      await writeFile(configPath, source, { flag: "wx" });
      const command = forgeLocalCommand(["mcp"]);
      const update = await configureClientConfiguration(client, {}, command);
      expect(update.status).toBe("configured");
      const current = await readFile(configPath, "utf8");
      const { servers } = parseClientConfiguration(current, "toml");
      expect(servers.rea).toMatchObject({ ...scope, command: command[0] });
      expect(await readFile(configPath + ".rea.backup", "utf8")).toBe(source);
      expect(
        await inspectClientConfiguration(client, {}, command),
      ).toMatchObject({
        status: "already_current",
      });
      expect(await configureClientConfiguration(client, {}, command)).toEqual({
        status: "unchanged",
      });
      expect(await readFile(configPath, "utf8")).toBe(current);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  },
);

it("preflights, updates and re-reads an isolated Codex config exactly once", async () => {
  const root = await mkdtemp(join(tmpdir(), "forge-registration-"));
  const configPath = join(root, "config.toml");
  const client = { name: "codex", configPath, format: "toml" } as const;
  const backup = configPath + ".rea.backup";
  const source = '[mcp_servers.keep_me]\ncommand = "unused"\nenabled = false\n';
  const env = {
    REA_FORGE_STATIC_CONFIG: join(root, "本地 配置", "tools.json"),
    REA_FORGE_DATA_ROOT: join(root, "数据"),
    REA_TSHARK_COMMAND: join(root, "readers", "tshark"),
    REA_CAPINFOS_COMMAND: join(root, "readers", "capinfos"),
  };
  const command = forgeLocalCommand(["mcp"]);
  try {
    await writeFile(configPath, source, { flag: "wx" });
    await writeFile(backup, "retained", { flag: "wx" });
    const partial = { REA_FORGE_DATA_ROOT: env.REA_FORGE_DATA_ROOT };
    expect(
      await inspectClientConfiguration(client, partial, command),
    ).toMatchObject({
      status: "invalid",
      remediation: expect.stringContaining("REA_FORGE_STATIC_CONFIG"),
    });
    expect(
      await configureClientConfiguration(client, partial, command),
    ).toMatchObject({
      status: "failed",
    });
    expect(await readFile(configPath, "utf8")).toBe(source);
    expect(await readdir(root)).toHaveLength(2);
    const plan = await inspectClientConfiguration(client, env, command);
    if (plan.status !== "update" || !plan.backupPath)
      throw new Error("Expected a planned update with recovery backup");
    expect(plan.backupPath).not.toBe(backup);
    expect(
      await configureClientConfiguration(client, env, command),
    ).toMatchObject({
      status: "configured",
      backupPath: plan.backupPath,
    });
    const installed = await readFile(configPath, "utf8");
    const { servers } = parseClientConfiguration(installed, "toml");
    expect(servers.keep_me).toEqual({ command: "unused", enabled: false });
    expect(servers.rea).toMatchObject({
      command: command[0],
      args: command.slice(1),
      env,
    });
    expect(await clientConfigurationAligned(client, env, command)).toBe(true);
    expect(
      await inspectClientConfiguration(client, env, command),
    ).toMatchObject({
      status: "already_current",
    });
    expect(await configureClientConfiguration(client, env, command)).toEqual({
      status: "unchanged",
    });
    expect(await readFile(configPath, "utf8")).toBe(installed);
    expect(await readFile(backup, "utf8")).toBe("retained");
    expect(await readFile(plan.backupPath, "utf8")).toBe(source);
    expect(await readdir(root)).toHaveLength(3);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
