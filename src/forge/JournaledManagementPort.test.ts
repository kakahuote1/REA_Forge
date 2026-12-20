import { expect, it, vi } from "vitest";
import { mkdtemp, readFile, readdir, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import type { EnvironmentManagementIntent, ManagementPreflight } from "../application/forge/EnvironmentManagement.js";
import { JournaledManagementPort, type ManagementBackend } from "./JournaledManagementPort.js";

const request: EnvironmentManagementIntent = {
  operation: "delete_snapshot", targetId: "synthetic", objectName: "old",
  purpose: "explicit_cleanup", necessity: "Prior backup individually reviewed.",
};
const before: ManagementPreflight = {
  targetId: "synthetic", objectName: "old", generation: "a".repeat(64),
  ready: true, protected: false, occupancy: "idle", outstanding: "none", facts: { privateFact: "not for the journal" },
};
const after = {
  operation: request.operation, targetId: before.targetId, objectName: before.objectName,
  previousGeneration: before.generation, generation: "b".repeat(64),
  verified: true, affectedCount: 1,
};
function fixture(root: string) {
  const backend: ManagementBackend = {
    inspect: vi.fn(async () => structuredClone(before)),
    submit: vi.fn(async () => undefined),
    verify: vi.fn(async () => structuredClone(after)),
    close: vi.fn(async () => undefined),
  };
  return { backend, port: new JournaledManagementPort(root, backend) };
}
async function sandbox() {
  return mkdtemp(join(tmpdir(), "forge-management-"));
}

it("reserves the entire management lane before inspecting, and a second OS process cannot enter", async () => {
  const root = await sandbox();
  const { backend, port } = fixture(root);
  try {
    vi.mocked(backend.inspect).mockImplementationOnce(async () => {
      const names = await readdir(root);
      expect(names).toEqual(["management.pending.json"]);
      const file = join(root, names[0]!);
      const attempt = spawnSync(process.execPath, ["-e",
        'try {require("node:fs").openSync(process.argv[1],"wx");process.exitCode=2} catch(e){process.exitCode=e.code==="EEXIST"?0:3}',
        file], { timeout: 5000, windowsHide: true, stdio: "ignore" });
      expect(attempt.status).toBe(0);
      return structuredClone(before);
    });
    vi.mocked(backend.submit).mockImplementationOnce(async () => {
      const text = await readFile(join(root, "management.pending.json"), "utf8");
      expect(JSON.parse(text)).toMatchObject({ operation: request.operation, generation: before.generation });
      expect(text).not.toContain("not for the journal");
      expect(text).not.toContain(request.necessity);
      const other = fixture(root);
      await expect(other.port.applyOne(request, before)).rejects.toThrow("pending");
      expect(other.backend.submit).not.toHaveBeenCalled();
    });
    await expect(port.applyOne(request, before)).resolves.toMatchObject({ applied: true, generation: after.generation });
    expect(backend.verify).toHaveBeenCalledTimes(1);
    expect(await readdir(root)).toEqual([]);
  } finally {
    await port.close();
    await rm(root, { recursive: true });
  }
}, 12000);

it.each([{ protected: true }, { ready: false }, { generation: "c".repeat(64) },
  { occupancy: "borrowed" as const }, { occupancy: "busy" as const },
  { outstanding: "pending" as const }, { outstanding: "unknown" as const },
  { targetId: "other" }, { objectName: "other" }])("rejects changed identity under the lock: %o", async change => {
  const root = await sandbox();
  const { backend, port } = fixture(root);
  try {
    vi.mocked(backend.inspect).mockResolvedValueOnce({ ...before, ...change });
    await expect(port.applyOne(request, before)).rejects.toThrow();
    expect(backend.submit).not.toHaveBeenCalled();
    expect(await readdir(root)).toEqual([]);
  } finally {
    await rm(root, { recursive: true });
  }
});

it.each([{ verified: false }, { targetId: "other" }, { objectName: "other" },
  { operation: "revert_snapshot" as const }, { previousGeneration: "c".repeat(64) },
  { affectedCount: 2 }, { generation: "" }, { generation: before.generation }])(
  "retains an incident across reconnection for an unverified postflight: %o", async change => {
    const root = await sandbox();
    const { backend, port } = fixture(root);
    try {
      vi.mocked(backend.verify).mockResolvedValueOnce({ ...after, ...change });
      await expect(port.applyOne(request, before)).rejects.toThrow("postflight");
      await port.close();
      const second = fixture(root);
      await expect(second.port.applyOne(request, before)).rejects.toThrow("pending");
      expect(second.backend.submit).not.toHaveBeenCalled();
      expect(await readdir(root)).toHaveLength(1);
    } finally {
      await rm(root, { recursive: true });
    }
  },
);

it.each(["submit", "verify"] as const)("keeps the pending record if cancelled during %s", async phase => {
  const root = await sandbox();
  const controller = new AbortController();
  const { backend, port } = fixture(root);
  try {
    if (phase === "submit") {
      vi.mocked(backend.submit).mockImplementationOnce(async () => controller.abort());
    } else {
      vi.mocked(backend.verify).mockImplementationOnce(async () => {
        controller.abort();
        return structuredClone(after);
      });
    }
    await expect(port.applyOne(request, before, controller.signal)).rejects.toMatchObject({ name: "AbortError" });
    expect(backend.verify).toHaveBeenCalledTimes(phase === "submit" ? 0 : 1);
    await expect(fixture(root).port.applyOne(request, before)).rejects.toThrow("pending");
    expect(await readdir(root)).toEqual(["management.pending.json"]);
  } finally {
    await port.close();
    await rm(root, { recursive: true });
  }
});

it.each(["inspect", "submit", "verify"] as const)("keeps an in-place change made during %s", async phase => {
  const root = await sandbox();
  const { backend, port } = fixture(root);
  const path = join(root, "management.pending.json");
  const revise = async () => {
    const record = JSON.parse(await readFile(path, "utf8"));
    await writeFile(path, JSON.stringify({ ...record, generation: "d".repeat(64) }));
  };
  try {
    if (phase === "inspect") vi.mocked(backend.inspect).mockImplementationOnce(async () => {
      await revise();
      return structuredClone(before);
    });
    if (phase === "submit") vi.mocked(backend.submit).mockImplementationOnce(revise);
    if (phase === "verify") vi.mocked(backend.verify).mockImplementationOnce(async () => {
      await revise();
      return structuredClone(after);
    });
    await expect(port.applyOne(request, before)).rejects.toThrow("reservation changed");
    expect(backend.submit).toHaveBeenCalledTimes(phase === "inspect" ? 0 : 1);
    expect(backend.verify).toHaveBeenCalledTimes(phase === "verify" ? 1 : 0);
    expect(JSON.parse(await readFile(path, "utf8")).generation).toBe("d".repeat(64));
  } finally {
    await port.close();
    await rm(root, { recursive: true });
  }
});

it("never unlinks a stale or truncated journal left by a crashed owner", async () => {
  const root = await sandbox();
  try {
    const name = join(root, "management.pending.json");
    await writeFile(name, "{");
    const { backend, port } = fixture(root);
    await expect(port.applyOne(request, before)).rejects.toThrow("pending");
    expect(backend.inspect).not.toHaveBeenCalled();
    expect(await readFile(name, "utf8")).toBe("{");
  } finally {
    await rm(root, { recursive: true });
  }
});

it("keeps an ambiguous submit failure, even if verification never starts", async () => {
  const root = await sandbox();
  try {
    const { backend, port } = fixture(root);
    vi.mocked(backend.submit).mockRejectedValueOnce(new Error("connection lost"));
    await expect(port.applyOne(request, before)).rejects.toThrow("connection lost");
    expect(backend.verify).not.toHaveBeenCalled();
    expect(await readdir(root)).toHaveLength(1);
  } finally {
    await rm(root, { recursive: true });
  }
});

it("rejects a revoked request after inspection before any write and releases the lane", async () => {
  const root = await sandbox();
  const cancel = new AbortController();
  try {
    const { backend, port } = fixture(root);
    vi.mocked(backend.inspect).mockImplementationOnce(async () => {
      cancel.abort();
      return structuredClone(before);
    });
    await expect(port.applyOne(request, before, cancel.signal)).rejects.toThrow();
    expect(backend.submit).not.toHaveBeenCalled();
    expect(await readdir(root)).toEqual([]);
  } finally {
    await rm(root, { recursive: true });
  }
});

it("leaves a replaced reservation alone and does not submit", async () => {
  const root = await sandbox();
  try {
    const { backend, port } = fixture(root);
    const path = join(root, "management.pending.json");
    vi.mocked(backend.inspect).mockImplementationOnce(async () => {
      await rename(path, join(root, "prior"));
      await writeFile(path, "new owner");
      return structuredClone(before);
    });
    await expect(port.applyOne(request, before)).rejects.toThrow("ownership changed");
    expect(backend.submit).not.toHaveBeenCalled();
    expect(await readFile(path, "utf8")).toBe("new owner");
  } finally {
    await rm(root, { recursive: true });
  }
});

it("withdraws approval if the lifetime ends while waiting for final inspection", async () => {
  const root = await sandbox();
  try {
    const { backend, port } = fixture(root);
    const check = vi.fn().mockReturnValueOnce(undefined).mockImplementation(() => {
      throw new Error("expired");
    });
    await expect(port.applyOne(request, before, undefined, check)).rejects.toThrow("expired");
    expect(backend.submit).not.toHaveBeenCalled();
    expect(await readdir(root)).toEqual([]);
  } finally {
    await rm(root, { recursive: true });
  }
});
