import { expect, it, vi } from "vitest";
import { LdPlayerCaseBinding } from "./LdPlayerCaseBinding.js";
import type { LdPlayerInstanceObservation, LdPlayerObservationPort } from "./LdPlayerRuntimePort.js";
const observed: LdPlayerInstanceObservation = { index: 2, name: "我的雷电,练习机", physicalGeneration: "a".repeat(64), machineUuid: "{20160302-aaaa-aaaa-31e2-000000000002}", androidStarted: false, runtime: { playerPid: null, playerStartTicks: null, vmPid: null, vmStartTicks: null } };
const fixture = () => { const port: LdPlayerObservationPort = { inspect: vi.fn(async () => structuredClone(observed)), list: vi.fn(async () => [observed]), close: vi.fn(async () => undefined) }; return { port, owner: new LdPlayerCaseBinding(port) }; };
it("requires a managed marker, explicit stop and clear vendor journal for inspection", async () => {
  const { port, owner } = fixture();
  const { binding } = await owner.openCase(2);
  const status = () => owner.inspectManagement(binding.caseId);
  const identityEvidence = {
    registeredCreation: true, stopped: true, runtimeState: 0, outstanding: "none",
  };
  const current = { ...observed, identityEvidence };
  await expect(status()).resolves.toMatchObject({ ready: false, occupancy: "borrowed" });
  vi.mocked(port.inspect).mockResolvedValueOnce(current);
  await expect(status()).resolves.toMatchObject({
    ready: true, occupancy: "idle", generation: observed.physicalGeneration, targetId: "ldplayer:2",
  });
  for (const change of [
    { registeredCreation: false }, { runtimeState: 2 }, { outstanding: "unknown" },
    { outstanding: "pending" }, { stopped: false },
  ]) {
    vi.mocked(port.inspect).mockResolvedValueOnce({
      ...observed, identityEvidence: { ...identityEvidence, ...change },
    });
    await expect(status()).resolves.toMatchObject({ ready: false });
  }
  vi.mocked(port.inspect).mockResolvedValueOnce({
    ...current, runtime: { ...observed.runtime, vmPid: 123 },
  });
  await expect(status()).resolves.toMatchObject({ ready: false, occupancy: "busy" });
  vi.mocked(port.inspect).mockResolvedValueOnce({ ...current, physicalGeneration: "b".repeat(64) });
  await expect(status()).rejects.toThrow("replaced");
  await expect(status()).rejects.toThrow("unknown");
  await owner.close();
});

it.each([0, -1, 1.5, Number.NaN])("never opens instance %s", async (index) => { const { port, owner } = fixture(); await expect(owner.openCase(index)).rejects.toThrow("nonzero"); expect(port.inspect).not.toHaveBeenCalled(); await owner.close(); });
it("keeps human names separate from physical identity and does not invent missing runtime ownership", async () => {
  const { port, owner } = fixture(); const { binding } = await owner.openCase(2);
  vi.mocked(port.inspect).mockResolvedValueOnce({ ...observed, name: "重新命名" });
  expect((await owner.requireCase(binding.caseId)).binding).toBe(binding);
  expect((await owner.requireCase(binding.caseId)).observation.runtime.playerStartTicks).toBeNull();
  await owner.close(); expect(port.close).toHaveBeenCalledOnce();
});
it("rejects replacement with the same deterministic VBox UUID, invalidation, and reuse after close", async () => {
  const { port, owner } = fixture(); const { binding } = await owner.openCase(2);
  vi.mocked(port.inspect).mockResolvedValueOnce({ ...observed, physicalGeneration: "b".repeat(64) });
  await expect(owner.requireCase(binding.caseId)).rejects.toThrow("replaced");
  owner.invalidateInstance(2); await expect(owner.requireCase(binding.caseId)).rejects.toThrow("unknown or closed");
  await owner.close(); await expect(owner.openCase(2)).rejects.toThrow("closed");
});
it("refuses a mismatched index and late observations after close", async () => {
  const { port, owner } = fixture(); vi.mocked(port.inspect).mockResolvedValueOnce({ ...observed, index: 3 });
  await expect(owner.openCase(2)).rejects.toThrow("exact instance");
  let settle!: (value: LdPlayerInstanceObservation) => void;
  vi.mocked(port.inspect).mockImplementationOnce(() => new Promise(resolve => { settle = resolve; }));
  const pending = owner.openCase(2); const rejected = expect(pending).rejects.toThrow("closed"); await owner.close(); settle(observed); await rejected;
});

it("only invalidates in-flight observations of the selected instance", async () => {
  const { port, owner } = fixture();
  vi.mocked(port.inspect).mockImplementation(async (index) => ({ ...observed, index }));
  const previous = owner.openCase(2);
  const unrelated = owner.openCase(3);
  owner.invalidateInstance(2);
  await expect(previous).rejects.toThrow("invalidated");
  const other = await unrelated;
  expect((await owner.requireCase(other.binding.caseId)).binding).toBe(other.binding);
  expect(port.close).not.toHaveBeenCalled();
  await owner.close();
});

it("invalidates a case when the same disks appear under a different machine UUID", async () => {
  const { port, owner } = fixture();
  const { binding } = await owner.openCase(2);
  vi.mocked(port.inspect).mockResolvedValueOnce({
    ...observed,
    machineUuid: "{20160302-aaaa-aaaa-31e2-000000000003}",
  });
  await expect(owner.requireCase(binding.caseId)).rejects.toThrow("replaced");
  await expect(owner.requireCase(binding.caseId)).rejects.toThrow("unknown or closed");
  await owner.close();
});

it.each([
  { physicalGeneration: "d".repeat(64) },
  { machineUuid: "{20160302-aaaa-aaaa-31e2-000000000003}" },
])("revokes previous and pending cases for only the replaced instance: %j", async (change) => {
  const { port, owner } = fixture();
  const inspect = vi.mocked(port.inspect);
  inspect.mockImplementation(async index => ({ ...observed, index }));
  const old = await owner.openCase(2);
  const other = await owner.openCase(4);
  let settle!: (value: LdPlayerInstanceObservation) => void;
  inspect.mockImplementationOnce(() => new Promise(resolve => { settle = resolve; }));
  const pending = owner.openCase(2);
  inspect.mockResolvedValueOnce({ ...observed, ...change });
  const fresh = await owner.openCase(2);
  settle(observed);
  await expect(pending).rejects.toThrow("invalidated");
  await expect(owner.requireCase(old.binding.caseId)).rejects.toThrow("unknown or closed");
  expect(inspect).toHaveBeenCalledTimes(4);
  inspect.mockResolvedValueOnce({ ...observed, ...change });
  expect((await owner.requireCase(fresh.binding.caseId)).binding).toBe(fresh.binding);
  expect((await owner.requireCase(other.binding.caseId)).binding).toBe(other.binding);
  expect(port.close).not.toHaveBeenCalled();
  await owner.close();
});

it("discards a late failure but retires the current case on a fresh transport failure", async () => {
  const { port, owner } = fixture();
  const inspect = vi.mocked(port.inspect);
  const old = await owner.openCase(2);
  let fail!: (cause: Error) => void;
  inspect.mockImplementationOnce(() => new Promise((_, reject) => { fail = reject; }));
  const pending = owner.requireCase(old.binding.caseId);
  inspect.mockResolvedValue({ ...observed, physicalGeneration: "e".repeat(64) });
  const fresh = await owner.openCase(2);
  fail(new Error("late failure"));
  await expect(pending).rejects.toThrow("late failure");
  expect((await owner.requireCase(fresh.binding.caseId)).binding).toBe(fresh.binding);
  inspect.mockRejectedValueOnce(new Error("identity lost"));
  await expect(owner.openCase(2)).rejects.toThrow("identity lost");
  await expect(owner.requireCase(fresh.binding.caseId)).rejects.toThrow("unknown or closed");
  await owner.close();
});

it("never reactivates an old case after a mismatched observation", async () => {
  const { port, owner } = fixture();
  const { binding } = await owner.openCase(2);
  vi.mocked(port.inspect).mockResolvedValueOnce({ ...observed, index: 3 });
  await expect(owner.requireCase(binding.caseId)).rejects.toThrow("replaced");
  await expect(owner.requireCase(binding.caseId)).rejects.toThrow("unknown or closed");
  expect(port.inspect).toHaveBeenCalledTimes(2);
  await owner.close();
});
