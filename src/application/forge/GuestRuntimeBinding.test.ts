import { expect, it, vi } from "vitest";
import { GuestRuntimeBinding } from "./GuestRuntimeBinding.js";
import type {
  GuestHealthPort,
  GuestRuntimeObservation,
} from "./GuestRuntimePort.js";

const observation: GuestRuntimeObservation = {
  ok: true,
  version: "2.0.0",
  computerName: "test-guest",
  bridgeInstanceId: "a".repeat(32),
  bridgeProcessId: 21,
  bridgeProcessStartTicks: "638000000000000001",
};
const fixture = () => {
  const port = {
    inspect: vi.fn<GuestHealthPort["inspect"]>().mockResolvedValue(observation),
    close: vi.fn<GuestHealthPort["close"]>().mockResolvedValue(),
  };
  return { port, binding: new GuestRuntimeBinding("selected-win10", port) };
};

it("binds a case to transport-observed identity and rechecks every use", async () => {
  const { port, binding } = fixture();
  const opened = await binding.openCase();
  expect(opened.runtime).toMatchObject({
    guestId: "selected-win10",
    bridgeProcessId: 21,
  });
  expect(Object.isFrozen(opened.runtime)).toBe(true);
  expect(await binding.requireCase(opened.caseId)).toBe(opened);
  expect(port.inspect).toHaveBeenCalledTimes(2);
  binding.closeCase(opened.caseId);
  await expect(binding.requireCase(opened.caseId)).rejects.toThrow(
    "unknown or closed",
  );
  expect(port.inspect).toHaveBeenCalledTimes(2);
  await binding.close();
  expect(port.close).toHaveBeenCalledTimes(1);
});

it.each([
  { bridgeProcessStartTicks: "638000000000000002" },
  { bridgeProcessId: 22 },
  { bridgeInstanceId: "b".repeat(32) },
  { computerName: "different-machine" },
])("refuses old cases when observed runtime changes: %j", async (change) => {
  const { port, binding } = fixture();
  const opened = await binding.openCase();
  port.inspect.mockResolvedValue({ ...observation, ...change });
  await expect(binding.requireCase(opened.caseId)).rejects.toThrow(
    "generation changed",
  );
  await binding.close();
});

it("does not accept a machine name and PID without process creation identity", async () => {
  const { port, binding } = fixture();
  port.inspect.mockResolvedValue({
    ok: true,
    version: "2.0.0",
    computerName: "test-guest",
  });
  await expect(binding.openCase()).rejects.toThrow("process creation identity");
  await binding.close();
});

it("does not resurrect a case closed during observation", async () => {
  const { port, binding } = fixture();
  const opened = await binding.openCase();
  let finish!: (value: GuestRuntimeObservation) => void;
  port.inspect.mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  const pending = binding.requireCase(opened.caseId);
  binding.closeCase(opened.caseId);
  finish(observation);
  await expect(pending).rejects.toThrow("case closed during");
  await binding.close();
});

it("refuses a late handshake after close and can retry physical close", async () => {
  const { port, binding } = fixture();
  let finish!: (value: GuestRuntimeObservation) => void;
  port.inspect.mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  const pending = binding.openCase();
  port.close.mockRejectedValueOnce(new Error("retained close owner"));
  await expect(binding.close()).rejects.toThrow("retained close owner");
  finish(observation);
  await expect(pending).rejects.toThrow("closed during");
  await binding.close();
  expect(port.close).toHaveBeenCalledTimes(2);
  await expect(binding.openCase()).rejects.toThrow("closed");
});

it("preserves late caller cancellation instead of creating a case", async () => {
  const { port, binding } = fixture();
  const controller = new AbortController();
  port.inspect.mockImplementationOnce(async () => {
    controller.abort("caller left");
    return observation;
  });
  await expect(binding.openCase(controller.signal)).rejects.toMatchObject({
    _tag: "AnalysisCancelledError",
  });
  await binding.close();
});

it("explicit hypervisor cutover revokes even an identically restored in-guest generation", async () => {
  const { binding, port } = fixture(); const selected = await binding.openCase();
  binding.invalidateCases(); await expect(binding.requireCase(selected.caseId)).rejects.toThrow("unknown or closed");
  expect(port.inspect).toHaveBeenCalledTimes(1); await binding.close();
});

it("revokes pending observations without closing a borrowed service", async () => {
  const { port, binding } = fixture();
  const pending = binding.openCase();
  binding.invalidateCases();
  await expect(pending).rejects.toThrow("invalidated");
  const current = await binding.openCase();
  const other = await binding.openCase();
  binding.closeCase(current.caseId);
  expect(await binding.requireCase(other.caseId)).toBe(other);
  expect(port.close).not.toHaveBeenCalled();
  await binding.close();
  expect(port.close).toHaveBeenCalledTimes(1);
});

it.each(["open", "inspect"])("revokes old and late cases at a new %s observation", async (mode) => {
  const { port, binding } = fixture();
  const first = await binding.openCase();
  let settle!: (value: GuestRuntimeObservation) => void;
  port.inspect.mockImplementationOnce(() => new Promise(resolve => { settle = resolve; }));
  const late = binding.openCase();
  const replacement = { ...observation, bridgeProcessId: 99 };
  port.inspect.mockResolvedValueOnce(replacement);
  const fresh = mode === "open" ? await binding.openCase() : await binding.inspect();
  settle(observation);
  await expect(late).rejects.toThrow("invalidated");
  await expect(binding.requireCase(first.caseId)).rejects.toThrow("unknown or closed");
  expect(port.inspect).toHaveBeenCalledTimes(3);
  if ("caseId" in fresh) {
    port.inspect.mockResolvedValueOnce(replacement);
    expect(await binding.requireCase(fresh.caseId)).toBe(fresh);
  }
  expect(port.close).not.toHaveBeenCalled();
  await binding.close();
});

it("does not contact a borrowed guest for a pre-cancelled observation", async () => {
  const { binding, port } = fixture();
  await expect(binding.inspect(AbortSignal.abort("left"))).rejects.toMatchObject({
    _tag: "AnalysisCancelledError", cause: "left",
  });
  expect(port.inspect).not.toHaveBeenCalled();
  await binding.close();
});

it("retires cases after loss of identity but ignores faults from the previous generation", async () => {
  const { port, binding } = fixture();
  const old = await binding.openCase();
  let fail!: (cause: Error) => void;
  port.inspect.mockImplementationOnce(() => new Promise((_, reject) => { fail = reject; }));
  const stale = binding.inspect();
  port.inspect.mockRejectedValueOnce(new Error("identity lost"));
  await expect(binding.inspect()).rejects.toThrow("identity lost");
  await expect(binding.requireCase(old.caseId)).rejects.toThrow("unknown or closed");
  const fresh = await binding.openCase();
  fail(new Error("late failure"));
  await expect(stale).rejects.toThrow("late failure");
  expect(await binding.requireCase(fresh.caseId)).toBe(fresh);
  await binding.close();
});

it("does not restore revoked authority when old identity reappears", async () => {
  const { port, binding } = fixture();
  const { caseId } = await binding.openCase();
  port.inspect.mockResolvedValueOnce({ ...observation, computerName: "other" });
  await expect(binding.requireCase(caseId)).rejects.toThrow("generation changed");
  await expect(binding.requireCase(caseId)).rejects.toThrow("unknown or closed");
  expect(port.inspect).toHaveBeenCalledTimes(2);
  await binding.close();
});
