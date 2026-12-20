import { expect, it, vi } from "vitest";
import { EnvironmentManagement, type EnvironmentManagementIntent, type EnvironmentManagementPort, type ManagementPreflight } from "./EnvironmentManagement.js";

const intent: EnvironmentManagementIntent = { operation: "delete_snapshot", targetId: "win10", objectName: "one-exact-snapshot", purpose: "explicit_cleanup", necessity: "The selected obsolete snapshot has an individually reviewed backup and disk chain." };
const observed: ManagementPreflight = { targetId: intent.targetId, objectName: intent.objectName, generation: "a".repeat(64), protected: false, ready: true, occupancy: "idle", outstanding: "none", facts: {} };
const receipt = {
  applied: true, operation: intent.operation, targetId: intent.targetId,
  objectName: intent.objectName, previousGeneration: observed.generation,
  generation: "b".repeat(64),
};
const fixture = () => {
  const port: EnvironmentManagementPort = { inspect: vi.fn(async () => structuredClone(observed)), applyOne: vi.fn(async () => structuredClone(receipt)), close: vi.fn(async () => undefined) };
  let now = 100;
  return { port, owner: new EnvironmentManagement(port, () => now), expire: () => { now += 600001; } };
};
const confirmed = { confirm: vi.fn(async () => ({ action: "accept" as const, typedTarget: intent.objectName })) };

it("fails closed before a prompt for missing ownership or outstanding state", async () => {
  const { port, owner } = fixture();
  for (const field of ["occupancy", "outstanding"] as const) {
    const incomplete = { ...observed };
    Reflect.deleteProperty(incomplete, field);
    vi.mocked(port.inspect).mockResolvedValueOnce(incomplete);
    await expect(owner.prepare(intent)).rejects.toThrow("idle target");
  }
  expect(port.applyOne).not.toHaveBeenCalled();
  await owner.close();
});

it("consumes approval when the idle target becomes borrowed while waiting for input", async () => {
  const { port, owner } = fixture();
  const proposal = await owner.prepare(intent);
  vi.mocked(port.inspect).mockResolvedValueOnce({ ...observed, occupancy: "borrowed" });
  await expect(owner.execute(proposal.proposalId, confirmed)).rejects.toThrow("idle target");
  await expect(owner.execute(proposal.proposalId, confirmed)).rejects.toThrow("consumed");
  expect(port.applyOne).not.toHaveBeenCalled();
  await owner.close();
});

it("consumes proposals before requiring separate trusted confirmation; arguments never authorize deletion", async () => {
  const { port, owner } = fixture();
  const proposal = await owner.prepare(intent);
  await expect(owner.execute(proposal.proposalId)).rejects.toThrow("separate trusted");
  await expect(owner.execute(proposal.proposalId, confirmed)).rejects.toThrow("consumed");
  expect(port.applyOne).not.toHaveBeenCalled();
  await owner.close();
});
it.each(["decline", "cancel", "wrong-target"])("refuses %s without invoking the management writer", async (action) => {
  const { port, owner } = fixture();
  const proposal = await owner.prepare(intent);
  await expect(owner.execute(proposal.proposalId, { confirm: async () => action === "wrong-target" ? { action: "accept", typedTarget: "other-snapshot" } : { action: action as "decline" | "cancel" } })).rejects.toThrow("not separately confirmed");
  expect(port.applyOne).not.toHaveBeenCalled(); await owner.close();
});
it("uses exact one-shot confirmation and rechecks generation before applyOne", async () => {
  const { port, owner } = fixture(); const proposal = await owner.prepare(intent);
  expect(await owner.execute(proposal.proposalId, confirmed)).toEqual(receipt);
  expect(port.inspect).toHaveBeenCalledTimes(2); expect(port.applyOne).toHaveBeenCalledTimes(1);
  await expect(owner.execute(proposal.proposalId, confirmed)).rejects.toThrow("consumed"); await owner.close();
});
it("rejects expiration, protected baselines, missing identity and changed preflight", async () => {
  const { port, owner, expire } = fixture(); const proposal = await owner.prepare(intent); expire();
  await expect(owner.execute(proposal.proposalId, confirmed)).rejects.toThrow("expired");
  vi.mocked(port.inspect).mockResolvedValueOnce({ ...observed, protected: true });
  await expect(owner.prepare(intent)).rejects.toThrow("protected baseline");
  vi.mocked(port.inspect).mockResolvedValueOnce({ ...observed, generation: "" });
  await expect(owner.prepare(intent)).rejects.toThrow("exact stable");
  const changed = await owner.prepare(intent); vi.mocked(port.inspect).mockResolvedValueOnce({ ...observed, generation: "b".repeat(64) });
  await expect(owner.execute(changed.proposalId, confirmed)).rejects.toThrow("changed after preflight");
  expect(port.applyOne).not.toHaveBeenCalled(); await owner.close();
});
it.each(["routine preparation for another ordinary task", "例行准备测试使用，不存在特别变更必要"])("does not create or revert snapshots as routine preparation", async (necessity) => {
  const { port, owner } = fixture();
  await expect(owner.prepare({ ...intent, operation: "create_snapshot", purpose: "before_risky_change", necessity })).rejects.toThrow("cannot be routine");
  expect(port.inspect).not.toHaveBeenCalled(); await owner.close();
});
it("serializes different confirmed proposals and latches any unresolved write failure", async () => {
  const { port, owner } = fixture(); const one = await owner.prepare(intent); const two = await owner.prepare(intent);
  let settle!: () => void; const held = new Promise<void>(resolve => { settle = resolve; });
  vi.mocked(port.applyOne).mockImplementationOnce(async () => { await held; return receipt; }).mockRejectedValueOnce(new Error("postflight disk-chain check failed"));
  const first = owner.execute(one.proposalId, confirmed); const second = owner.execute(two.proposalId, confirmed);
  await vi.waitFor(() => expect(port.applyOne).toHaveBeenCalledTimes(1)); settle(); await first;
  await expect(second).rejects.toThrow("postflight disk-chain");
  await expect(owner.prepare(intent)).rejects.toThrow("latched");
  expect(port.applyOne).toHaveBeenCalledTimes(2); await owner.close();
});
it("close during external confirmation revokes authority before the management writer", async () => {
  const { port, owner } = fixture(); const proposal = await owner.prepare(intent);
  let accept!: () => void; const held = new Promise<void>(resolve => { accept = resolve; });
  const pending = owner.execute(proposal.proposalId, { confirm: async () => { await held; return { action: "accept", typedTarget: intent.objectName }; } });
  const rejected = expect(pending).rejects.toThrow("closed"); await owner.close(); accept(); await rejected;
  expect(port.applyOne).not.toHaveBeenCalled();
});

it("binds the intent before the first await and rejects expired final inspections", async () => {
  const { port, owner, expire } = fixture();
  const borrowed = { ...intent };
  const pending = owner.prepare(borrowed);
  borrowed.operation = "create_snapshot";
  const prepared = await pending;
  expect(prepared.intent.operation).toBe("delete_snapshot");
  expect(prepared.requiresConfirmation).toBe(true);
  vi.mocked(port.inspect).mockImplementationOnce(async () => {
    expire();
    return structuredClone(observed);
  });
  await expect(owner.execute(prepared.proposalId, confirmed)).rejects.toThrow("expired");
  expect(port.applyOne).not.toHaveBeenCalled();
  await owner.close();
});

it("requires a known protection state and a fresh single-object authorization", async () => {
  const { port, owner } = fixture();
  vi.mocked(port.inspect).mockResolvedValueOnce({
    ...observed, protected: undefined as unknown as boolean,
  });
  await expect(owner.prepare(intent)).rejects.toThrow("exact stable");
  for (const value of [" ", "one\ntwo", "*", "  name"]) {
    await expect(owner.prepare({ ...intent, objectName: value })).rejects.toThrow("one exact");
  }
  await expect(owner.prepare({ ...intent, purpose: "before_toolchain_change" })).rejects.toThrow();
  await expect(owner.prepare({ ...intent, operation: "revert_snapshot", purpose: "before_risky_change" })).rejects.toThrow();
  expect(port.applyOne).not.toHaveBeenCalled();
  await owner.close();
});

it("never passes stale queued authority to a second confirmation or a writer", async () => {
  const { port, owner } = fixture();
  const one = await owner.prepare(intent);
  const two = await owner.prepare(intent);
  const prompt = vi.fn(async () => ({ action: "accept" as const, typedTarget: intent.objectName }));
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  vi.mocked(port.applyOne).mockImplementationOnce(async () => {
    await held;
    return { applied: false };
  });
  const first = owner.execute(one.proposalId, { confirm: prompt });
  const second = owner.execute(two.proposalId, { confirm: prompt });
  const rejected = Promise.all([
    expect(first).rejects.toThrow("postflight"),
    expect(second).rejects.toThrow("latched"),
  ]);
  await vi.waitFor(() => expect(port.applyOne).toHaveBeenCalledTimes(1));
  release();
  await rejected;
  expect(prompt).toHaveBeenCalledTimes(1);
  expect(port.applyOne).toHaveBeenCalledTimes(1);
  await owner.close();
});

it("drains an in-flight inspection before transport close and shares concurrent close", async () => {
  const { port, owner } = fixture();
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  vi.mocked(port.inspect).mockImplementationOnce(async () => {
    await held;
    return structuredClone(observed);
  });
  const result = expect(owner.prepare(intent)).rejects.toThrow("closed");
  const stopping = [owner.close(), owner.close()];
  await Promise.resolve();
  expect(port.close).not.toHaveBeenCalled();
  release();
  await Promise.all([...stopping, result]);
  expect(port.close).toHaveBeenCalledTimes(1);
});

it("does not let concurrent inspections exceed the proposal limit", async () => {
  const { owner, port } = fixture();
  const batch = await Promise.allSettled(Array.from({ length: 65 }, () => owner.prepare(intent)));
  expect(batch.filter(({ status }) => status === "fulfilled")).toHaveLength(64);
  expect(port.inspect).toHaveBeenCalledTimes(64);
  await owner.close();
});

it("revokes a silent confirmation on close even if the UI ignores abort", async () => {
  const { owner, port } = fixture();
  const proposal = await owner.prepare(intent);
  let started!: (value: AbortSignal | undefined) => void;
  const shown = new Promise<AbortSignal | undefined>((resolve) => { started = resolve; });
  const result = owner.execute(proposal.proposalId, {
    confirm: (_, signal) => { started(signal); return new Promise<never>(() => {}); },
  });
  const rejected = expect(result).rejects.toThrow("closed");
  const lifetime = await shown;
  await owner.close();
  await rejected;
  expect(lifetime?.aborted).toBe(true);
  expect(port.applyOne).not.toHaveBeenCalled();
}, 2000);

it("cancels an open prompt and cannot use a late answer on the next turn", async () => {
  const { owner, port } = fixture();
  const proposal = await owner.prepare(intent);
  const abort = new AbortController();
  let answer!: () => void;
  let opened!: () => void;
  const shown = new Promise<void>((resolve) => { opened = resolve; });
  const pending = owner.execute(proposal.proposalId, {
    confirm: () => new Promise((resolve) => {
      answer = () => resolve({ action: "accept", typedTarget: intent.objectName });
      opened();
    }),
  }, abort.signal);
  await shown;
  const rejected = expect(pending).rejects.toThrow("cancelled");
  abort.abort();
  await rejected;
  answer();
  const next = await owner.prepare(intent);
  await expect(owner.execute(next.proposalId)).rejects.toThrow("separate trusted");
  expect(port.applyOne).not.toHaveBeenCalled();
  await owner.close();
}, 2000);

it("expires a stalled prompt and ignores a late exact confirmation", async () => {
  vi.useFakeTimers();
  const { owner, port } = fixture();
  try {
    const proposal = await owner.prepare(intent);
    let answer!: () => void;
    const pending = owner.execute(proposal.proposalId, {
      confirm: () => new Promise((resolve) => {
        answer = () => resolve({ action: "accept", typedTarget: intent.objectName });
      }),
    });
    const declined = expect(pending).rejects.toThrow("expired");
    await vi.advanceTimersByTimeAsync(600_000);
    await declined;
    answer();
    await expect(owner.execute(proposal.proposalId, confirmed)).rejects.toThrow("consumed");
    expect(port.applyOne).not.toHaveBeenCalled();
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    await owner.close();
    vi.useRealTimers();
  }
}, 2000);

it("cancels a queued request promptly without opening a gap in the writer queue", async () => {
  const { owner, port } = fixture();
  const first = await owner.prepare(intent);
  const second = await owner.prepare(intent);
  const third = await owner.prepare(intent);
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  vi.mocked(port.applyOne).mockImplementationOnce(async () => {
    await gate;
    return receipt;
  });
  const one = owner.execute(first.proposalId, confirmed);
  const controller = new AbortController();
  const prompt = vi.fn(async () => ({ action: "accept" as const, typedTarget: intent.objectName }));
  const two = owner.execute(second.proposalId, { confirm: prompt }, controller.signal);
  const three = owner.execute(third.proposalId, { confirm: prompt });
  const rejected = expect(two).rejects.toThrow("cancelled");
  try {
    await vi.waitFor(() => expect(port.applyOne).toHaveBeenCalledTimes(1));
    controller.abort();
    await rejected;
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(prompt).not.toHaveBeenCalled();
    expect(port.applyOne).toHaveBeenCalledTimes(1);
  } finally {
    release();
    await Promise.allSettled([one, two, three]);
    await owner.close();
  }
  expect(port.applyOne).toHaveBeenCalledTimes(2);
  expect(prompt).toHaveBeenCalledTimes(1);
}, 3000);

it("keeps cleanup ownership when closing fails and allows only a cleanup retry", async () => {
  const { port, owner } = fixture();
  vi.mocked(port.close).mockRejectedValueOnce(new Error("cleanup incomplete"));
  await expect(owner.close()).rejects.toThrow("cleanup incomplete");
  await expect(owner.prepare(intent)).rejects.toThrow("closed");
  await owner.close();
  await owner.close();
  expect(port.close).toHaveBeenCalledTimes(2);
});

it("does not accept an unbound success flag or reuse a proposal after a missing postflight", async () => {
  const { port, owner } = fixture();
  const proposal = await owner.prepare(intent);
  vi.mocked(port.applyOne).mockResolvedValueOnce({ applied: true });
  await expect(owner.execute(proposal.proposalId, confirmed)).rejects.toThrow("postflight");
  await expect(owner.prepare(intent)).rejects.toThrow("latched");
  await owner.close();
});
