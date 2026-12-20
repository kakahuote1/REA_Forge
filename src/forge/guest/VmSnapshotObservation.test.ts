import { expect, it } from "vitest";
import { observeVmSnapshot } from "./VmSnapshotObservation.js";

const selected = { guestId: "fixture", vmx: "X:/fixture.vmx", currentUid: "8", name: "baseline" };
const report = {
  vmx: selected.vmx, vmRunning: false, vmrun: { exitCode: 0, timedOut: false },
  state: "stable", metadataReadError: null, blockers: [],
  metadata: { currentUid: "8", count: 1, needsConsolidation: false, present: true },
};

it("never treats a preserved checkpoint, an active VM or an absent lease as idle", () => {
  const inspect = (data: unknown, state?: string) =>
    observeVmSnapshot(selected, data, [selected.name], state);
  expect(inspect(report, "checkpoint.vmss")).toMatchObject({
    protected: true, ready: false, occupancy: "borrowed", outstanding: "none",
  });
  expect(inspect(report).occupancy).toBe("unknown");
  expect(inspect({ ...report, vmRunning: true }).occupancy).toBe("busy");
  expect(inspect({ ...report, blockers: ["pending"] }).outstanding).toBe("pending");
  expect(inspect({ ...report, state: "unknown" }).outstanding).toBe("unknown");
});

it("rejects cross-VM, stale, ambiguous and incomplete snapshot observations", () => {
  const inspect = (data: unknown, names = [selected.name]) =>
    observeVmSnapshot(selected, data, names, undefined);
  expect(() => inspect({ ...report, vmx: "X:/different.vmx" })).toThrow();
  expect(() => inspect({ ...report, metadata: { ...report.metadata, currentUid: "9" } })).toThrow();
  expect(() => inspect(report, ["other"])).toThrow();
  expect(() => inspect({ ...report, metadata: { ...report.metadata, count: 2 } },
    [selected.name, selected.name])).toThrow();
  expect(() => inspect({ ...report, metadataReadError: "not available" })).toThrow();
});
