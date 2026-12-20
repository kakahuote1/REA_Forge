import { createHash } from "node:crypto";
import { z } from "zod";
import type { ManagementPreflight } from "../../application/forge/EnvironmentManagement.js";
import { AnalysisCapabilityUnavailableError } from "../../domain/analysisErrorCore.js";

const health = z.object({
  vmx: z.string().min(1),
  vmRunning: z.boolean(),
  vmrun: z.object({ exitCode: z.literal(0), timedOut: z.literal(false) }),
  metadataReadError: z.null(),
  metadata: z.object({
    present: z.literal(true),
    currentUid: z.string().regex(/^[1-9][0-9]*$/u),
    count: z.int().positive(),
    needsConsolidation: z.boolean(),
  }),
  state: z.string(),
  blockers: z.array(z.string()),
});

interface SnapshotSelection {
  readonly guestId: string;
  readonly vmx: string;
  readonly currentUid: string;
  readonly name: string;
}

/** Trusted transport observations only. No user input can assert VM ownership.
 * This read-only source lacks a verified disk-chain lease. Never infer write
 * authority from an empty blocker list or a VM missing from the running list.
 */
export function observeVmSnapshot(
  selected: SnapshotSelection,
  observation: unknown,
  tree: readonly string[],
  checkpoint: string | undefined,
): ManagementPreflight {
  const response = health.safeParse(observation);
  if (!response.success ||
      !selected.guestId || !selected.name || selected.name.trim() !== selected.name ||
      response.data.vmx !== selected.vmx ||
      response.data.metadata.currentUid !== selected.currentUid ||
      response.data.metadata.count !== tree.length ||
      new Set(tree).size !== tree.length || !tree.includes(selected.name))
    throw new AnalysisCapabilityUnavailableError(
      "forge-environment-management", "forge_environment_management",
      "Cannot bind the selected VM and snapshot to one observed inventory",
    );
  const { metadata, vmRunning, state, blockers } = response.data;
  const pending = metadata.needsConsolidation || blockers.length !== 0;
  const suspended = !vmRunning && typeof checkpoint === "string" && checkpoint.length > 0;
  return {
    targetId: selected.guestId,
    objectName: selected.name,
    protected: true,
    ready: false,
    generation: createHash("sha256")
      .update(JSON.stringify([selected.vmx, metadata.currentUid, tree, vmRunning, checkpoint, state]))
      .digest("hex"),
    occupancy: vmRunning ? "busy" : suspended ? "borrowed" : "unknown",
    outstanding: pending ? "pending" : state === "stable" ? "none" : "unknown",
    facts: { currentUid: metadata.currentUid, count: metadata.count, suspended, vmRunning },
  };
}
