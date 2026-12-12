import { randomUUID } from "node:crypto";
import { lstat, open, realpath, unlink } from "node:fs/promises";
import { isAbsolute, join, resolve } from "node:path";

import {
  assertManagementIdentity,
  type EnvironmentManagementIntent,
  type EnvironmentManagementPort,
  type ManagementPreflight,
} from "../application/forge/EnvironmentManagement.js";
import { AnalysisCapabilityUnavailableError } from "../domain/analysisErrorCore.js";

export interface ManagementBackend extends Pick<EnvironmentManagementPort, "inspect" | "close"> {
  /** No command string or caller-supplied approval. A returned write is not proof. */
  submit(
    intent: EnvironmentManagementIntent,
    current: ManagementPreflight,
    signal?: AbortSignal,
  ): Promise<void>;
  /** Derive these facts from a fresh observation, not from command success. */
  verify(
    intent: EnvironmentManagementIntent,
    previous: ManagementPreflight,
    signal?: AbortSignal,
  ): Promise<{
    readonly operation: EnvironmentManagementIntent["operation"];
    readonly targetId: string;
    readonly objectName: string;
    readonly previousGeneration: string;
    readonly generation: string;
    readonly affectedCount: number;
    readonly verified: boolean;
  }>;
}

const refuse = (message: string) => new AnalysisCapabilityUnavailableError(
  "forge-environment-management", "forge_environment_management", message,
);

/** A single exclusive journal across all cooperating processes in the same
 * private, persistent management directory. Never expire a lock by PID or age. */
export class JournaledManagementPort implements EnvironmentManagementPort {
  constructor(
    private readonly directory: string,
    private readonly backend: ManagementBackend,
  ) {}

  inspect(intent: EnvironmentManagementIntent, signal?: AbortSignal) {
    return this.backend.inspect(intent, signal);
  }

  close() {
    return this.backend.close();
  }

  async applyOne(
    intent: EnvironmentManagementIntent,
    preflight: ManagementPreflight,
    signal?: AbortSignal,
    recheck?: () => void,
  ) {
    signal?.throwIfAborted();
    assertManagementIdentity(intent, preflight);
    const root = this.directory;
    if (!isAbsolute(root) || resolve(root) !== root ||
        !(await lstat(root)).isDirectory() || await realpath(root) !== root) {
      throw refuse("Management requires an existing canonical private directory");
    }
    const path = join(root, "management.pending.json");
    const file = await open(path, "wx", 0o600).catch((cause: unknown) => {
      if (cause && typeof cause === "object" && "code" in cause && cause.code === "EEXIST")
        throw refuse("Management pending or unresolved; inspect the prior outcome before proceeding");
      throw cause;
    });
    // An interrupted initialization or unknown outcome leaves even an empty
    // journal in place. Never remove a path now owned by a different file.
    let release = false;
    try {
      const identity = await file.stat({ bigint: true });
      const checkOwnership = async () => {
        const entry = await lstat(path, { bigint: true });
        if (!entry.isFile() || entry.nlink !== 1n || entry.ino === 0n ||
            identity.ino !== entry.ino || identity.dev !== entry.dev)
          throw refuse("Management journal ownership changed; stopping without cleanup");
      };
      try {
        await file.writeFile(JSON.stringify({
          version: 1, attempt: randomUUID(), startedAt: new Date().toISOString(),
          operation: intent.operation, targetId: intent.targetId, objectName: intent.objectName,
          generation: preflight.generation,
        }));
        await file.sync();
        release = true;
        signal?.throwIfAborted();
        recheck?.();
        const current = structuredClone(await this.inspect(intent, signal));
        assertManagementIdentity(intent, current);
        if (current.generation !== preflight.generation)
          throw refuse("Management generation changed under the exclusive lock");
        await checkOwnership();
        recheck?.();
        signal?.throwIfAborted();
        release = false;
        const previous = current.generation;
        await this.backend.submit(intent, structuredClone(current), signal);
        const result = await this.backend.verify(intent, current, signal);
        if (result.verified !== true || result.affectedCount !== 1 ||
            result.operation !== intent.operation || result.targetId !== intent.targetId ||
            result.objectName !== intent.objectName || result.previousGeneration !== previous ||
            typeof result.generation !== "string" || !/^[a-f0-9]{64}$/u.test(result.generation) ||
            result.generation === previous) {
          throw refuse("Management postflight did not establish exactly one matching change");
        }
        release = true;
        return { applied: true, operation: result.operation, targetId: result.targetId,
          objectName: result.objectName, previousGeneration: previous, generation: result.generation };
      } finally {
        if (release) {
          await checkOwnership();
          await unlink(path);
        }
      }
    } finally {
      await file.close();
    }
  }
}
