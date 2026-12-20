import { randomUUID } from "node:crypto";
import type { ManagementPreflight } from "./EnvironmentManagement.js";
import {
  AnalysisCancelledError,
  AnalysisCapabilityUnavailableError,
} from "../../domain/analysisErrorCore.js";
import type {
  LdPlayerInstanceObservation,
  LdPlayerObservationPort,
} from "./LdPlayerRuntimePort.js";

export interface LdPlayerCase {
  readonly caseId: string;
  readonly instanceIndex: number;
  readonly physicalGeneration: string;
  readonly machineUuid: string;
}

/** An instance case is not a lease to signal a PID or assume an Android boot generation. */
export class LdPlayerCaseBinding {
  readonly #cases = new Map<string, LdPlayerCase>();
  // One epoch per observed index, never a retained case ID or a process lease.
  readonly #epochs = new Map<number, { identity?: InstanceIdentity }>();
  #closed = false;
  constructor(private readonly transport: LdPlayerObservationPort) {}

  async openCase(
    index: number,
    signal?: AbortSignal,
  ): Promise<{
    binding: LdPlayerCase;
    observation: LdPlayerInstanceObservation;
  }> {
    this.#active(signal);
    if (!Number.isSafeInteger(index) || index <= 0 || index > 9999)
      throw unavailable(
        "Select one existing nonzero LDPlayer instance; instance0 is not in scope",
      );
    const { observation, epoch } = await this.#inspect(index, signal);
    this.#active(signal);
    if (this.#epochs.get(index) !== epoch)
      throw unavailable("Instance invalidated during observation");
    const binding = Object.freeze({
      caseId: randomUUID(),
      instanceIndex: index,
      physicalGeneration: observation.physicalGeneration,
      machineUuid: observation.machineUuid,
    });
    this.#cases.set(binding.caseId, binding);
    return { binding, observation };
  }

  async requireCase(
    caseId: string,
    signal?: AbortSignal,
  ): Promise<{
    binding: LdPlayerCase;
    observation: LdPlayerInstanceObservation;
  }> {
    this.#active(signal);
    const binding = this.#cases.get(caseId);
    if (!binding)
      throw unavailable("The LDPlayer case is unknown or closed in this owner");
    const { observation } = await this.#inspect(binding.instanceIndex, signal);
    this.#active(signal);
    if (!sameInstance(binding, observation)) {
      throw unavailable(
        "LDPlayer instance was replaced; old case authority is invalid",
      );
    }
    if (this.#cases.get(caseId) !== binding)
      throw unavailable("The LDPlayer case closed during observation");
    return { binding, observation };
  }

  /** Read-only: even a stopped instance is not a grant to perform a mutation. */
  async inspectManagement(caseId: string, signal?: AbortSignal): Promise<ManagementPreflight> {
    const { observation, binding } = await this.requireCase(caseId, signal);
    const evidence = observation.identityEvidence;
    const pending = evidence?.outstanding;
    const runtime = observation.runtime;
    const noProcesses = runtime.playerPid === null && runtime.vmPid === null &&
      runtime.playerStartTicks === null && runtime.vmStartTicks === null;
    const stopped = evidence?.stopped === true && evidence.runtimeState === 0 &&
      observation.androidStarted === false && noProcesses;
    const registered = evidence?.registeredCreation === true;
    return {
      targetId: "ldplayer:" + binding.instanceIndex,
      objectName: observation.name,
      generation: binding.physicalGeneration,
      protected: !registered,
      ready: registered && stopped && pending === "none",
      occupancy: !registered ? "borrowed" : stopped ? "idle" :
        observation.androidStarted || !noProcesses ? "busy" : "unknown",
      outstanding: pending === "none" || pending === "pending" ? pending : "unknown",
      facts: { machineUuid: binding.machineUuid, stopped, registered },
    };
  }

  async #inspect(index: number, signal?: AbortSignal) {
    let epoch = this.#epochs.get(index);
    if (!epoch) {
      epoch = {};
      this.#epochs.set(index, epoch);
    }
    try {
      const observed = await this.transport.inspect(index, signal);
      if (observed.index !== index || !/^[a-f0-9]{64}$/u.test(observed.physicalGeneration))
        throw unavailable(
          "Cannot verify the exact instance; it may have been replaced",
        );
      this.#active(signal);
      if (this.#epochs.get(index) !== epoch)
        throw unavailable("Instance invalidated during observation");
      if (epoch.identity && !sameInstance(epoch.identity, observed)) {
        this.invalidateInstance(index);
        epoch = {};
        this.#epochs.set(index, epoch);
      }
      epoch.identity ??= {
          instanceIndex: index,
          physicalGeneration: observed.physicalGeneration,
          machineUuid: observed.machineUuid,
        };
      return { observation: observed, epoch };
    } catch (cause) {
      if (!signal?.aborted && this.#epochs.get(index) === epoch)
        this.invalidateInstance(index);
      throw cause;
    }
  }

  closeCase(caseId: string): void {
    this.#cases.delete(caseId);
  }
  invalidateInstance(index: number): void {
    this.#epochs.delete(index);
    for (const [key, value] of this.#cases)
      if (value.instanceIndex === index) this.#cases.delete(key);
  }
  async close(): Promise<void> {
    this.#closed = true;
    this.#epochs.clear();
    this.#cases.clear();
    await this.transport.close();
  }
  #active(signal?: AbortSignal): void {
    if (signal?.aborted)
      throw new AnalysisCancelledError("forge_ldplayer_case_binding", {
        cause: signal.reason,
      });
    if (this.#closed) throw unavailable("The LDPlayer case owner is closed");
  }
}
type InstanceIdentity = Omit<LdPlayerCase, "caseId">;
const sameInstance = (binding: InstanceIdentity, seen: LdPlayerInstanceObservation) =>
  seen.index === binding.instanceIndex &&
  seen.physicalGeneration === binding.physicalGeneration &&
  seen.machineUuid === binding.machineUuid;

const unavailable = (message: string) =>
  new AnalysisCapabilityUnavailableError(
    "forge-ldplayer",
    "forge_ldplayer_case_binding",
    message,
  );
