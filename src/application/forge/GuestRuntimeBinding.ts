import { randomUUID } from "node:crypto";
import type {
  GuestRuntimeObservation,
  GuestHealthPort,
} from "./GuestRuntimePort.js";
import {
  AnalysisCancelledError,
  AnalysisCapabilityUnavailableError,
} from "../../domain/analysisErrorCore.js";

export interface GuestRuntimeIdentity {
  readonly guestId: string;
  readonly computerName: string;
  readonly bridgeInstanceId: string;
  readonly bridgeProcessId: number;
  readonly bridgeProcessStartTicks: string;
}
export interface GuestCaseBinding {
  readonly caseId: string;
  readonly runtime: GuestRuntimeIdentity;
}

/** Identity must come from the authenticated transport, never request fields. */
export class GuestRuntimeBinding {
  readonly #cases = new Map<string, GuestCaseBinding>();
  #generation = Symbol();
  #current: GuestRuntimeIdentity | undefined;
  #closed = false;
  constructor(
    readonly guestId: string,
    private readonly transport: GuestHealthPort,
  ) {}

  async inspect(signal?: AbortSignal): Promise<GuestRuntimeIdentity> {
    return (await this.#observe(signal)).runtime;
  }

  async #observe(signal?: AbortSignal) {
    if (this.#closed) throw unavailable("Runtime binding is closed");
    if (signal?.aborted)
      throw new AnalysisCancelledError("guest_case_binding", {
        cause: signal.reason,
      });
    const generation = this.#generation;
    let runtime: GuestRuntimeIdentity;
    try {
      runtime = identity(this.guestId, await this.transport.inspect(signal));
    } catch (cause) {
      if (generation === this.#generation && !signal?.aborted)
        this.invalidateCases();
      throw cause;
    }
    if (signal?.aborted)
      throw new AnalysisCancelledError("guest_case_binding", {
        cause: signal.reason,
      });
    if (this.#closed)
      throw unavailable("Runtime binding closed during observation");
    if (generation !== this.#generation)
      throw unavailable("Guest identity was invalidated during observation");
    // A fresh open or a status observation can be the first witness of a
    // cutover. Retire all older cases before publishing the replacement.
    if (this.#current && !sameRuntime(this.#current, runtime))
      this.invalidateCases();
    this.#current = Object.freeze(runtime);
    return { runtime: this.#current, generation: this.#generation };
  }

  async openCase(signal?: AbortSignal): Promise<GuestCaseBinding> {
    const { runtime, generation } = await this.#observe(signal);
    if (generation !== this.#generation || this.#closed)
      throw unavailable("Guest identity was invalidated during observation");
    const binding = Object.freeze({
      caseId: randomUUID(),
      runtime,
    });
    this.#cases.set(binding.caseId, binding);
    return binding;
  }

  async requireCase(
    caseId: string,
    signal?: AbortSignal,
  ): Promise<GuestCaseBinding> {
    const selected = this.#cases.get(caseId);
    if (selected === undefined)
      throw unavailable("The case is unknown or closed in this runtime owner");
    const { runtime } = await this.#observe(signal);
    if (!sameRuntime(runtime, selected.runtime)) {
      throw unavailable(
        "Guest runtime generation changed; the old case cannot authorize new work",
      );
    }
    if (this.#cases.get(caseId) !== selected)
      throw unavailable("The case closed during runtime observation");
    return selected;
  }

  closeCase(caseId: string): void {
    this.#cases.delete(caseId);
  }
  /** A hypervisor cutover revokes cases without closing the borrowed guest transport. */
  invalidateCases(): void {
    this.#generation = Symbol();
    this.#current = undefined;
    this.#cases.clear();
  }
  async close(): Promise<void> {
    this.#closed = true;
    this.invalidateCases();
    await this.transport.close();
  }
}

const sameRuntime = (a: GuestRuntimeIdentity, b: GuestRuntimeIdentity) =>
  a.guestId === b.guestId &&
  a.computerName === b.computerName &&
  a.bridgeInstanceId === b.bridgeInstanceId &&
  a.bridgeProcessId === b.bridgeProcessId &&
  a.bridgeProcessStartTicks === b.bridgeProcessStartTicks;

const unavailable = (reason: string) =>
  new AnalysisCapabilityUnavailableError(
    "forge-guest",
    "guest_case_binding",
    reason,
  );
const identity = (
  guestId: string,
  health: GuestRuntimeObservation,
): GuestRuntimeIdentity => {
  if (
    health.bridgeInstanceId === undefined ||
    health.bridgeProcessId === undefined ||
    health.bridgeProcessStartTicks === undefined
  )
    throw unavailable(
      "The existing guest bridge does not report its instance and process creation identity; runtime authority remains unavailable",
    );
  return {
    guestId,
    computerName: health.computerName,
    bridgeInstanceId: health.bridgeInstanceId,
    bridgeProcessId: health.bridgeProcessId,
    bridgeProcessStartTicks: health.bridgeProcessStartTicks,
  };
};
