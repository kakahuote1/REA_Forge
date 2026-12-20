import { randomUUID } from "node:crypto";
import {
  AnalysisCancelledError,
  AnalysisCapabilityUnavailableError,
} from "../../domain/analysisErrorCore.js";
import type { JsonValue } from "../../domain/jsonValue.js";
type JsonObject = Record<string, JsonValue>;

export type EnvironmentManagementOperation =
  | "create_snapshot"
  | "revert_snapshot"
  | "delete_snapshot"
  | "delete_instance"
  | "reset_instance"
  | "restore_instance";
export interface EnvironmentManagementIntent {
  readonly operation: EnvironmentManagementOperation;
  readonly targetId: string;
  readonly objectName: string;
  readonly purpose:
    | "before_risky_change"
    | "before_untrusted_execution"
    | "before_toolchain_change"
    | "recovery_checkpoint"
    | "rollback_recovery"
    | "explicit_cleanup";
  readonly necessity: string;
}
export interface ManagementPreflight {
  readonly targetId: string;
  readonly objectName: string;
  /** Observed physical/runtime/chain generation, not caller-supplied identities. */
  readonly generation: string;
  readonly protected: boolean;
  readonly ready: boolean;
  /** Fresh vendor observations, not the requesting client's assertion of ownership. */
  readonly occupancy: "idle" | "borrowed" | "busy" | "unknown";
  /** Prior vendor work, distinct from this port's own exclusive reservation. */
  readonly outstanding: "none" | "pending" | "unknown";
  readonly facts: JsonObject;
}
export interface PreparedEnvironmentManagement {
  readonly proposalId: string;
  readonly intent: EnvironmentManagementIntent;
  readonly preflight: ManagementPreflight;
  readonly expiresAt: number;
  readonly requiresConfirmation: boolean;
}
/** Implementations own OS-level serialization and durable pending/incident journals. */
export interface EnvironmentManagementPort {
  inspect(
    intent: EnvironmentManagementIntent,
    signal?: AbortSignal,
  ): Promise<ManagementPreflight>;
  applyOne(
    intent: EnvironmentManagementIntent,
    preflight: ManagementPreflight,
    signal?: AbortSignal,
    recheck?: () => void,
  ): Promise<JsonObject>;
  close(): Promise<void>;
}
/** Supplied by a trusted client-input/TTY adapter, never constructed from tool arguments. */
export interface ManagementConfirmationPort {
  confirm(
    proposal: PreparedEnvironmentManagement,
    signal?: AbortSignal,
  ): Promise<{
    readonly action: "accept" | "decline" | "cancel";
    readonly typedTarget?: string;
  }>;
}
const NEEDS_CONFIRMATION = new Set<EnvironmentManagementOperation>([
  "delete_snapshot",
  "delete_instance",
  "reset_instance",
  "restore_instance",
]);
const PURPOSES = new Map<EnvironmentManagementOperation, readonly EnvironmentManagementIntent["purpose"][]>([
  ["create_snapshot", ["before_risky_change", "before_untrusted_execution",
    "before_toolchain_change", "recovery_checkpoint"]],
  ["revert_snapshot", ["rollback_recovery"]],
  ["delete_snapshot", ["explicit_cleanup"]],
  ["delete_instance", ["explicit_cleanup"]],
  ["reset_instance", ["explicit_cleanup", "rollback_recovery"]],
  ["restore_instance", ["rollback_recovery"]],
]);

const exactName = (value: string) =>
  typeof value === "string" && value.length > 0 && value.trim() === value &&
  !/[\p{Cc}\p{Cf}*?]/u.test(value);

/** Shared application boundary for one-shot confirmed, serialized management. */
export class EnvironmentManagement {
  readonly #proposals = new Map<string, PreparedEnvironmentManagement>();
  #turn: Promise<void> = Promise.resolve();
  #closed = false;
  readonly #shutdown = new AbortController();
  #incident = false;
  #closing: Promise<void> | undefined;
  #preparing = 0;
  readonly #pending = new Set<Promise<unknown>>();
  constructor(
    private readonly transport: EnvironmentManagementPort,
    private readonly now: () => number = Date.now,
  ) {}

  async prepare(
    input: EnvironmentManagementIntent,
    signal?: AbortSignal,
  ): Promise<PreparedEnvironmentManagement> {
    this.#active(signal);
    const intent = Object.freeze(structuredClone(input));
    if (
      !PURPOSES.get(intent.operation)?.includes(intent.purpose) ||
      !exactName(intent.targetId) ||
      !exactName(intent.objectName) ||
      typeof intent.necessity !== "string" ||
      intent.necessity.trim().length < 16
    )
      throw unavailable(
        "Management needs one exact target/object, an allowed purpose and a substantive necessity record",
      );
    if (
      (intent.operation === "create_snapshot" ||
        intent.operation === "revert_snapshot") &&
      (intent.purpose === "explicit_cleanup" ||
        /\b(?:routine|convenience|just in case)\b|随便|例行/iu.test(
          intent.necessity,
        ))
    )
      throw unavailable(
        "Snapshot creation/revert cannot be routine; the task must make the necessity substantive",
      );
    for (const [id, proposal] of this.#proposals)
      if (proposal.expiresAt <= this.now()) this.#proposals.delete(id);
    if (this.#proposals.size + this.#preparing >= 64)
      throw unavailable(
        "Too many pending management proposals; close or expire existing proposals",
      );
    this.#preparing++;
    let preflight: ManagementPreflight;
    try {
      preflight = await this.#observe(intent, signal);
    } finally {
      this.#preparing--;
    }
    this.#active(signal);
    assertManagementIdentity(intent, preflight);
    const proposal = Object.freeze({
      proposalId: randomUUID(),
      intent,
      preflight,
      expiresAt: this.now() + 10 * 60 * 1000,
      requiresConfirmation: NEEDS_CONFIRMATION.has(intent.operation),
    });
    this.#proposals.set(proposal.proposalId, proposal);
    return structuredClone(proposal);
  }

  async execute(
    proposalId: string,
    confirmation?: ManagementConfirmationPort,
    signal?: AbortSignal,
  ): Promise<JsonObject> {
    this.#active(signal);
    const proposal = this.#proposals.get(proposalId);
    if (!proposal)
      throw unavailable("Management proposal is unknown, consumed or expired");
    // Consume before awaiting UI or a queue: cancellation/replay never reuses approval.
    this.#proposals.delete(proposalId);
    // The human prompt and the write are one serialized turn. No pending
    // response can authorize an operation after another turn reports an incident.
    const previous = this.#turn;
    let release!: () => void;
    const finished = new Promise<void>((resolve) => {
      release = resolve;
    });
    // An abandoned queue slot must not release its predecessor's lock.
    this.#turn = previous.then(() => finished);
    try {
      await this.#waitForInput(proposal, signal, () => previous);
      this.#current(proposal, signal);
      if (proposal.requiresConfirmation) {
        if (!confirmation)
          throw unavailable(
            "A separate trusted client-input confirmation is required; tool parameters cannot supply it",
          );
        const response = await this.#waitForInput(proposal, signal, (lifetime) =>
          confirmation.confirm(structuredClone(proposal), lifetime),
        );
        this.#current(proposal, signal);
        if (
          response.action !== "accept" ||
          response.typedTarget !== proposal.preflight.objectName
        )
          throw unavailable(
            "The exact preflighted object was not separately confirmed by the user",
          );
      }
      const current = await this.#observe(proposal.intent, signal);
      this.#current(proposal, signal);
      assertManagementIdentity(proposal.intent, current);
      if (current.generation !== proposal.preflight.generation)
        throw unavailable(
          "Target or snapshot/disk chain changed after preflight; the old confirmation is invalid",
        );
      try {
        // The port rechecks under its OS lock, journals pending before mutation,
        // performs exactly one command, and verifies the actual postflight.
        const receipt = await this.#own(
          this.transport.applyOne(proposal.intent, current, signal, () =>
            this.#current(proposal, signal),
          ),
        );
        if (
          receipt.applied !== true ||
          receipt.operation !== proposal.intent.operation ||
          receipt.targetId !== proposal.intent.targetId ||
          receipt.objectName !== proposal.intent.objectName ||
          receipt.previousGeneration !== proposal.preflight.generation ||
          typeof receipt.generation !== "string" ||
          !/^[a-f0-9]{64}$/u.test(receipt.generation) ||
          receipt.generation === proposal.preflight.generation
        )
          throw unavailable("Management postflight did not confirm the requested operation");
        return receipt;
      } catch (cause) {
        this.#incident = true;
        this.#proposals.clear();
        throw cause; // No automatic retry; the durable port journal survives reconnect.
      }
    } finally {
      release();
    }
  }

  discard(proposalId: string): void {
    this.#proposals.delete(proposalId);
  }
  close(): Promise<void> {
    this.#closed = true;
    this.#shutdown.abort();
    this.#proposals.clear();
    // A human prompt may still be open. It has no transport lease and cannot
    // pass #current after closure. Drain just the actual transport owners.
    this.#closing ??= Promise.allSettled(this.#pending)
      .then(() => this.transport.close())
      .catch((cause: unknown) => {
        this.#closing = undefined;
        throw cause;
      });
    return this.#closing;
  }

  // Race only the queue and the external prompt. Transport operations must
  // always settle under their existing ownership, including during shutdown.
  async #waitForInput<T>(
    proposal: PreparedEnvironmentManagement,
    signal: AbortSignal | undefined,
    start: (lifetime: AbortSignal) => Promise<T>,
  ): Promise<T> {
    this.#current(proposal, signal);
    const deadline = new AbortController();
    const lifetime = AbortSignal.any([
      this.#shutdown.signal,
      deadline.signal,
      ...(signal ? [signal] : []),
    ]);
    const timer = setTimeout(
      () => deadline.abort(),
      Math.max(0, proposal.expiresAt - this.now()),
    );
    let stop!: () => void;
    const interrupted = new Promise<never>((_, reject) => {
      stop = () => {
        if (signal?.aborted) {
          reject(new AnalysisCancelledError("forge_environment_management", {
            cause: signal.reason,
          }));
        } else {
          reject(unavailable(this.#closed
            ? "Management owner is closed"
            : "Management proposal expired while waiting for confirmation"));
        }
      };
      lifetime.addEventListener("abort", stop, { once: true });
    });
    try {
      const answer = await Promise.race([interrupted, start(lifetime)]);
      this.#current(proposal, signal);
      if (deadline.signal.aborted)
        throw unavailable("Management proposal expired while awaiting its turn");
      return answer;
    } finally {
      clearTimeout(timer);
      lifetime.removeEventListener("abort", stop);
    }
  }

  async #own<T>(operation: Promise<T>): Promise<T> {
    this.#pending.add(operation);
    try {
      return await operation;
    } finally {
      this.#pending.delete(operation);
    }
  }

  async #observe(intent: EnvironmentManagementIntent, signal?: AbortSignal) {
    const result = await this.#own(this.transport.inspect(intent, signal));
    return Object.freeze(structuredClone(result));
  }

  #current(proposal: PreparedEnvironmentManagement, signal?: AbortSignal): void {
    this.#active(signal);
    if (!(this.now() < proposal.expiresAt))
      throw unavailable("Management proposal expired while awaiting its turn");
  }
  #active(signal?: AbortSignal): void {
    if (signal?.aborted)
      throw new AnalysisCancelledError("forge_environment_management", {
        cause: signal.reason,
      });
    if (this.#closed || this.#incident)
      throw unavailable(
        "Management owner is closed or latched after an unresolved incident",
      );
  }
}

export function assertManagementIdentity(
  intent: EnvironmentManagementIntent,
  observed: ManagementPreflight,
): void {
  if (
    observed.ready !== true ||
    typeof observed.protected !== "boolean" ||
    typeof observed.generation !== "string" ||
    observed.targetId !== intent.targetId ||
    observed.objectName !== intent.objectName ||
    !/^[a-f0-9]{64}$/u.test(observed.generation)
  )
    throw unavailable(
      "Preflight did not establish the exact stable target/object and generation",
    );
  if (observed.occupancy !== "idle" || observed.outstanding !== "none")
    throw unavailable(
      "Management requires an idle target with no outstanding vendor operation",
    );
  if (observed.protected && NEEDS_CONFIRMATION.has(intent.operation))
    throw unavailable(
      "The protected baseline or instance is never a destructive candidate",
    );
}
const unavailable = (message: string) =>
  new AnalysisCapabilityUnavailableError(
    "forge-environment-management",
    "forge_environment_management",
    message,
  );
