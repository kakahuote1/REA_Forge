import {
  EnvironmentManagement,
  type ManagementConfirmationPort,
} from "../application/forge/EnvironmentManagement.js";
import { JournaledManagementPort, type ManagementBackend } from "../forge/JournaledManagementPort.js";

/** One operator-owned journal shared by all sessions; the client and directory
 * come from the composition boundary, never from a tool call. */
export function composeManagementSession(
  directory: string,
  backend: ManagementBackend,
  confirmation: ManagementConfirmationPort,
) {
  const owner = new EnvironmentManagement(new JournaledManagementPort(directory, backend));
  return {
    prepare: owner.prepare.bind(owner),
    discard: owner.discard.bind(owner),
    execute: (proposalId: string, signal?: AbortSignal) =>
      owner.execute(proposalId, confirmation, signal),
    close: () => owner.close(),
  };
}
