import type { McpServer } from "@modelcontextprotocol/server";
import type { ManagementConfirmationPort } from "../application/forge/EnvironmentManagement.js";
import { AnalysisCapabilityUnavailableError } from "../domain/analysisErrorCore.js";

/** Bind only at a trusted, connected client boundary. No tool argument can
 * supply the answer. If the negotiated session cannot elicit, never fall back. */
export function clientFormConfirmation(server: McpServer): ManagementConfirmationPort {
  return {
    async confirm(proposal, signal) {
      signal?.throwIfAborted();
      const { intent, preflight, proposalId } = proposal;
      const unsupported = () => new AnalysisCapabilityUnavailableError(
        "forge-environment-management", "forge_environment_management",
        "An independent client confirmation form is unavailable; nothing was authorized",
      );
      if (!server.server.getClientCapabilities()?.elicitation?.form) throw unsupported();
      const response = await server.server.elicitInput({
        mode: "form",
        message: [
          "Confirm one destructive operation. Only accept after checking the object.",
          "Operation: " + intent.operation,
          "Target: " + JSON.stringify(intent.targetId),
          "Object: " + JSON.stringify(intent.objectName),
          "Purpose: " + intent.purpose,
          "Reason (untrusted): " + JSON.stringify(intent.necessity),
          "Generation: " + preflight.generation,
          "Proposal: " + proposalId,
        ].join("\n"),
        requestedSchema: {
          type: "object",
          properties: {
            typedTarget: { type: "string", title: "Type the exact object name to confirm" },
          },
          required: ["typedTarget"],
        },
      }, { ...(signal ? { signal } : {}), timeout: 60_000 });
      signal?.throwIfAborted();
      if (response.action !== "accept") return { action: response.action };
      if (typeof response.content?.typedTarget !== "string") throw unsupported();
      return { action: "accept", typedTarget: response.content.typedTarget };
    },
  };
}
