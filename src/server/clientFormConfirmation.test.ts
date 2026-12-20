import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { McpServer } from "@modelcontextprotocol/server";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { composeManagementSession } from "../composition/forgeManagement.js";
import type { ManagementBackend } from "../forge/JournaledManagementPort.js";
import { clientFormConfirmation } from "./clientFormConfirmation.js";

const intent = {
  operation: "delete_snapshot", targetId: "synthetic-vm", objectName: "归档 01",
  purpose: "explicit_cleanup", necessity: "Individually reviewed mock backup",
} as const;

it.each(["accept", "decline", "cancel", "wrong", "unsupported", "drift", "borrowed", "pending", "postflight"])(
  "uses a separate SDK client form and a persistent single-writer check: %s", async scenario => {
    const directory = await mkdtemp(join(tmpdir(), "management-mcp-"));
    const client = new Client({ name: "isolated-test", version: "1" },
      { capabilities: scenario === "unsupported" ? {} : { elicitation: { form: {} } } });
    const server = new McpServer({ name: "fixture", version: "1" });
    const messages: string[] = [];
    if (scenario !== "unsupported") {
      client.setRequestHandler("elicitation/create", async request => {
        messages.push(request.params.message);
        if (scenario === "cancel" || scenario === "decline")
          return { action: scenario };
        return { action: "accept", content: {
          typedTarget: scenario === "wrong" ? "another" : intent.objectName,
        } };
      });
    }
    const generation = "f".repeat(64);
    let inspected = 0;
    const backend: ManagementBackend = {
      inspect: vi.fn(async () => ({
        targetId: intent.targetId, objectName: intent.objectName, ready: true, protected: false,
        occupancy: scenario === "borrowed" && inspected === 1 ? "borrowed" as const : "idle" as const,
        outstanding: scenario === "pending" && inspected === 2 ? "pending" as const : "none" as const,
        generation: ++inspected === 3 && scenario === "drift" ? "e".repeat(64) : generation,
        facts: { private: "never-send-facts" },
      })),
      submit: vi.fn(async () => undefined),
      verify: vi.fn(async () => ({
        operation: intent.operation, targetId: intent.targetId, objectName: intent.objectName,
        previousGeneration: generation, generation: "d".repeat(64),
        affectedCount: 1, verified: scenario !== "postflight",
      })),
      close: vi.fn(async () => undefined),
    };
    const session = composeManagementSession(directory, backend, clientFormConfirmation(server));
    const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
    try {
      await server.connect(serverTransport);
      await client.connect(clientTransport);
      const proposal = await session.prepare(intent);
      const result = session.execute(proposal.proposalId);
      if (scenario === "accept") await expect(result).resolves.toMatchObject({ applied: true });
      else await expect(result).rejects.toThrow();
      await expect(session.execute(proposal.proposalId)).rejects.toThrow();
      expect(backend.submit).toHaveBeenCalledTimes(["accept", "postflight"].includes(scenario) ? 1 : 0);
      expect(messages).toHaveLength(scenario === "unsupported" ? 0 : 1);
      if (messages.length) {
        for (const field of [intent.targetId, intent.objectName, intent.operation,
          intent.necessity, generation]) expect(messages[0]).toContain(field);
        expect(messages[0]).not.toContain("never-send-facts");
      }
      expect(await readdir(directory)).toHaveLength(scenario === "postflight" ? 1 : 0);
    } finally {
      await session.close();
      await client.close();
      await server.close();
      await rm(directory, { recursive: true });
    }
  }, 5000,
);
