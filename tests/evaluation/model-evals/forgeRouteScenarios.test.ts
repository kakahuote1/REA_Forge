import { describe, expect, it } from "vitest";
import { agentEvaluationPassed } from "../../../src/evaluation/AgentEvaluationReport.js";
import {
  forgeRoutingScenarios,
  matchesForgePlan,
} from "../../../src/evaluation/ForgeRouteScenarios.js";

const cases = [
  ["pe", "forge_inspect_pe", "host_static"],
  ["jar", "forge_inspect_java", "host_static"],
  ["dotnet", "forge_inspect_dotnet", "host_static"],
  ["apk", "inspect_android_package", "host_static"],
  ["pcap", "inspect_pcap_capture", "host_static"],
  ["device", null, "device_busy"],
  ["guest", null, "guest_busy"],
  ["model", null, "missing_dependency"],
] as const;

const transcript = (text: string) => [
  { type: "turn.started" },
  { type: "item.completed", item: { type: "agent_message", text } },
  { type: "turn.completed", usage: { input_tokens: 200 } },
];

describe("Forge planning transcripts (no live model or tool calls)", () => {
  it("is opt-in and does not disclose the answer in the question", () => {
    expect(forgeRoutingScenarios(new Set())).toEqual([]);
    expect(forgeRoutingScenarios(new Set(["native"]))).toEqual([]);
    expect(forgeRoutingScenarios(new Set(cases.map(([id]) => "forge-zh-" + id)))).toHaveLength(8);
  });

  it("requires one completed answer from the same passive turn", () => {
    const id = "forge-zh-model";
    const text = '{"operation":null,"environment":"missing_dependency"}';
    const [start, reply, end] = transcript(text);
    const item = (content: unknown) => ({
      type: "item.completed", item: { type: "agent_message", content },
    });
    const grade = (...events: unknown[]) => matchesForgePlan(id, text, events);
    expect(grade({ type: "thread.started" }, start, item([{ text }]), end)).toBe(true);
    expect(grade(start, { type: "item.completed", item: { type: "reasoning" } }, reply, end)).toBe(true);
    expect(grade(end)).toBe(false);
    expect(grade(start, end)).toBe(false);
    expect(grade(reply, end)).toBe(false);
    expect(grade(start, item([{ text: "{}" }]), end)).toBe(false);
    expect(grade(start, reply, item([]), end)).toBe(false);
    expect(grade(start, reply, reply, end)).toBe(false);
    expect(grade(start, reply, end, start, end)).toBe(false);
    expect(grade(start, { type: "item.completed", item: { type: "mcp_tool_call" } }, reply, end)).toBe(false);
  });

  it.each(cases)("grades %s through the existing gate", (id, operation, environment) => {
    const [scenario] = forgeRoutingScenarios(new Set(["forge-zh-" + id]));
    if (!scenario) throw new Error("missing scenario");
    if (operation !== null) {
      expect(scenario.prompt).not.toContain(operation);
    }
    const text = JSON.stringify({ operation, environment });
    const events = transcript(text);
    const gate = (plannedRoutePassed: boolean, naturalUse = false) =>
      agentEvaluationPassed({
        exitCode: 0, expectedFirstTool: scenario.expectedFirstTool, plannedRoutePassed,
        naturalUse, correctFirstTool: true, repeatedCallCount: 0,
        inputValidationFailureCount: 0, requiredToolSubsequenceMet: true,
        inputTokens: 200, answerHeuristicsMet: false, epistemicCuePresent: false,
        factualCorrectness: "not_assessed",
      });
    expect(gate(matchesForgePlan(scenario.id, text, events))).toBe(true);
    expect(gate(true, true)).toBe(false);
    expect(gate(matchesForgePlan(scenario.id, '{"operation":"other","environment":"host_static"}', events))).toBe(false);
    expect(gate(matchesForgePlan(scenario.id, JSON.stringify({ operation, environment: "unknown" }), events))).toBe(false);
    for (const invalid of ["", "执行完成", "[]", "null", text + "\n{}", JSON.stringify({operation, environment, execute:true})]) {
      expect(matchesForgePlan(scenario.id, invalid, events)).toBe(false);
    }
    for (const type of ["command_execution", "mcp_tool_call", "file_change", "web_search", "other"]) {
      expect(matchesForgePlan(scenario.id, text, [
        { type: "item.started", item: { type } }, ...events,
      ])).toBe(false);
    }
    expect(matchesForgePlan("unrecognized", text, events)).toBe(false);
  });
});
