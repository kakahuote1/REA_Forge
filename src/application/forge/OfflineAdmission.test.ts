import { expect, it } from "vitest";
import { hostExecutionRefusal } from "../ExecutionDomainAdmission.js";
import { TOOL_EFFECTS } from "../../contracts/toolEffects.js";

it("rejects host execution while keeping static reads available without a server", () => {
  for (const name of ["forge_inspect_pe", "forge_inspect_java", "inspect_android_package"]) {
    expect(TOOL_EFFECTS[name]).toBeDefined();
    expect(hostExecutionRefusal(name)).toBeUndefined();
  }
  for (const name of ["start_frida_session", "cutter_command"]) {
    expect(hostExecutionRefusal(name)).toBeDefined();
  }
});
