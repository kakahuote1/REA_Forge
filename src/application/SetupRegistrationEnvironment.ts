import type { DoctorProviderInspection } from "./Doctor.js";
import { snapshotEnvironment } from "../process/snapshotEnvironment.js";
import { compareUnicodeCodePoints } from "../domain/unicodeCodePointOrder.js";

const SELECTED_REGISTRATION_SETTINGS = [
  "REA_ANALYSIS_PROVIDER",
  "REA_GHIDRA_STARTUP_TIMEOUT_MS",
  "REA_HOPPER_STARTUP_TIMEOUT_MS",
  "REA_JEB_MCP_TIMEOUT_MS",
  "REA_MCP_INPUT_SCHEMA_PROFILE",
  "REA_REGEX_MATCHING_DEADLINE_MS",
  "REA_FORGE_STATIC_CONFIG",
  "REA_FORGE_DATA_ROOT",
] as const;

/** Preserve selected setup settings without copying unrelated process values. */
export const explicitSetupRegistrationEnvironment = (
  environment: Readonly<Record<string, string | undefined>>,
  platform: NodeJS.Platform = process.platform,
): Readonly<Record<string, string>> => {
  const selected = snapshotEnvironment(environment, platform);
  return Object.fromEntries(
    SELECTED_REGISTRATION_SETTINGS.flatMap((key) => {
      const value = selected[key];
      return value === undefined ? [] : [[key, value]];
    }),
  );
};

/** Preserve adapter-published settings independently of runtime readiness. */
export const providerRegistrationEnvironment = (
  inspections: readonly DoctorProviderInspection[],
): Readonly<Record<string, string>> =>
  Object.fromEntries(
    inspections
      .flatMap(({ registrationEnvironment }) =>
        Object.entries(registrationEnvironment),
      )
      .sort(([left], [right]) => compareUnicodeCodePoints(left, right)),
  );
