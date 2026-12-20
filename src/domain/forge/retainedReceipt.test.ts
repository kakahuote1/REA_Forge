import { expect, it } from "vitest";
import { androidBuildInputs } from "./androidBuild.js";
import { peStaticInputs } from "./peStatic.js";

const ref = { receipt_path: "/work/receipt.json", receipt_sha256: "a".repeat(64) };
const pe = peStaticInputs.forge_read_pe_result;
const apk = androidBuildInputs.forge_read_android_result;

it("preserves historical reads without a current file", () => {
  for (const schema of [pe, apk]) {
    expect(schema.parse(ref)).not.toHaveProperty("check_current");
    expect(schema.safeParse({ ...ref, check_current: {} }).success).toBe(false);
    expect(
      schema.safeParse({ ...ref, check_current: { path: "relative" } }).success,
    ).toBe(false);
  }
});

it("separates the original analysis parameters from the page", () => {
  const input = { ...ref, check_current: { path: "/work/sample" }, offset: 1 };
  expect(pe.parse(input).check_current).toEqual(input.check_current);
  expect(apk.parse(input).check_current).toEqual({
    ...input.check_current,
    timeout_ms: 45000,
  });
  const invalid = { ...input, check_current: { ...input.check_current, timeout_ms: 0 } };
  expect(pe.safeParse(invalid).success).toBe(false);
  expect(apk.safeParse(invalid).success).toBe(false);
});
