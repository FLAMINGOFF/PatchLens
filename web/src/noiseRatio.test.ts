import { expect, test } from "vitest";
import { noisePercent } from "./noiseRatio";

test("formats measured shares while keeping absent and zero values distinct", () => {
  expect(noisePercent(0, "en")).toBe("0%");
  expect(noisePercent(0.0002, "zh-CN")).toBe("<0.1%");
  expect(noisePercent(0.425, "en")).toBe("42.5%");
  expect(noisePercent(1, "zh-CN")).toBe("100%");
  expect(noisePercent(null, "zh-CN")).toBeUndefined();
  expect(noisePercent(undefined, "en")).toBeUndefined();
  expect(noisePercent(1.01, "en")).toBeUndefined();
});
