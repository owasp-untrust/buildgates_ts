import { gateActivation, objectValue, parseCategoryJson, readBoolean, rejectUnknown } from "../policy.js";
import type { BuildGatesPolicy } from "../policy.js";

export function parseLogging(text: string, label: string): Partial<BuildGatesPolicy> {
  const value: Map<string, unknown> = objectValue(parseCategoryJson(text, label), label);
  rejectUnknown(value, ["requireCatchFirstLogging", "requireLoggedThrows", "requireLoggedFetch"], label);
  return {
    requireCatchFirstLogging: gateActivation(readBoolean(value, "requireCatchFirstLogging", label)),
    requireLoggedThrows: gateActivation(readBoolean(value, "requireLoggedThrows", label)),
    requireLoggedFetch: gateActivation(readBoolean(value, "requireLoggedFetch", label))
  };
}
