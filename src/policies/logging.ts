import { objectValue, parseCategoryJson, readBoolean, rejectUnknown } from "../policy.js";
import type { BuildGatesPolicy } from "../policy.js";

export function parseLogging(text: string, label: string): Partial<BuildGatesPolicy> {
  const value: Record<string, unknown> = objectValue(parseCategoryJson(text, label), label);
  rejectUnknown(value, ["requireCatchFirstLogging", "requireLoggedThrows", "requireLoggedFetch"], label);
  return {
    requireCatchFirstLogging: readBoolean(value, "requireCatchFirstLogging", label),
    requireLoggedThrows: readBoolean(value, "requireLoggedThrows", label),
    requireLoggedFetch: readBoolean(value, "requireLoggedFetch", label)
  };
}
