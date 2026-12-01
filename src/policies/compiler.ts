import { objectValue, parseCategoryJson, readBoolean, rejectUnknown } from "../policy.js";
import type { BuildGatesPolicy } from "../policy.js";

export function parseCompiler(text: string, label: string): Partial<BuildGatesPolicy> {
  const value: Record<string, unknown> = objectValue(parseCategoryJson(text, label), label);
  rejectUnknown(value, ["requireStrictNullChecks", "requireExactOptionalPropertyTypes"], label);
  return {
    requireStrictNullChecks: readBoolean(value, "requireStrictNullChecks", label),
    requireExactOptionalPropertyTypes: readBoolean(value, "requireExactOptionalPropertyTypes", label)
  };
}
