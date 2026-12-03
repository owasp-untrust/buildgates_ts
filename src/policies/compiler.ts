import { gateActivation, objectValue, parseCategoryJson, readBoolean, rejectUnknown } from "../policy.js";
import type { BuildGatesPolicy } from "../policy.js";

export function parseCompiler(text: string, label: string): Partial<BuildGatesPolicy> {
  const value: Map<string, unknown> = objectValue(parseCategoryJson(text, label), label);
  rejectUnknown(value, ["requireStrictNullChecks", "requireExactOptionalPropertyTypes"], label);
  return {
    requireStrictNullChecks: gateActivation(readBoolean(value, "requireStrictNullChecks", label)),
    requireExactOptionalPropertyTypes: gateActivation(readBoolean(value, "requireExactOptionalPropertyTypes", label))
  };
}
