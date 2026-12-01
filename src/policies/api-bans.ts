import { defaultPolicy, type ForbiddenCallRule, type ForbiddenImportRule, objectValue, parseCategoryJson, rejectUnknown } from "../policy.js";
import type { BuildGatesPolicy } from "../policy.js";

export function parseApiBans(text: string, label: string): Partial<BuildGatesPolicy> {
  const value: Record<string, unknown> = objectValue(parseCategoryJson(text, label), label);
  rejectUnknown(value, ["forbidCalls", "forbidImports", "forbiddenCalls", "forbiddenImports"], label);
  return {
    forbidCalls: booleanField(value, "forbidCalls", true, label),
    forbidImports: booleanField(value, "forbidImports", true, label),
    forbiddenCalls: [...defaultPolicy.forbiddenCalls, ...callRules(value.forbiddenCalls, label)],
    forbiddenImports: importRules(value.forbiddenImports, label)
  };
}
function booleanField(value: Record<string, unknown>, key: string, fallback: boolean, label: string): boolean {
  if (value[key] === undefined) return fallback;
  if (typeof value[key] !== "boolean") throw new Error(label + ": " + key + " must be a boolean.");
  return value[key] as boolean;
}
function callRules(value: unknown, label: string): readonly ForbiddenCallRule[] {
  if (!Array.isArray(value)) throw new Error(label + ": forbiddenCalls must be an array.");
  return value.map((entry: unknown, index: number) => {
    const rule = objectValue(entry, label + ": forbiddenCalls[" + index + "]");
    rejectUnknown(rule, ["symbol", "message"], label + ": forbiddenCalls[" + index + "]");
    return { symbol: requiredText(rule.symbol, label, "forbiddenCalls[" + index + "].symbol"), message: requiredText(rule.message, label, "forbiddenCalls[" + index + "].message") };
  });
}
function importRules(value: unknown, label: string): readonly ForbiddenImportRule[] {
  if (!Array.isArray(value)) throw new Error(label + ": forbiddenImports must be an array.");
  return value.map((entry: unknown, index: number) => {
    const rule = objectValue(entry, label + ": forbiddenImports[" + index + "]");
    rejectUnknown(rule, ["module", "message", "allowPaths"], label + ": forbiddenImports[" + index + "]");
    const allowPaths: unknown = rule.allowPaths;
    if (allowPaths !== undefined && (!Array.isArray(allowPaths) || !allowPaths.every((item: unknown) => typeof item === "string"))) throw new Error(label + ": forbiddenImports[" + index + "].allowPaths must be an array of strings.");
    return { module: requiredText(rule.module, label, "forbiddenImports[" + index + "].module"), message: requiredText(rule.message, label, "forbiddenImports[" + index + "].message"), ...(allowPaths === undefined ? {} : { allowPaths: allowPaths as string[] }) };
  });
}
function requiredText(value: unknown, label: string, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0) throw new Error(label + ": " + field + " must be a non-empty string.");
  return value;
}
