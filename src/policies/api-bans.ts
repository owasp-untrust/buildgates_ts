import { defaultPolicy, gateActivation, type ForbiddenCallRule, type ForbiddenImportRule, objectValue, parseCategoryJson, readBoolean, rejectUnknown } from "../policy.js";
import type { BuildGatesPolicy } from "../policy.js";
import { logAndThrow } from "../analyzers/shared.js";

export function parseApiBans(text: string, label: string): Partial<BuildGatesPolicy> {
  const value: Map<string, unknown> = objectValue(parseCategoryJson(text, label), label);
  rejectUnknown(value, ["forbidCalls", "forbidImports", "forbiddenCalls", "forbiddenImports"], label);
  return {
    forbidCalls: gateActivation(readBoolean(value, "forbidCalls", label)),
    forbidImports: gateActivation(readBoolean(value, "forbidImports", label)),
    forbiddenCalls: [...defaultPolicy.forbiddenCalls, ...callRules(value.get("forbiddenCalls"), label)],
    forbiddenImports: importRules(value.get("forbiddenImports"), label)
  };
}

function callRules(value: unknown, label: string): readonly ForbiddenCallRule[] {
  if (!Array.isArray(value)) logAndThrow(new Error(label + ": forbiddenCalls must be an array."));
  const rules: ForbiddenCallRule[] = [];
  for (let index: number = 0; index < value.length; index += 1) rules.push(parseCallRule(value[index], index, label));
  return rules;
}

function parseCallRule(entry: unknown, index: number, label: string): ForbiddenCallRule {
  const rule: Map<string, unknown> = objectValue(entry, label + ": forbiddenCalls[" + index + "]");
  rejectUnknown(rule, ["symbol", "message"], label + ": forbiddenCalls[" + index + "]");
  return {
    symbol: requiredText(rule.get("symbol"), label, "forbiddenCalls[" + index + "].symbol"),
    message: requiredText(rule.get("message"), label, "forbiddenCalls[" + index + "].message")
  };
}

function importRules(value: unknown, label: string): readonly ForbiddenImportRule[] {
  if (!Array.isArray(value)) logAndThrow(new Error(label + ": forbiddenImports must be an array."));
  const rules: ForbiddenImportRule[] = [];
  for (let index: number = 0; index < value.length; index += 1) rules.push(parseImportRule(value[index], index, label));
  return rules;
}

function parseImportRule(entry: unknown, index: number, label: string): ForbiddenImportRule {
  const rule: Map<string, unknown> = objectValue(entry, label + ": forbiddenImports[" + index + "]");
  rejectUnknown(rule, ["module", "message", "allowPaths"], label + ": forbiddenImports[" + index + "]");
  const allowPaths: unknown = rule.get("allowPaths");
  // UNTRUST-ALLOW-NULLISH: allowPaths is an optional JSON setting; absence means no path exceptions, while a present value must be validated before it is copied.
  if (allowPaths !== undefined && (!Array.isArray(allowPaths) || !allowPaths.every(isString))) logAndThrow(new Error(label + ": forbiddenImports[" + index + "].allowPaths must be an array of strings."));
  const moduleName: string = requiredText(rule.get("module"), label, "forbiddenImports[" + index + "].module");
  const message: string = requiredText(rule.get("message"), label, "forbiddenImports[" + index + "].message");
  // UNTRUST-ALLOW-NULLISH: An omitted allowPaths setting means the caller gave no import exceptions, so preserve that absence instead of inventing an empty path list.
  if (allowPaths === undefined) return { module: moduleName, message };
  return {
    module: moduleName,
    message,
    allowPaths: allowPaths as string[]
  };
}

function isString(value: unknown): boolean {
  return typeof value === "string";
}

function requiredText(value: unknown, label: string, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0) logAndThrow(new Error(label + ": " + field + " must be a non-empty string."));
  return value;
}
