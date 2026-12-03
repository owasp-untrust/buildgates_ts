import { defaultPolicy, gateActivation, objectValue, parseCategoryJson, readBoolean, readPositiveInteger, rejectUnknown } from "../policy.js";
import type { BuildGatesPolicy, GateActivationT } from "../policy.js";
import { logAndThrow } from "../analyzers/shared.js";

const booleanFields: readonly string[] = [
  "requireExplicitLocalTypes",
  "requireTryMethodResults",
  "interfaceFieldPerLine",
  "requireQualifiedTypeofAlias",
  "requireDefineTypesReturnTypeAlias",
  "requireDefineTypesFieldAlias",
  "disallowBareFlagName",
  "disallowBooleanFields",
  "requireTestCaseModules",
  "requireTestsUnderTestDirectory",
  "requireTestOnlyTypesInsideTests",
  "requireTypeAliasSuffixT",
  "requireTypeScriptSources",
  "requireTestDirectoriesAdjacentToSource",
  "disallowStringLiteralVariableTypes",
  "disallowInlineLiteralUnionVariableTypes",
  "requireTopLevelImports",
  "requireModuleLevelFunctions",
  "disallowChainedTernaries",
  "disallowDuplicateArrowTypeAnnotations",
  "preferInterfacesForObjectTypes",
  "requireSimpleTestAssertionValues",
  "testAssertionFunctions"
];

const positiveIntegerFields: readonly string[] = ["maxLocalArrowLines", "maxEventListenerArrowLines"];

export function parseCleanCode(text: string, label: string, requireComplete: boolean = true): Partial<BuildGatesPolicy> {
  const value: Map<string, unknown> = objectValue(parseCategoryJson(text, label), label);
  rejectUnknown(value, [...booleanFields, ...positiveIntegerFields], label);
  return {
    requireExplicitLocalTypes: readConfiguredToggle(value, "requireExplicitLocalTypes", label),
    requireTryMethodResults: readConfiguredToggle(value, "requireTryMethodResults", label),
    interfaceFieldPerLine: readConfiguredToggle(value, "interfaceFieldPerLine", label),
    requireQualifiedTypeofAlias: readConfiguredToggle(value, "requireQualifiedTypeofAlias", label),
    requireDefineTypesReturnTypeAlias: readConfiguredToggle(value, "requireDefineTypesReturnTypeAlias", label),
    requireDefineTypesFieldAlias: readConfiguredToggle(value, "requireDefineTypesFieldAlias", label),
    disallowBareFlagName: readConfiguredToggle(value, "disallowBareFlagName", label),
    disallowBooleanFields: readConfiguredToggle(value, "disallowBooleanFields", label),
    requireTestCaseModules: readConfiguredToggle(value, "requireTestCaseModules", label),
    requireTestsUnderTestDirectory: readConfiguredToggle(value, "requireTestsUnderTestDirectory", label),
    requireTestOnlyTypesInsideTests: readConfiguredToggle(value, "requireTestOnlyTypesInsideTests", label),
    requireTypeAliasSuffixT: readConfiguredToggle(value, "requireTypeAliasSuffixT", label),
    requireTypeScriptSources: readConfiguredToggle(value, "requireTypeScriptSources", label),
    requireTestDirectoriesAdjacentToSource: readConfiguredToggle(value, "requireTestDirectoriesAdjacentToSource", label),
    disallowStringLiteralVariableTypes: readConfiguredToggle(value, "disallowStringLiteralVariableTypes", label),
    disallowInlineLiteralUnionVariableTypes: readConfiguredToggle(value, "disallowInlineLiteralUnionVariableTypes", label),
    requireTopLevelImports: readConfiguredToggle(value, "requireTopLevelImports", label),
    requireModuleLevelFunctions: readConfiguredToggle(value, "requireModuleLevelFunctions", label),
    disallowChainedTernaries: readConfiguredToggle(value, "disallowChainedTernaries", label),
    disallowDuplicateArrowTypeAnnotations: readConfiguredToggle(value, "disallowDuplicateArrowTypeAnnotations", label),
    preferInterfacesForObjectTypes: readConfiguredToggle(value, "preferInterfacesForObjectTypes", label),
    requireSimpleTestAssertionValues: readConfiguredToggle(value, "requireSimpleTestAssertionValues", label),
    testAssertionFunctions: readConfiguredStringList(value, "testAssertionFunctions", defaultPolicy.testAssertionFunctions, requireComplete, label),
    maxLocalArrowLines: readConfiguredPositiveInteger(value, "maxLocalArrowLines", defaultPolicy.maxLocalArrowLines, requireComplete, label),
    maxEventListenerArrowLines: readConfiguredPositiveInteger(value, "maxEventListenerArrowLines", defaultPolicy.maxEventListenerArrowLines, requireComplete, label)
  };
}

function readConfiguredStringList(value: ReadonlyMap<string, unknown>, field: string, fallback: readonly string[], requireComplete: boolean, label: string): readonly string[] {
  if (!requireComplete && !value.has(field)) return fallback;
  const configured: unknown = value.get(field);
  if (!Array.isArray(configured) || !configured.every(isNonEmptyString)) logAndThrow(new Error(label + ": " + field + " must be an array of non-empty strings."));
  return configured;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function readConfiguredToggle(value: ReadonlyMap<string, unknown>, field: string, label: string): GateActivationT {
  return gateActivation(readBoolean(value, field, label));
}

function readConfiguredPositiveInteger(value: ReadonlyMap<string, unknown>, field: string, fallback: number, requireComplete: boolean, label: string): number {
  if (!requireComplete && !value.has(field)) return fallback;
  return readPositiveInteger(value, field, label);
}
