import fs from "node:fs";
import path from "node:path";
import { parseApiBans } from "./policies/api-bans.js";
import { parseCleanCode } from "./policies/clean-code.js";
import { parseCompiler } from "./policies/compiler.js";
import { parseLogging } from "./policies/logging.js";
import { parseSecurity } from "./policies/security.js";
import { logAndThrow } from "./analyzers/shared.js";

export interface ForbiddenImportRule {
  readonly module: string;
  readonly message: string;
  readonly allowPaths?: readonly string[];
}

export interface ForbiddenCallRule {
  readonly symbol: string;
  readonly message: string;
}

export type GateActivationT = "enabled" | "disabled";

export function isGateEnabled(activation: GateActivationT): boolean {
  return activation === "enabled";
}

export function gateActivation(enabled: boolean): GateActivationT {
  return enabled ? "enabled" : "disabled";
}

export interface BuildGatesPolicy {
  readonly minimumJustificationCharacters: number;
  readonly nullishJustificationMarker: string;
  readonly memberPrefix: string;
  readonly requireStrictNullChecks: GateActivationT;
  readonly requireExactOptionalPropertyTypes: GateActivationT;
  readonly forbidCalls: GateActivationT;
  readonly forbidImports: GateActivationT;
  readonly requireNullishJustification: GateActivationT;
  readonly enforceMemberState: GateActivationT;
  readonly disallowDynamicObjectAccess: GateActivationT;
  readonly disallowObjectComposition: GateActivationT;
  readonly requireMapInsteadOfRecord: GateActivationT;
  readonly detectSupersetTypes: GateActivationT;
  readonly requireExplicitLocalTypes: GateActivationT;
  readonly requireTryMethodResults: GateActivationT;
  readonly interfaceFieldPerLine: GateActivationT;
  readonly requireQualifiedTypeofAlias: GateActivationT;
  readonly requireDefineTypesReturnTypeAlias: GateActivationT;
  readonly requireDefineTypesFieldAlias: GateActivationT;
  readonly disallowBareFlagName: GateActivationT;
  readonly disallowBooleanFields: GateActivationT;
  readonly requireTestCaseModules: GateActivationT;
  readonly requireTestsUnderTestDirectory: GateActivationT;
  readonly requireTestOnlyTypesInsideTests: GateActivationT;
  readonly requireTypeAliasSuffixT: GateActivationT;
  readonly requireTypeScriptSources: GateActivationT;
  readonly requireTestDirectoriesAdjacentToSource: GateActivationT;
  readonly disallowStringLiteralVariableTypes: GateActivationT;
  readonly disallowInlineLiteralUnionVariableTypes: GateActivationT;
  readonly requireTopLevelImports: GateActivationT;
  readonly requireModuleLevelFunctions: GateActivationT;
  readonly maxLocalArrowLines: number;
  readonly maxEventListenerArrowLines: number;
  readonly disallowChainedTernaries: GateActivationT;
  readonly disallowDuplicateArrowTypeAnnotations: GateActivationT;
  readonly preferInterfacesForObjectTypes: GateActivationT;
  readonly requireSimpleTestAssertionValues: GateActivationT;
  readonly testAssertionFunctions: readonly string[];
  readonly requireCatchFirstLogging: GateActivationT;
  readonly requireLoggedThrows: GateActivationT;
  readonly requireLoggedFetch: GateActivationT;
  readonly forbiddenImports: readonly ForbiddenImportRule[];
  readonly forbiddenCalls: readonly ForbiddenCallRule[];
}

const defaultForbiddenCalls: readonly ForbiddenCallRule[] = [
  {
    symbol: "Object.assign",
    message: "Do not merge arbitrary object properties: dynamic keys can enable prototype pollution. Use a Map for dynamic key-value data, or construct a validated fixed-shape object explicitly."
  },
  {
    symbol: "Object.defineProperties",
    message: "Do not bulk-define object properties. Construct a validated fixed-shape object explicitly."
  },
  {
    symbol: "Object.fromEntries",
    message: "Dynamic object entries can enable prototype pollution. Use a Map for dynamic key-value data instead."
  },
  {
    symbol: "Object.setPrototypeOf",
    message: "Changing prototypes is forbidden because it enables prototype-pollution hazards."
  },
  {
    symbol: "Reflect.set",
    message: "Use Map for dynamic key-value data; do not dynamically set ordinary object properties."
  },
  {
    symbol: "Reflect.setPrototypeOf",
    message: "Changing prototypes is forbidden because it enables prototype-pollution hazards."
  },
  {
    symbol: "lodash.assign",
    message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object."
  },
  {
    symbol: "lodash.assignIn",
    message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object."
  },
  {
    symbol: "lodash.assignWith",
    message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object."
  },
  {
    symbol: "lodash.defaults",
    message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object."
  },
  {
    symbol: "lodash.defaultsDeep",
    message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object."
  },
  {
    symbol: "lodash.extend",
    message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object."
  },
  {
    symbol: "lodash.merge",
    message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object."
  },
  {
    symbol: "lodash.mergeWith",
    message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object."
  },
  {
    symbol: "lodash.set",
    message: "Use Map for dynamic key-value data; path-based object mutation is forbidden."
  },
  {
    symbol: "lodash.setWith",
    message: "Use Map for dynamic key-value data; path-based object mutation is forbidden."
  },
  {
    symbol: "lodash.update",
    message: "Use Map for dynamic key-value data; path-based object mutation is forbidden."
  },
  {
    symbol: "lodash.updateWith",
    message: "Use Map for dynamic key-value data; path-based object mutation is forbidden."
  },
  {
    symbol: "lodash.zipObject",
    message: "Use Map for dynamic key-value data rather than constructing an object from keys."
  },
  {
    symbol: "lodash.zipObjectDeep",
    message: "Use Map for dynamic key-value data rather than constructing an object from keys."
  },
  {
    symbol: "lodash.fromPairs",
    message: "Use Map for dynamic key-value data rather than constructing an object from entries."
  },
  {
    symbol: "deepmerge.default",
    message: "Deep object merging is forbidden. Use a fixed-shape constructor or Map."
  },
  {
    symbol: "deep-extend.default",
    message: "Deep object merging is forbidden. Use a fixed-shape constructor or Map."
  },
  {
    symbol: "merge-deep.default",
    message: "Deep object merging is forbidden. Use a fixed-shape constructor or Map."
  },
  {
    symbol: "object-assign.default",
    message: "Object merging is forbidden. Use a fixed-shape constructor or Map."
  },
  {
    symbol: "jquery.extend",
    message: "Object merging is forbidden. Use a fixed-shape constructor or Map."
  },
];

export const defaultPolicy: BuildGatesPolicy = {
  minimumJustificationCharacters: 120,
  nullishJustificationMarker: "UNTRUST-ALLOW-NULLISH:",
  memberPrefix: "",
  requireStrictNullChecks: "disabled",
  requireExactOptionalPropertyTypes: "disabled",
  forbidCalls: "enabled",
  forbidImports: "enabled",
  requireNullishJustification: "enabled",
  enforceMemberState: "enabled",
  disallowDynamicObjectAccess: "enabled",
  disallowObjectComposition: "enabled",
  requireMapInsteadOfRecord: "enabled",
  detectSupersetTypes: "enabled",
  requireExplicitLocalTypes: "enabled",
  requireTryMethodResults: "enabled",
  interfaceFieldPerLine: "enabled",
  requireQualifiedTypeofAlias: "enabled",
  requireDefineTypesReturnTypeAlias: "enabled",
  requireDefineTypesFieldAlias: "enabled",
  disallowBareFlagName: "enabled",
  disallowBooleanFields: "enabled",
  requireTestCaseModules: "enabled",
  requireTestsUnderTestDirectory: "enabled",
  requireTestOnlyTypesInsideTests: "enabled",
  requireTypeAliasSuffixT: "enabled",
  requireTypeScriptSources: "enabled",
  requireTestDirectoriesAdjacentToSource: "enabled",
  disallowStringLiteralVariableTypes: "enabled",
  disallowInlineLiteralUnionVariableTypes: "enabled",
  requireTopLevelImports: "enabled",
  requireModuleLevelFunctions: "enabled",
  maxLocalArrowLines: 4,
  maxEventListenerArrowLines: 7,
  disallowChainedTernaries: "enabled",
  disallowDuplicateArrowTypeAnnotations: "enabled",
  preferInterfacesForObjectTypes: "enabled",
  requireSimpleTestAssertionValues: "enabled",
  testAssertionFunctions: ["expect", "assert.*", "assert", "assert*"],
  requireCatchFirstLogging: "enabled",
  requireLoggedThrows: "enabled",
  requireLoggedFetch: "enabled",
  forbiddenImports: [],
  forbiddenCalls: defaultForbiddenCalls
};

export function parseManifest(manifestPath: string): BuildGatesPolicy {
  const manifest: unknown = parseCategoryJson(fs.readFileSync(manifestPath, "utf8"), manifestPath);
  const root: Map<string, unknown> = objectValue(manifest, manifestPath);
  const categoryNames: readonly string[] = ["apiBans", "security", "cleanCode", "logging", "compiler"];
  rejectUnknown(root, categoryNames, manifestPath);
  const apiPath: string = readCategoryPath(root, "apiBans", manifestPath);
  const securityPath: string = readCategoryPath(root, "security", manifestPath);
  const cleanCodePath: string = readCategoryPath(root, "cleanCode", manifestPath);
  const loggingPath: string = readCategoryPath(root, "logging", manifestPath);
  const compilerPath: string = readCategoryPath(root, "compiler", manifestPath);
  const uniquePaths: Set<string> = new Set([apiPath, securityPath, cleanCodePath, loggingPath, compilerPath]);
  const normalizedPaths: Set<string> = new Set<string>();
  for (const filePath of uniquePaths) normalizedPaths.add(filePath.toLowerCase());
  const normalizedPathCount: number = normalizedPaths.size;
  if (normalizedPathCount !== categoryNames.length) logAndThrow(new Error(manifestPath + ": each diagnostic category must reference its own JSON file."));
  let base: BuildGatesPolicy = defaultPolicy;
  base = mergePolicy(base, parseSecurity(readJson(securityPath), securityPath));
  base = mergePolicy(base, parseCleanCode(readJson(cleanCodePath), cleanCodePath));
  base = mergePolicy(base, parseLogging(readJson(loggingPath), loggingPath));
  base = mergePolicy(base, parseCompiler(readJson(compilerPath), compilerPath));
  base = mergePolicy(base, parseApiBans(readJson(apiPath), apiPath));
  return base;
}

export function parseCleanCodePolicy(text: string, basePolicy: BuildGatesPolicy = defaultPolicy): BuildGatesPolicy {
  return mergePolicy(basePolicy, parseCleanCode(text, "clean-code.json", false));
}

function readCategoryPath(root: ReadonlyMap<string, unknown>, categoryName: string, manifestPath: string): string {
  const configuredPath: unknown = root.get(categoryName);
  if (typeof configuredPath !== "string" || configuredPath.trim().length === 0) logAndThrow(new Error(manifestPath + ": missing non-empty file path for category '" + categoryName + "'."));
  return path.resolve(path.dirname(manifestPath), configuredPath);
}

function mergePolicy(base: BuildGatesPolicy, overrides: Partial<BuildGatesPolicy>): BuildGatesPolicy {
  return {
    minimumJustificationCharacters: overrides.minimumJustificationCharacters ?? base.minimumJustificationCharacters,
    nullishJustificationMarker: overrides.nullishJustificationMarker ?? base.nullishJustificationMarker,
    memberPrefix: overrides.memberPrefix ?? base.memberPrefix,
    requireStrictNullChecks: overrides.requireStrictNullChecks ?? base.requireStrictNullChecks,
    requireExactOptionalPropertyTypes: overrides.requireExactOptionalPropertyTypes ?? base.requireExactOptionalPropertyTypes,
    forbidCalls: overrides.forbidCalls ?? base.forbidCalls,
    forbidImports: overrides.forbidImports ?? base.forbidImports,
    requireNullishJustification: overrides.requireNullishJustification ?? base.requireNullishJustification,
    enforceMemberState: overrides.enforceMemberState ?? base.enforceMemberState,
    disallowDynamicObjectAccess: overrides.disallowDynamicObjectAccess ?? base.disallowDynamicObjectAccess,
    disallowObjectComposition: overrides.disallowObjectComposition ?? base.disallowObjectComposition,
    requireMapInsteadOfRecord: overrides.requireMapInsteadOfRecord ?? base.requireMapInsteadOfRecord,
    detectSupersetTypes: overrides.detectSupersetTypes ?? base.detectSupersetTypes,
    requireExplicitLocalTypes: overrides.requireExplicitLocalTypes ?? base.requireExplicitLocalTypes,
    requireTryMethodResults: overrides.requireTryMethodResults ?? base.requireTryMethodResults,
    interfaceFieldPerLine: overrides.interfaceFieldPerLine ?? base.interfaceFieldPerLine,
    requireQualifiedTypeofAlias: overrides.requireQualifiedTypeofAlias ?? base.requireQualifiedTypeofAlias,
    requireDefineTypesReturnTypeAlias: overrides.requireDefineTypesReturnTypeAlias ?? base.requireDefineTypesReturnTypeAlias,
    requireDefineTypesFieldAlias: overrides.requireDefineTypesFieldAlias ?? base.requireDefineTypesFieldAlias,
    disallowBareFlagName: overrides.disallowBareFlagName ?? base.disallowBareFlagName,
    disallowBooleanFields: overrides.disallowBooleanFields ?? base.disallowBooleanFields,
    requireTestCaseModules: overrides.requireTestCaseModules ?? base.requireTestCaseModules,
    requireTestsUnderTestDirectory: overrides.requireTestsUnderTestDirectory ?? base.requireTestsUnderTestDirectory,
    requireTestOnlyTypesInsideTests: overrides.requireTestOnlyTypesInsideTests ?? base.requireTestOnlyTypesInsideTests,
    requireTypeAliasSuffixT: overrides.requireTypeAliasSuffixT ?? base.requireTypeAliasSuffixT,
    requireTypeScriptSources: overrides.requireTypeScriptSources ?? base.requireTypeScriptSources,
    requireTestDirectoriesAdjacentToSource: overrides.requireTestDirectoriesAdjacentToSource ?? base.requireTestDirectoriesAdjacentToSource,
    disallowStringLiteralVariableTypes: overrides.disallowStringLiteralVariableTypes ?? base.disallowStringLiteralVariableTypes,
    disallowInlineLiteralUnionVariableTypes: overrides.disallowInlineLiteralUnionVariableTypes ?? base.disallowInlineLiteralUnionVariableTypes,
    requireTopLevelImports: overrides.requireTopLevelImports ?? base.requireTopLevelImports,
    requireModuleLevelFunctions: overrides.requireModuleLevelFunctions ?? base.requireModuleLevelFunctions,
    maxLocalArrowLines: overrides.maxLocalArrowLines ?? base.maxLocalArrowLines,
    maxEventListenerArrowLines: overrides.maxEventListenerArrowLines ?? base.maxEventListenerArrowLines,
    disallowChainedTernaries: overrides.disallowChainedTernaries ?? base.disallowChainedTernaries,
    disallowDuplicateArrowTypeAnnotations: overrides.disallowDuplicateArrowTypeAnnotations ?? base.disallowDuplicateArrowTypeAnnotations,
    preferInterfacesForObjectTypes: overrides.preferInterfacesForObjectTypes ?? base.preferInterfacesForObjectTypes,
    requireSimpleTestAssertionValues: overrides.requireSimpleTestAssertionValues ?? base.requireSimpleTestAssertionValues,
    testAssertionFunctions: overrides.testAssertionFunctions ?? base.testAssertionFunctions,
    requireCatchFirstLogging: overrides.requireCatchFirstLogging ?? base.requireCatchFirstLogging,
    requireLoggedThrows: overrides.requireLoggedThrows ?? base.requireLoggedThrows,
    requireLoggedFetch: overrides.requireLoggedFetch ?? base.requireLoggedFetch,
    forbiddenImports: overrides.forbiddenImports ?? base.forbiddenImports,
    forbiddenCalls: overrides.forbiddenCalls ?? base.forbiddenCalls
  };
}

function readJson(filePath: string): string {
  return fs.readFileSync(filePath, "utf8");
}
export function parseCategoryJson(text: string, label: string): unknown {
  try { return JSON.parse(text) as unknown; }
  catch (error: unknown) { logAndThrow(new Error(label + ": invalid JSON: " + (error instanceof Error ? error.message : String(error)))); }
}
export function objectValue(value: unknown, label: string): Map<string, unknown> {

  // UNTRUST-ALLOW-NULLISH: This parser checks untrusted configuration or command-line input so it can distinguish omitted values from valid values before accepting policy.
  if (typeof value !== "object" || value === null || Array.isArray(value)) logAndThrow(new Error(label + ": expected a JSON object."));
  return new Map<string, unknown>(Object.entries(value));
}
export function rejectUnknown(value: ReadonlyMap<string, unknown>, allowed: readonly string[], label: string): void {
  const unknown: string[] = [];
  for (const key of value.keys()) if (!allowed.includes(key)) unknown.push(key);
  if (unknown.length > 0) logAndThrow(new Error(label + ": unknown field(s): " + unknown.join(", ") + "."));
}
export function readBoolean(value: ReadonlyMap<string, unknown>, key: string, label: string): boolean {
  const fieldValue: unknown = value.get(key);

  // UNTRUST-ALLOW-NULLISH: Configuration input may omit an optional Boolean gate; enable it safely and warn so maintainers can record their intended setting explicitly.
  if (fieldValue === undefined) {
    console.warn("UBGCFG0004 " + label + ": missing gate flag '" + key + "'; defaulting to true.");
    return true;
  }
  if (typeof fieldValue !== "boolean") logAndThrow(new Error(label + ": " + key + " must be a boolean."));
  return fieldValue;
}
export function readPositiveInteger(value: ReadonlyMap<string, unknown>, key: string, label: string): number {
  const fieldValue: unknown = value.get(key);

  // UNTRUST-ALLOW-NULLISH: This parser checks untrusted configuration or command-line input so it can distinguish omitted values from valid values before accepting policy.
  if (fieldValue === undefined) logAndThrow(new Error(label + ": missing required field '" + key + "'."));
  if (typeof fieldValue !== "number" || !Number.isInteger(fieldValue) || fieldValue <= 0) logAndThrow(new Error(label + ": " + key + " must be a positive integer."));
  return fieldValue;
}
