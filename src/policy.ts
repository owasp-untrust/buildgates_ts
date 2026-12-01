import fs from "node:fs";
import path from "node:path";
import { parseApiBans } from "./policies/api-bans.js";
import { parseCleanCode } from "./policies/clean-code.js";
import { parseCompiler } from "./policies/compiler.js";
import { parseLogging } from "./policies/logging.js";
import { parseSecurity } from "./policies/security.js";

export interface ForbiddenImportRule {
  readonly module: string;
  readonly message: string;
  readonly allowPaths?: readonly string[];
}

export interface ForbiddenCallRule {
  readonly symbol: string;
  readonly message: string;
}

export interface BuildGatesPolicy {
  readonly minimumJustificationCharacters: number;
  readonly nullishJustificationMarker: string;
  readonly memberPrefix: string;
  readonly requireStrictNullChecks: boolean;
  readonly requireExactOptionalPropertyTypes: boolean;
  readonly forbidCalls: boolean;
  readonly forbidImports: boolean;
  readonly requireNullishJustification: boolean;
  readonly enforceMemberState: boolean;
  readonly disallowDynamicObjectAccess: boolean;
  readonly disallowObjectComposition: boolean;
  readonly requireMapInsteadOfRecord: boolean;
  readonly requireExplicitLocalTypes: boolean;
  readonly requireTryMethodResults: boolean;
  readonly interfaceFieldPerLine: boolean;
  readonly requireQualifiedTypeofAlias: boolean;
  readonly requireDefineTypesReturnTypeAlias: boolean;
  readonly requireDefineTypesFieldAlias: boolean;
  readonly disallowBareFlagName: boolean;
  readonly disallowBooleanFields: boolean;
  readonly requireTestCaseModules: boolean;
  readonly requireTestsUnderTestDirectory: boolean;
  readonly requireTestOnlyTypesInsideTests: boolean;
  readonly requireTypeAliasSuffixT: boolean;
  readonly requireTypeScriptSources: boolean;
  readonly requireTestDirectoriesAdjacentToSource: boolean;
  readonly disallowStringLiteralVariableTypes: boolean;
  readonly disallowInlineLiteralUnionVariableTypes: boolean;
  readonly requireTopLevelImports: boolean;
  readonly requireModuleLevelFunctions: boolean;
  readonly maxLocalArrowLines: number;
  readonly maxEventListenerArrowLines: number;
  readonly disallowChainedTernaries: boolean;
  readonly disallowDuplicateArrowTypeAnnotations: boolean;
  readonly preferInterfacesForObjectTypes: boolean;
  readonly requireCatchFirstLogging: boolean;
  readonly requireLoggedThrows: boolean;
  readonly requireLoggedFetch: boolean;
  readonly forbiddenImports: readonly ForbiddenImportRule[];
  readonly forbiddenCalls: readonly ForbiddenCallRule[];
}

const defaultForbiddenCalls: readonly ForbiddenCallRule[] = [
  { symbol: "Object.assign", message: "Do not merge arbitrary object properties: dynamic keys can enable prototype pollution. Use a Map for dynamic key-value data, or construct a validated fixed-shape object explicitly." },
  { symbol: "Object.defineProperties", message: "Do not bulk-define object properties. Construct a validated fixed-shape object explicitly." },
  { symbol: "Object.fromEntries", message: "Dynamic object entries can enable prototype pollution. Use a Map for dynamic key-value data instead." },
  { symbol: "Object.setPrototypeOf", message: "Changing prototypes is forbidden because it enables prototype-pollution hazards." },
  { symbol: "Reflect.set", message: "Use Map for dynamic key-value data; do not dynamically set ordinary object properties." },
  { symbol: "Reflect.setPrototypeOf", message: "Changing prototypes is forbidden because it enables prototype-pollution hazards." },
  { symbol: "lodash.assign", message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object." },
  { symbol: "lodash.assignIn", message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object." },
  { symbol: "lodash.assignWith", message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object." },
  { symbol: "lodash.defaults", message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object." },
  { symbol: "lodash.defaultsDeep", message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object." },
  { symbol: "lodash.extend", message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object." },
  { symbol: "lodash.merge", message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object." },
  { symbol: "lodash.mergeWith", message: "Do not merge arbitrary object properties. Use Map or construct a fixed-shape object." },
  { symbol: "lodash.set", message: "Use Map for dynamic key-value data; path-based object mutation is forbidden." },
  { symbol: "lodash.setWith", message: "Use Map for dynamic key-value data; path-based object mutation is forbidden." },
  { symbol: "lodash.update", message: "Use Map for dynamic key-value data; path-based object mutation is forbidden." },
  { symbol: "lodash.updateWith", message: "Use Map for dynamic key-value data; path-based object mutation is forbidden." },
  { symbol: "lodash.zipObject", message: "Use Map for dynamic key-value data rather than constructing an object from keys." },
  { symbol: "lodash.zipObjectDeep", message: "Use Map for dynamic key-value data rather than constructing an object from keys." },
  { symbol: "lodash.fromPairs", message: "Use Map for dynamic key-value data rather than constructing an object from entries." },
  { symbol: "deepmerge.default", message: "Deep object merging is forbidden. Use a fixed-shape constructor or Map." },
  { symbol: "deep-extend.default", message: "Deep object merging is forbidden. Use a fixed-shape constructor or Map." },
  { symbol: "merge-deep.default", message: "Deep object merging is forbidden. Use a fixed-shape constructor or Map." },
  { symbol: "object-assign.default", message: "Object merging is forbidden. Use a fixed-shape constructor or Map." },
  { symbol: "jquery.extend", message: "Object merging is forbidden. Use a fixed-shape constructor or Map." }
];

export const defaultPolicy: BuildGatesPolicy = {
  minimumJustificationCharacters: 120,
  nullishJustificationMarker: "UNTRUST-ALLOW-NULLISH:",
  memberPrefix: "",
  requireStrictNullChecks: false,
  requireExactOptionalPropertyTypes: false,
  forbidCalls: true,
  forbidImports: true,
  requireNullishJustification: true,
  enforceMemberState: true,
  disallowDynamicObjectAccess: true,
  disallowObjectComposition: true,
  requireMapInsteadOfRecord: true,
  requireExplicitLocalTypes: true,
  requireTryMethodResults: true,
  interfaceFieldPerLine: true,
  requireQualifiedTypeofAlias: true,
  requireDefineTypesReturnTypeAlias: true,
  requireDefineTypesFieldAlias: true,
  disallowBareFlagName: true,
  disallowBooleanFields: true,
  requireTestCaseModules: true,
  requireTestsUnderTestDirectory: true,
  requireTestOnlyTypesInsideTests: true,
  requireTypeAliasSuffixT: true,
  requireTypeScriptSources: true,
  requireTestDirectoriesAdjacentToSource: true,
  disallowStringLiteralVariableTypes: true,
  disallowInlineLiteralUnionVariableTypes: true,
  requireTopLevelImports: true,
  requireModuleLevelFunctions: true,
  maxLocalArrowLines: 4,
  maxEventListenerArrowLines: 7,
  disallowChainedTernaries: true,
  disallowDuplicateArrowTypeAnnotations: true,
  preferInterfacesForObjectTypes: true,
  requireCatchFirstLogging: true,
  requireLoggedThrows: true,
  requireLoggedFetch: true,
  forbiddenImports: [],
  forbiddenCalls: defaultForbiddenCalls
};

export function parseManifest(manifestPath: string): BuildGatesPolicy {
  const manifest: unknown = parseCategoryJson(fs.readFileSync(manifestPath, "utf8"), manifestPath);
  const root: Record<string, unknown> = objectValue(manifest, manifestPath);
  const categoryNames: readonly string[] = ["apiBans", "security", "cleanCode", "logging", "compiler"];
  rejectUnknown(root, categoryNames, manifestPath);
  const policyPath = (categoryName: string): string => {
    const configuredPath: unknown = root[categoryName];
    if (typeof configuredPath !== "string" || configuredPath.trim().length === 0) throw new Error(manifestPath + ": missing non-empty file path for category '" + categoryName + "'.");
    return path.resolve(path.dirname(manifestPath), configuredPath);
  };
  const apiPath: string = policyPath("apiBans");
  const securityPath: string = policyPath("security");
  const cleanCodePath: string = policyPath("cleanCode");
  const loggingPath: string = policyPath("logging");
  const compilerPath: string = policyPath("compiler");
  const uniquePaths: Set<string> = new Set([apiPath, securityPath, cleanCodePath, loggingPath, compilerPath].map((filePath: string) => filePath.toLowerCase()));
  if (uniquePaths.size !== categoryNames.length) throw new Error(manifestPath + ": each diagnostic category must reference its own JSON file.");
  const base: BuildGatesPolicy = {
    ...defaultPolicy,
    ...parseSecurity(readJson(securityPath), securityPath),
    ...parseCleanCode(readJson(cleanCodePath), cleanCodePath),
    ...parseLogging(readJson(loggingPath), loggingPath),
    ...parseCompiler(readJson(compilerPath), compilerPath),
    ...parseApiBans(readJson(apiPath), apiPath)
  };
  return base;
}

export function parseCleanCodePolicy(text: string, basePolicy: BuildGatesPolicy = defaultPolicy): BuildGatesPolicy {
  return { ...basePolicy, ...parseCleanCode(text, "clean-code.json", false) };
}

function readJson(filePath: string): string {
  return fs.readFileSync(filePath, "utf8");
}
export function parseCategoryJson(text: string, label: string): unknown {
  try { return JSON.parse(text) as unknown; }
  catch (error: unknown) { throw new Error(label + ": invalid JSON: " + (error instanceof Error ? error.message : String(error))); }
}
export function objectValue(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error(label + ": expected a JSON object.");
  return value as Record<string, unknown>;
}
export function rejectUnknown(value: Record<string, unknown>, allowed: readonly string[], label: string): void {
  const unknown: string[] = Object.keys(value).filter((key: string) => !allowed.includes(key));
  if (unknown.length > 0) throw new Error(label + ": unknown field(s): " + unknown.join(", ") + ".");
}
export function readBoolean(value: Record<string, unknown>, key: string, label: string): boolean {
  if (value[key] === undefined) throw new Error(label + ": missing required field '" + key + "'.");
  if (typeof value[key] !== "boolean") throw new Error(label + ": " + key + " must be a boolean.");
  return value[key] as boolean;
}
export function readPositiveInteger(value: Record<string, unknown>, key: string, label: string): number {
  if (value[key] === undefined) throw new Error(label + ": missing required field '" + key + "'.");
  if (typeof value[key] !== "number" || !Number.isInteger(value[key]) || value[key] <= 0) throw new Error(label + ": " + key + " must be a positive integer.");
  return value[key] as number;
}
