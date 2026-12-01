import { defaultPolicy, objectValue, parseCategoryJson, readBoolean, readPositiveInteger, rejectUnknown } from "../policy.js";
import type { BuildGatesPolicy } from "../policy.js";

const booleanFields: readonly string[] = ["requireExplicitLocalTypes", "requireTryMethodResults", "interfaceFieldPerLine", "requireQualifiedTypeofAlias", "requireDefineTypesReturnTypeAlias", "requireDefineTypesFieldAlias", "disallowBareFlagName", "disallowBooleanFields", "requireTestCaseModules", "requireTestsUnderTestDirectory", "requireTestOnlyTypesInsideTests", "requireTypeAliasSuffixT", "requireTypeScriptSources", "requireTestDirectoriesAdjacentToSource", "disallowStringLiteralVariableTypes", "disallowInlineLiteralUnionVariableTypes", "requireTopLevelImports", "requireModuleLevelFunctions", "disallowChainedTernaries", "disallowDuplicateArrowTypeAnnotations", "preferInterfacesForObjectTypes"];
const positiveIntegerFields: readonly string[] = ["maxLocalArrowLines", "maxEventListenerArrowLines"];

export function parseCleanCode(text: string, label: string, requireComplete: boolean = true): Partial<BuildGatesPolicy> {
  const value: Record<string, unknown> = objectValue(parseCategoryJson(text, label), label);
  rejectUnknown(value, [...booleanFields, ...positiveIntegerFields], label);
  const booleans: Record<string, boolean> = Object.fromEntries(booleanFields.map((field: string) => {
    const fallback: boolean = defaultPolicy[field as keyof typeof defaultPolicy] as boolean;
    if (!requireComplete && value[field] === undefined) return [field, fallback];
    return [field, readBoolean(value, field, label)];
  }));
  const positiveIntegers: Record<string, number> = Object.fromEntries(positiveIntegerFields.map((field: string) => {
    const fallback: number = defaultPolicy[field as keyof typeof defaultPolicy] as number;
    if (!requireComplete && value[field] === undefined) return [field, fallback];
    return [field, readPositiveInteger(value, field, label)];
  }));
  return { ...booleans, ...positiveIntegers } as Partial<BuildGatesPolicy>;
}
