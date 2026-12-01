import { objectValue, parseCategoryJson, readBoolean, readPositiveInteger, rejectUnknown } from "../policy.js";
import type { BuildGatesPolicy } from "../policy.js";

export function parseSecurity(text: string, label: string): Partial<BuildGatesPolicy> {
  const value: Record<string, unknown> = objectValue(parseCategoryJson(text, label), label);
  const fields: readonly string[] = ["requireNullishJustification", "minimumJustificationCharacters", "nullishJustificationMarker", "enforceMemberState", "memberPrefix", "disallowDynamicObjectAccess", "disallowObjectComposition", "requireMapInsteadOfRecord"];
  rejectUnknown(value, fields, label);
  const marker: unknown = value.nullishJustificationMarker;
  if (typeof marker !== "string" || marker.trim().length === 0) throw new Error(label + ": nullishJustificationMarker must be a non-empty string.");
  const prefix: unknown = value.memberPrefix;
  if (typeof prefix !== "string") throw new Error(label + ": memberPrefix must be a string.");
  return {
    requireNullishJustification: readBoolean(value, "requireNullishJustification", label),
    minimumJustificationCharacters: readPositiveInteger(value, "minimumJustificationCharacters", label),
    nullishJustificationMarker: marker,
    enforceMemberState: readBoolean(value, "enforceMemberState", label),
    memberPrefix: prefix,
    disallowDynamicObjectAccess: readBoolean(value, "disallowDynamicObjectAccess", label),
    disallowObjectComposition: readBoolean(value, "disallowObjectComposition", label),
    requireMapInsteadOfRecord: readBoolean(value, "requireMapInsteadOfRecord", label)
  };
}
