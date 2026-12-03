import { gateActivation, objectValue, parseCategoryJson, readBoolean, readPositiveInteger, rejectUnknown } from "../policy.js";
import type { BuildGatesPolicy } from "../policy.js";
import { logAndThrow } from "../analyzers/shared.js";

export function parseSecurity(text: string, label: string): Partial<BuildGatesPolicy> {
  const value: Map<string, unknown> = objectValue(parseCategoryJson(text, label), label);
  const fields: readonly string[] = ["requireNullishJustification", "minimumJustificationCharacters", "nullishJustificationMarker", "enforceMemberState", "memberPrefix", "disallowDynamicObjectAccess", "disallowObjectComposition", "requireMapInsteadOfRecord", "detectSupersetTypes"];
  rejectUnknown(value, fields, label);
  const marker: unknown = value.get("nullishJustificationMarker");
  if (typeof marker !== "string" || marker.trim().length === 0) logAndThrow(new Error(label + ": nullishJustificationMarker must be a non-empty string."));
  const prefix: unknown = value.get("memberPrefix");
  if (typeof prefix !== "string") logAndThrow(new Error(label + ": memberPrefix must be a string."));
  return {
    requireNullishJustification: gateActivation(readBoolean(value, "requireNullishJustification", label)),
    minimumJustificationCharacters: readPositiveInteger(value, "minimumJustificationCharacters", label),
    nullishJustificationMarker: marker,
    enforceMemberState: gateActivation(readBoolean(value, "enforceMemberState", label)),
    memberPrefix: prefix,
    disallowDynamicObjectAccess: gateActivation(readBoolean(value, "disallowDynamicObjectAccess", label)),
    disallowObjectComposition: gateActivation(readBoolean(value, "disallowObjectComposition", label)),
    requireMapInsteadOfRecord: gateActivation(readBoolean(value, "requireMapInsteadOfRecord", label)),
    detectSupersetTypes: gateActivation(readBoolean(value, "detectSupersetTypes", label))
  };
}
