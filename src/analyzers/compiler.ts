import ts from "typescript";
import type { BuildGatesPolicy } from "../policy.js";
import { isGateEnabled } from "../policy.js";
import { GATE_CODES, type GateDiagnostic } from "../diagnostic-codes.js";
import { configurationDiagnostic } from "./shared.js";

export function analyzeCompilerOptions(configPath: string, options: ts.CompilerOptions, policy: BuildGatesPolicy): readonly GateDiagnostic[] {
  const diagnostics: GateDiagnostic[] = [];

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  const strictNullChecks: boolean = options.strictNullChecks === true || (options.strictNullChecks === undefined && options.strict === true);
  if (isGateEnabled(policy.requireStrictNullChecks) && !strictNullChecks) {
    const diagnostic: GateDiagnostic = configurationDiagnostic(configPath, "strictNullChecks must be enabled for this project.");
    diagnostics.push({
      code: GATE_CODES.compiler.strictNullChecks,
      fileName: diagnostic.fileName,
      line: diagnostic.line,
      column: diagnostic.column,
      message: diagnostic.message
    });
  }
  if (isGateEnabled(policy.requireExactOptionalPropertyTypes) && options.exactOptionalPropertyTypes !== true) {
    const diagnostic: GateDiagnostic = configurationDiagnostic(configPath, "exactOptionalPropertyTypes must be enabled for this project.");
    diagnostics.push({
      code: GATE_CODES.compiler.exactOptionalPropertyTypes,
      fileName: diagnostic.fileName,
      line: diagnostic.line,
      column: diagnostic.column,
      message: diagnostic.message
    });
  }
  return diagnostics;
}
